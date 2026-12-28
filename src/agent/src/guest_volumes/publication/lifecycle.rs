// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use kata_types::dmverity::{destroy_partition_dmverity_device, is_dmverity_device_released};
use nix::mount::{mount, umount, umount2, MntFlags, MsFlags};
use oci_spec::runtime::Mount;
use protocols::agent::Storage;
#[cfg(feature = "agent-policy")]
use protocols::agent::{UpdateWatchableVolumeRequest, UpdateWatchableVolumeResponse};
use slog::Logger;
use tokio::sync::Mutex;
#[cfg(feature = "agent-policy")]
use {std::collections::BTreeMap, tokio::sync::OwnedMutexGuard};

use super::{Generation, Publication, GENERATIONS};
use crate::guest_volumes::{check_watchable_volume_storage, random_mount_source, MOUNT_OPTIONS};
use crate::sandbox::Sandbox;
use crate::storage::{publish_verified_storage, X_KATA_PREFIX};

const VIEW: &str = "view";
const STAGING: &str = "staging";
const BIND_OPTIONS: &[&str] = &["rbind", "rslave"];

/// The agent owns the writable tmpfs; the workload sees a read-only recursive
/// slave bind. The caller keeps this object until cleanup confirms release and
/// serializes all operations with container removal.
#[derive(Debug)]
pub(crate) struct WatchableVolume {
    root: PathBuf,
    publication: Publication,
    retired_cleanup: GenerationCleanup,
    active_cleanup: GenerationCleanup,
    closing: bool,
    view_mounted: bool,
    staging_mounted: bool,
    #[cfg(feature = "agent-policy")]
    active_revision: u64,
    #[cfg(feature = "agent-policy")]
    active_storage: Storage,
    #[cfg(feature = "agent-policy")]
    pending_storage: Option<Storage>,
}

#[cfg(feature = "agent-policy")]
pub(crate) type WatchableVolumeSet = Arc<Mutex<BTreeMap<PathBuf, WatchableVolume>>>;

#[cfg(feature = "agent-policy")]
pub(crate) struct PendingWatchableVolumes {
    volumes: OwnedMutexGuard<BTreeMap<PathBuf, WatchableVolume>>,
    logger: Logger,
    committed: bool,
}

#[cfg(feature = "agent-policy")]
impl PendingWatchableVolumes {
    pub(crate) fn commit(mut self) {
        self.committed = true;
    }

    pub(crate) fn has_mount(&self, destination: &Path) -> bool {
        self.volumes.contains_key(destination)
    }
}

#[cfg(feature = "agent-policy")]
impl Drop for PendingWatchableVolumes {
    fn drop(&mut self) {
        if !self.committed {
            if let Err(err) = cleanup_watchable_volumes(&mut self.volumes, &self.logger) {
                warn!(self.logger, "watchable volumes remain registered for removal";
                    "error" => %err);
            }
        }
    }
}

#[cfg(feature = "agent-policy")]
pub(in crate::guest_volumes) async fn register_watchable_volumes(
    volumes_dir: &Path,
    sandbox: &Arc<Mutex<Sandbox>>,
    cid: &str,
    spec: &mut oci_spec::runtime::Spec,
    watchable: Vec<(usize, Storage)>,
) -> Result<PendingWatchableVolumes> {
    let (volumes, logger) = {
        let mut s = sandbox.lock().await;
        ensure!(
            s.running,
            "cannot mount a watchable volume in a stopped sandbox"
        );
        ensure!(
            !s.containers.contains_key(cid),
            "container {cid} already exists"
        );
        // Failed creates that completed rollback may have left an empty reservation.
        s.watchable_volumes
            .retain(|_, volumes| !volumes.try_lock().is_ok_and(|volumes| volumes.is_empty()));
        let volumes = s.watchable_volumes.entry(cid.to_owned()).or_default();
        let volumes = volumes
            .clone()
            .try_lock_owned()
            .context("watchable volumes are busy")?;
        ensure!(
            volumes.is_empty(),
            "container {cid} still owns watchable volumes"
        );
        (volumes, s.logger.clone())
    };
    let mut pending = PendingWatchableVolumes {
        volumes,
        logger: logger.clone(),
        committed: false,
    };
    let mounts = spec
        .mounts_mut()
        .as_mut()
        .context("missing watchable mounts")?;
    for (index, storage) in watchable {
        let mount = mounts.get_mut(index).context("missing watchable mount")?;
        let volume = WatchableVolume::new_in(volumes_dir, storage, sandbox, &logger)
            .await
            .with_context(|| format!("mount watchable volume at {:?}", mount.destination()))?;
        volume.set_bind_source(mount);
        pending.volumes.insert(mount.destination().clone(), volume);
    }
    Ok(pending)
}

#[cfg(feature = "agent-policy")]
pub(crate) fn cleanup_watchable_volumes(
    volumes: &mut BTreeMap<PathBuf, WatchableVolume>,
    logger: &Logger,
) -> Result<()> {
    let mut failure = None;
    volumes.retain(|destination, volume| match volume.cleanup(logger) {
        Ok(true) => false,
        result => {
            let err = match result {
                Err(err) => err.context(format!("cleanup watchable mount {destination:?}")),
                _ => anyhow::anyhow!("watchable mount {destination:?} still has a device in use"),
            };
            warn!(logger, "failed to release watchable volume"; "error" => %err);
            if failure.is_none() {
                failure = Some(err);
            }
            true
        }
    });
    failure.map_or(Ok(()), Err)
}

#[cfg(feature = "agent-policy")]
pub(crate) async fn update_watchable_volume(
    sandbox: &Arc<Mutex<Sandbox>>,
    req: UpdateWatchableVolumeRequest,
) -> Result<UpdateWatchableVolumeResponse> {
    kata_sys_util::validate::verify_id(&req.container_id)?;
    let (mut volumes, logger) = {
        let s = sandbox.lock().await;
        ensure!(s.running, "sandbox is stopped");
        ensure!(
            s.containers.contains_key(&req.container_id),
            "unknown container"
        );
        let volumes = s
            .watchable_volumes
            .get(&req.container_id)
            .context("container has no watchable volumes")?;
        let volumes = volumes
            .clone()
            .try_lock_owned()
            .context("watchable volumes are busy")?;
        (volumes, s.logger.clone())
    };
    let destination = Path::new(&req.mount_path);
    ensure!(
        volumes
            .get_key_value(destination)
            .is_some_and(|(path, _)| path.as_os_str() == destination.as_os_str()),
        "unknown watchable mount {destination:?}"
    );
    let volume = volumes
        .get_mut(destination)
        .filter(|volume| !volume.closing)
        .with_context(|| format!("no active watchable mount at {destination:?}"))?;
    volume
        .apply_update(
            req.revision,
            req.replacement.into_option(),
            sandbox,
            &logger,
        )
        .await
}

impl WatchableVolume {
    async fn new_in(
        volumes_dir: &Path,
        storage: Storage,
        sandbox: &Arc<Mutex<Sandbox>>,
        logger: &Logger,
    ) -> Result<Self> {
        fs::create_dir_all(volumes_dir).context("create guest volumes directory")?;
        let root = random_mount_source(volumes_dir)?;
        let root_guard = create_directory(&root, logger)?;
        let view = root.join(VIEW);
        let view_dir = create_directory(&view, logger)?;
        let view_mount = mount_tmpfs(&view, MsFlags::MS_SHARED, logger)?;
        fs::create_dir(view.join(GENERATIONS)).context("create generations directory")?;
        let staging = root.join(STAGING);
        let staging_dir = create_directory(&staging, logger)?;
        let staging_mount = mount_tmpfs(&staging, MsFlags::MS_PRIVATE, logger)?;

        #[cfg(feature = "agent-policy")]
        let active_storage = storage.clone();
        let publication = stage(&root, storage, None, sandbox, logger, |initial| {
            Publication::new(view.clone(), initial)
        })
        .await?;
        scopeguard::ScopeGuard::into_inner(staging_mount);
        scopeguard::ScopeGuard::into_inner(staging_dir);
        scopeguard::ScopeGuard::into_inner(view_mount);
        scopeguard::ScopeGuard::into_inner(view_dir);
        scopeguard::ScopeGuard::into_inner(root_guard);
        Ok(Self {
            root,
            publication,
            retired_cleanup: GenerationCleanup::default(),
            active_cleanup: GenerationCleanup::default(),
            closing: false,
            view_mounted: true,
            staging_mounted: true,
            #[cfg(feature = "agent-policy")]
            active_revision: 1,
            #[cfg(feature = "agent-policy")]
            active_storage,
            #[cfg(feature = "agent-policy")]
            pending_storage: None,
        })
    }

    #[cfg(feature = "agent-policy")]
    async fn apply_update(
        &mut self,
        revision: u64,
        replacement: Option<Storage>,
        sandbox: &Arc<Mutex<Sandbox>>,
        logger: &Logger,
    ) -> Result<UpdateWatchableVolumeResponse> {
        if let Some(replacement) = replacement {
            ensure!(
                revision > 1,
                "replacement revision must be greater than one"
            );
            if revision == self.active_revision {
                ensure!(
                    replacement == self.active_storage,
                    "revision already published with different storage"
                );
            } else {
                ensure!(
                    self.active_revision.checked_add(1) == Some(revision),
                    "replacement is not the next revision"
                );
                ensure!(
                    self.publication.retired.is_none(),
                    "previous generation is still retiring"
                );
                ensure!(
                    replacement.driver != self.active_storage.driver
                        || replacement.source != self.active_storage.source,
                    "replacement must use a different device address"
                );
                check_watchable_volume_storage(&replacement)?;
                if let Some(pending) = &self.pending_storage {
                    ensure!(pending == &replacement, "a retry must use the same storage");
                } else {
                    // Reserve the association before an await, so cancellation cannot
                    // let a later attachment claim the same revision.
                    self.pending_storage = Some(replacement.clone());
                }
                // A retry must not create another mapping while rollback of
                // the same attachment is still pending in the kernel.
                let volume_id = self
                    .root
                    .file_name()
                    .and_then(|name| name.to_str())
                    .context("invalid watchable volume name")?;
                let verity_name = format!("kata-verity-watch-{volume_id}-{revision}");
                self.replace(replacement.clone(), Some(&verity_name), sandbox, logger)
                    .await?;
                self.active_storage = replacement;
                self.pending_storage = None;
                self.active_revision = revision;
            }
        } else {
            ensure!(revision == 0, "a status poll must omit the revision");
            self.retire(logger)?;
        }
        Ok(UpdateWatchableVolumeResponse {
            active_revision: self.active_revision,
            released_through: self
                .active_revision
                .saturating_sub(1 + u64::from(self.publication.retired.is_some())),
            ..Default::default()
        })
    }

    /// Requires rustjail to leave the source mount connected to the agent
    /// namespace (the default recursive-slave rootfs propagation).
    pub(super) fn set_bind_source(&self, mount: &mut Mount) {
        mount.set_source(Some(self.publication.root.clone()));
        mount.set_options(Some(
            BIND_OPTIONS
                .iter()
                .chain(MOUNT_OPTIONS)
                .map(|option| option.to_string())
                .collect(),
        ));
    }

    pub(super) async fn replace(
        &mut self,
        storage: Storage,
        verity_name: Option<&str>,
        sandbox: &Arc<Mutex<Sandbox>>,
        logger: &Logger,
    ) -> Result<()> {
        ensure!(!self.closing, "volume is closing");
        ensure!(
            self.publication.retired.is_none(),
            "previous generation is still retiring"
        );
        let publication = &mut self.publication;
        stage(&self.root, storage, verity_name, sandbox, logger, |next| {
            publication.replace(next)
        })
        .await
    }

    pub(super) fn retire(&mut self, logger: &Logger) -> Result<Option<Generation>> {
        if let Some(generation) = &self.publication.retired {
            self.retired_cleanup
                .start(&self.publication.root, generation, logger)?;
        }
        let released = self.publication.poll_retirement()?;
        if released.is_some() {
            self.retired_cleanup = GenerationCleanup::default();
        }
        Ok(released)
    }

    /// Called after removing the container mount. `false` means keep polling;
    /// no backing device is released merely because its mount was detached.
    pub(super) fn cleanup(&mut self, logger: &Logger) -> Result<bool> {
        self.closing = true;
        self.active_cleanup
            .start(&self.publication.root, &self.publication.active, logger)?;
        self.retire(logger)?;
        if self.publication.retired.is_some()
            || !is_dmverity_device_released(&self.publication.active.verity_device)?
        {
            return Ok(false);
        }

        for (path, mounted) in [
            (self.root.join(STAGING), &mut self.staging_mounted),
            (self.root.join(VIEW), &mut self.view_mounted),
        ] {
            if *mounted {
                umount(&path).with_context(|| format!("unmount {path:?}"))?;
                *mounted = false;
            }
            remove_directory(&path)?;
        }
        remove_directory(&self.root)?;
        Ok(true)
    }
}

async fn stage<T>(
    root: &Path,
    mut storage: Storage,
    verity_name: Option<&str>,
    sandbox: &Arc<Mutex<Sandbox>>,
    logger: &Logger,
    publish: impl FnOnce(Generation) -> Result<T>,
) -> Result<T> {
    check_watchable_volume_storage(&storage)?;
    storage
        .options
        .retain(|option| option.starts_with(X_KATA_PREFIX));
    storage
        .options
        .extend(MOUNT_OPTIONS.iter().map(|option| option.to_string()));

    let staging = root.join(STAGING);
    let mount_point = random_mount_source(&staging)?;
    let name = mount_point
        .strip_prefix(&staging)?
        .to_str()
        .context("invalid generation name")?;
    let destination = root.join(VIEW).join(GENERATIONS).join(name);
    let staging_dir = create_directory(&mount_point, logger)?;
    let destination_dir = create_directory(&destination, logger)?;
    storage.mount_point = mount_point
        .to_str()
        .context("invalid staging path")?
        .to_owned();
    let result = publish_verified_storage(
        logger,
        sandbox,
        storage,
        verity_name.unwrap_or(&format!("kata-verity-watch-{name}")),
        destination.to_str().context("invalid publication path")?,
        |verity_device| {
            // The staging directory is empty after moving the mount.
            remove_directory(&mount_point)?;
            publish(Generation {
                name: name.into(),
                verity_device,
            })
        },
    )
    .await?;
    scopeguard::ScopeGuard::into_inner(staging_dir);
    scopeguard::ScopeGuard::into_inner(destination_dir);
    Ok(result)
}

#[derive(Debug, Default)]
struct GenerationCleanup {
    detached: bool,
    removal_requested: bool,
}

impl GenerationCleanup {
    fn start(&mut self, view: &Path, generation: &Generation, logger: &Logger) -> Result<()> {
        let path = view.join(GENERATIONS).join(&generation.name);
        if !self.detached {
            // Detach the propagated mounts too. Open descriptors can still
            // hold the mapping, which is why release is checked separately.
            umount2(&path, MntFlags::MNT_DETACH)
                .with_context(|| format!("detach generation {path:?}"))?;
            self.detached = true;
        }
        remove_directory(&path)?;
        if !self.removal_requested {
            destroy_partition_dmverity_device(&generation.verity_device, logger)?;
            self.removal_requested = true;
        }
        Ok(())
    }
}

fn mount_tmpfs<'a>(
    path: &'a Path,
    propagation: MsFlags,
    logger: &'a Logger,
) -> Result<scopeguard::ScopeGuard<&'a Path, impl FnOnce(&'a Path) + 'a>> {
    mount(
        Some("tmpfs"),
        path,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some("mode=0755"),
    )
    .with_context(|| format!("mount publication tmpfs at {path:?}"))?;
    let guard = scopeguard::guard(path, move |path: &'a Path| {
        if let Err(err) = umount(path) {
            warn!(logger, "failed to roll back publication tmpfs"; "path" => ?path, "error" => %err);
        }
    });
    mount(
        None::<&str>,
        path,
        None::<&str>,
        MsFlags::MS_PRIVATE,
        None::<&str>,
    )?;
    if propagation == MsFlags::MS_SHARED {
        mount(None::<&str>, path, None::<&str>, propagation, None::<&str>)
            .context("make publication mount shared")?;
    }
    Ok(guard)
}

fn create_directory<'a>(
    path: &'a Path,
    logger: &'a Logger,
) -> Result<scopeguard::ScopeGuard<&'a Path, impl FnOnce(&'a Path) + 'a>> {
    fs::create_dir(path).with_context(|| format!("create {path:?}"))?;
    Ok(scopeguard::guard(path, move |path: &'a Path| {
        if let Err(err) = remove_directory(path) {
            warn!(logger, "failed to roll back volume directory"; "path" => ?path, "error" => %err);
        }
    }))
}

fn remove_directory(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err).with_context(|| format!("remove {path:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::process::Command;
    use std::time::Duration;

    use kata_types::device::DRIVER_BLK_PCI_TYPE;

    fn run(command: &mut Command) -> String {
        let output = command.env("LC_ALL", "C").output().unwrap();
        assert!(
            output.status.success(),
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    }

    fn image(
        dir: &Path,
        contents: &str,
        symlink: bool,
    ) -> (Storage, scopeguard::ScopeGuard<String, impl FnOnce(String)>) {
        fs::create_dir(dir).unwrap();
        let files = dir.join("files");
        fs::create_dir(&files).unwrap();
        fs::write(files.join("key"), contents).unwrap();
        if symlink {
            std::os::unix::fs::symlink("key", files.join("link")).unwrap();
        }
        let image = dir.join("volume.img");
        run(Command::new("mkfs.erofs").arg(&image).arg(&files));
        let offset = fs::metadata(&image).unwrap().len();
        let formatted = run(Command::new("veritysetup")
            .arg("format")
            .arg("--no-superblock")
            .arg("--data-blocks")
            .arg((offset / 4096).to_string())
            .arg("--hash-offset")
            .arg(offset.to_string())
            .arg(&image)
            .arg(&image));
        let field = |key| {
            formatted
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap()
                .trim()
        };
        let source = run(Command::new("losetup")
            .args(["--find", "--show", "--read-only"])
            .arg(&image));
        let loop_device = scopeguard::guard(source.trim().to_owned(), |device| {
            run(Command::new("losetup").args(["--detach", &device]));
        });
        let storage = Storage {
            source: loop_device.to_string(),
            driver: DRIVER_BLK_PCI_TYPE.to_owned(),
            fstype: "erofs".to_owned(),
            options: vec![
                "X-kata.dmverity-enabled=true".to_owned(),
                "X-kata.dmverity.no-superblock=true".to_owned(),
                format!("X-kata.dmverity.hashoffset={offset}"),
                format!("X-kata.dmverity.roothash={}", field("Root hash:")),
                format!("X-kata.dmverity.salt={}", field("Salt:")),
            ],
            ..Default::default()
        };
        (storage, loop_device)
    }

    #[cfg(feature = "agent-policy")]
    #[tokio::test]
    #[ignore = "requires an isolated mount namespace, loop devices, mkfs.erofs and veritysetup"]
    async fn registers_marked_mounts_and_retries_cleanup() {
        use kata_types::mount::KATA_WATCHABLE_CONFIGMAP_MOUNT;
        use oci_spec::runtime::{Mount, Spec};

        let dir = tempfile::tempdir().unwrap();
        let (valid, _valid_loop) = image(&dir.path().join("valid"), "content", false);
        let (invalid, _invalid_loop) = image(&dir.path().join("invalid"), "invalid", true);
        let volumes_dir = dir.path().join("volumes");
        let logger = Logger::root(slog::Discard, o!());
        let mut sandbox_state = Sandbox::new(&logger).unwrap();
        sandbox_state.running = true;
        let sandbox = Arc::new(Mutex::new(sandbox_state));

        let mut mount = Mount::default();
        mount.set_destination("/config".into());
        mount.set_typ(Some("bind".into()));
        mount.set_source(Some((&valid.source).into()));
        mount.set_options(Some(vec![KATA_WATCHABLE_CONFIGMAP_MOUNT.into()]));
        let mut second = mount.clone();
        second.set_destination("/invalid".into());
        second.set_source(Some((&invalid.source).into()));
        let mut spec = Spec::default();
        spec.set_mounts(Some(vec![mount.clone(), second]));

        let result = crate::guest_volumes::setup_guest_volumes_in(
            &volumes_dir,
            vec![valid.clone(), invalid],
            &mut spec,
            &sandbox,
            "test",
        )
        .await;
        assert!(result.is_err());
        assert_eq!(fs::read_dir(&volumes_dir).unwrap().count(), 0);
        sandbox
            .lock()
            .await
            .check_no_watchable_volumes("test")
            .unwrap();

        spec.set_mounts(Some(vec![mount]));
        let (storages, pending) = crate::guest_volumes::setup_guest_volumes_in(
            &volumes_dir,
            vec![valid],
            &mut spec,
            &sandbox,
            "test",
        )
        .await
        .unwrap();
        let pending = pending.unwrap();
        assert!(storages.is_empty());
        assert!(sandbox
            .lock()
            .await
            .check_watchable_volumes_idle("test")
            .is_err());
        assert!(pending.has_mount(Path::new("/config")));
        let mount = &spec.mounts().as_ref().unwrap()[0];
        assert_eq!(
            mount.options().as_deref().unwrap(),
            ["rbind", "rslave", "ro", "nosuid", "nodev", "noexec"]
        );
        let rootfs = dir.path().join("rootfs");
        fs::create_dir_all(rootfs.join("dev")).unwrap();
        let mut root = oci_spec::runtime::Root::default();
        root.set_path(rootfs.clone());
        spec.set_root(Some(root));
        spec.set_linux(Some(oci_spec::runtime::Linux::default()));
        let mut opened = std::thread::spawn(move || {
            use nix::sched::{unshare, CloneFlags};
            unshare(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_FS).unwrap();
            rustjail::mount::init_rootfs(
                -1,
                &spec,
                &Default::default(),
                &Default::default(),
                false,
            )
            .unwrap();
            assert!(fs::write(rootfs.join("config/unwanted"), "").is_err());
            fs::File::open(rootfs.join("config/key")).unwrap()
        })
        .join()
        .unwrap();
        pending.commit();

        assert!(sandbox
            .lock()
            .await
            .remove_watchable_volumes("test")
            .is_err());
        let mut content = String::new();
        opened.read_to_string(&mut content).unwrap();
        assert_eq!(content, "content");
        drop(opened);
        for _ in 0..100 {
            let mut sandbox = sandbox.lock().await;
            if sandbox.remove_watchable_volumes("test").is_ok() {
                assert!(sandbox.watchable_volumes.is_empty());
                assert_eq!(fs::read_dir(&volumes_dir).unwrap().count(), 0);
                return;
            }
            drop(sandbox);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("watchable volume remained registered after closing the last descriptor");
    }

    // Run as root in `unshare --mount --propagation private`. If host udev
    // doesn't create mapper nodes for the test, mask /run/udev in that namespace.
    #[cfg(feature = "agent-policy")]
    #[tokio::test]
    #[ignore = "requires an isolated mount namespace, loop devices, mkfs.erofs and veritysetup"]
    async fn switches_propagated_erofs_and_confirms_kernel_release() {
        let dir = tempfile::tempdir().unwrap();
        let (first, _first_loop) = image(&dir.path().join("first"), "old", false);
        let (second, _second_loop) = image(&dir.path().join("second"), "new", false);
        let (invalid, _invalid_loop) = image(&dir.path().join("invalid"), "invalid", true);
        let logger = Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        let volume = WatchableVolume::new_in(dir.path(), first, &sandbox, &logger)
            .await
            .unwrap();
        let mut volume = scopeguard::guard(volume, |mut volume| {
            assert!(volume.cleanup(&logger).unwrap());
        });

        let target = dir.path().join("workload");
        fs::create_dir(&target).unwrap();
        let source = &volume.publication.root;
        mount(
            Some(source),
            &target,
            None::<&str>,
            MsFlags::MS_BIND | MsFlags::MS_REC,
            None::<&str>,
        )
        .unwrap();
        let workload = scopeguard::guard(target, |target| {
            umount2(&target, MntFlags::MNT_DETACH).unwrap();
        });
        mount(
            None::<&str>,
            workload.as_path(),
            None::<&str>,
            MsFlags::MS_SLAVE | MsFlags::MS_REC,
            None::<&str>,
        )
        .unwrap();
        mount(
            None::<&str>,
            workload.as_path(),
            None::<&str>,
            MsFlags::MS_BIND
                | MsFlags::MS_REMOUNT
                | MsFlags::MS_RDONLY
                | MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV
                | MsFlags::MS_NOEXEC,
            None::<&str>,
        )
        .unwrap();
        assert!(fs::write(workload.join("unwanted"), "").is_err());
        let mut old = fs::File::open(workload.join("key")).unwrap();

        let error = volume
            .replace(invalid.clone(), None, &sandbox, &logger)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("not a directory or regular file"));
        assert_eq!(fs::read_to_string(workload.join("key")).unwrap(), "old");
        assert_eq!(fs::read_dir(workload.join(GENERATIONS)).unwrap().count(), 1);

        assert!(volume
            .apply_update(3, Some(second.clone()), &sandbox, &logger)
            .await
            .is_err());
        let published = volume
            .apply_update(2, Some(second.clone()), &sandbox, &logger)
            .await
            .unwrap();
        assert_eq!(
            (published.active_revision, published.released_through),
            (2, 0)
        );
        assert_eq!(
            volume
                .apply_update(2, Some(second), &sandbox, &logger)
                .await
                .unwrap(),
            published
        );
        assert!(volume
            .apply_update(2, Some(invalid.clone()), &sandbox, &logger)
            .await
            .is_err());
        assert!(volume
            .apply_update(3, Some(invalid), &sandbox, &logger)
            .await
            .is_err());
        assert_eq!(fs::read_to_string(workload.join("key")).unwrap(), "new");
        assert_eq!(
            volume
                .apply_update(0, None, &sandbox, &logger)
                .await
                .unwrap(),
            published
        );
        assert_eq!(fs::read_dir(workload.join(GENERATIONS)).unwrap().count(), 1);
        let mut contents = String::new();
        old.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "old");
        drop(old);
        for _ in 0..100 {
            let status = volume
                .apply_update(0, None, &sandbox, &logger)
                .await
                .unwrap();
            assert_eq!(status.active_revision, 2);
            if status.released_through == 1 {
                drop(workload);
                assert!(volume.cleanup(&logger).unwrap());
                assert!(!volume.root.exists());
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("retired mapping remained after closing the last descriptor");
    }
}
