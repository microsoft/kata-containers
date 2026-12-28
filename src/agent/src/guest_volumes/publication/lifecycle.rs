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
use slog::Logger;
use tokio::sync::Mutex;

use super::{Generation, Publication, GENERATIONS};
use crate::guest_volumes::{
    check_guest_volume_storage, guest_volumes_dir, random_mount_source, MOUNT_OPTIONS,
};
use crate::sandbox::Sandbox;
use crate::storage::{publish_verified_storage, X_KATA_PREFIX};

const VIEW: &str = "view";
const STAGING: &str = "staging";
const BIND_OPTIONS: &[&str] = &["rbind", "rslave"];

/// The agent owns the writable tmpfs; the workload sees a read-only recursive
/// slave bind. The caller keeps this object until cleanup confirms release and
/// serializes all operations with container removal.
pub(in crate::guest_volumes) struct WatchableVolume {
    root: PathBuf,
    publication: Publication,
    retired_cleanup: GenerationCleanup,
    active_cleanup: GenerationCleanup,
    closing: bool,
    view_mounted: bool,
    staging_mounted: bool,
}

impl WatchableVolume {
    pub(super) async fn new(
        storage: Storage,
        sandbox: &Arc<Mutex<Sandbox>>,
        logger: &Logger,
    ) -> Result<Self> {
        Self::new_in(&guest_volumes_dir(), storage, sandbox, logger).await
    }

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

        let publication = stage(&root, storage, sandbox, logger, |initial| {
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
        sandbox: &Arc<Mutex<Sandbox>>,
        logger: &Logger,
    ) -> Result<()> {
        ensure!(!self.closing, "volume is closing");
        ensure!(
            self.publication.retired.is_none(),
            "previous generation is still retiring"
        );
        let publication = &mut self.publication;
        stage(&self.root, storage, sandbox, logger, |next| {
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
    sandbox: &Arc<Mutex<Sandbox>>,
    logger: &Logger,
    publish: impl FnOnce(Generation) -> Result<T>,
) -> Result<T> {
    check_guest_volume_storage(&storage)?;
    ensure!(
        storage.mount_point.is_empty()
            && storage.driver_options.is_empty()
            && storage.fs_group.is_none()
            && !storage.shared,
        "unexpected watchable volume storage settings"
    );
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
        &format!("kata-verity-watch-{name}"),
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

#[derive(Default)]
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

    // Run as root in `unshare --mount --propagation private`. If host udev
    // doesn't create mapper nodes for the test, mask /run/udev in that namespace.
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
            .replace(invalid, &sandbox, &logger)
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("not a directory or regular file"));
        assert_eq!(fs::read_to_string(workload.join("key")).unwrap(), "old");
        assert_eq!(fs::read_dir(workload.join(GENERATIONS)).unwrap().count(), 1);

        volume.replace(second, &sandbox, &logger).await.unwrap();
        assert_eq!(fs::read_to_string(workload.join("key")).unwrap(), "new");
        assert!(volume.retire(&logger).unwrap().is_none());
        assert_eq!(fs::read_dir(workload.join(GENERATIONS)).unwrap().count(), 1);
        let mut contents = String::new();
        old.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "old");
        drop(old);
        for _ in 0..100 {
            if volume.retire(&logger).unwrap().is_some() {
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
