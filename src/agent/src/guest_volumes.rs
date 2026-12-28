// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! Read-only volumes that the host ships as EROFS images protected by
//! dm-verity, instead of copying their files into the guest.
//!
//! The host sends such a volume as a block storage without a mount point, and
//! uses the storage source - the device address - as the source of the
//! container mounts. The agent picks a random guest mount point, enforces how
//! the image gets mounted, and rejects images holding anything other than
//! directories and regular files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::{fs, sync::Arc};

use anyhow::{anyhow, bail, ensure, Context, Result};
use kata_types::device::{
    DRIVER_BLK_CCW_TYPE, DRIVER_BLK_MMIO_TYPE, DRIVER_BLK_PCI_TYPE, DRIVER_SCSI_TYPE,
};
use kata_types::mount::KATA_WATCHABLE_CONFIGMAP_MOUNT;
use oci_spec::runtime::Spec;
use protocols::agent::Storage;
use tokio::sync::Mutex;

use crate::guest_files::random_mount_source;
use crate::network::KATA_GUEST_SANDBOX_DIR;
use crate::sandbox::Sandbox;
use crate::storage::{multi_layer_erofs::is_dmverity_enabled, X_KATA_PREFIX};

// Internal until the create and update paths can authorize the workload opt-in.
#[cfg(any(feature = "devicemapper", test))]
#[allow(dead_code)]
mod publication;

#[cfg(all(feature = "devicemapper", feature = "agent-policy"))]
use publication::lifecycle::register_watchable_volumes;
#[cfg(all(feature = "devicemapper", feature = "agent-policy"))]
pub(crate) use publication::lifecycle::{
    cleanup_watchable_volumes, PendingWatchableVolumes, WatchableVolumeSet,
};

#[cfg(not(all(feature = "devicemapper", feature = "agent-policy")))]
pub(crate) struct PendingWatchableVolumes;

#[cfg(not(all(feature = "devicemapper", feature = "agent-policy")))]
impl PendingWatchableVolumes {
    pub(crate) fn commit(self) {}

    pub(crate) fn has_mount(&self, _destination: &Path) -> bool {
        false
    }
}

const GUEST_VOLUMES_DIR: &str = "volumes";

const EROFS_FS_TYPE: &str = "erofs";

const BLOCK_DRIVERS: &[&str] = &[
    DRIVER_BLK_PCI_TYPE,
    DRIVER_BLK_CCW_TYPE,
    DRIVER_BLK_MMIO_TYPE,
    DRIVER_SCSI_TYPE,
];

/// The volume data cannot change, and is not meant to provide executables or
/// device nodes.
const MOUNT_OPTIONS: &[&str] = &["ro", "nosuid", "nodev", "noexec"];

/// Container mount options that would undo MOUNT_OPTIONS.
const CONFLICTING_OPTIONS: &[&str] = &["rw", "suid", "dev", "exec"];

fn guest_volumes_dir() -> PathBuf {
    Path::new(KATA_GUEST_SANDBOX_DIR).join(GUEST_VOLUMES_DIR)
}

/// Whether the agent picked this storage mount point for a guest volume.
pub fn is_guest_volume(mount_point: &str) -> bool {
    Path::new(mount_point).starts_with(guest_volumes_dir())
}

/// Prepare the guest bind sources after CreateContainer policy has been checked.
pub(crate) async fn setup_guest_volumes(
    storages: Vec<Storage>,
    spec: &mut Spec,
    sandbox: &Arc<Mutex<Sandbox>>,
    cid: &str,
) -> Result<(Vec<Storage>, Option<PendingWatchableVolumes>)> {
    setup_guest_volumes_in(&guest_volumes_dir(), storages, spec, sandbox, cid).await
}

async fn setup_guest_volumes_in(
    volumes_dir: &Path,
    mut storages: Vec<Storage>,
    spec: &mut Spec,
    sandbox: &Arc<Mutex<Sandbox>>,
    cid: &str,
) -> Result<(Vec<Storage>, Option<PendingWatchableVolumes>)> {
    let bindings = watchable_bindings(spec, &storages)?;
    if bindings.is_empty() {
        do_setup_guest_volumes(volumes_dir, &mut storages, spec)?;
        return Ok((storages, None));
    }

    #[cfg(not(all(feature = "devicemapper", feature = "agent-policy")))]
    {
        let _ = (sandbox, cid);
        bail!("watchable ConfigMap mounts require devicemapper and agent policy");
    }

    #[cfg(all(feature = "devicemapper", feature = "agent-policy"))]
    {
        // The indices come from the original OCI mount list. Drain in storage
        // order so removal cannot invalidate a later binding.
        let mut watchable = Vec::new();
        let mut others = Vec::new();
        for (index, storage) in storages.into_iter().enumerate() {
            if let Some(&mount) = bindings.get(&index) {
                watchable.push((mount, storage));
            } else {
                others.push(storage);
            }
        }
        do_setup_guest_volumes(volumes_dir, &mut others, spec)?;
        let pending =
            register_watchable_volumes(volumes_dir, sandbox, cid, spec, watchable).await?;
        Ok((others, Some(pending)))
    }
}

/// Match a marked destination to one private verified storage. The local
/// checks run even with a custom policy; the marker is not sent to rustjail.
fn watchable_bindings(spec: &Spec, storages: &[Storage]) -> Result<BTreeMap<usize, usize>> {
    let mut bindings = BTreeMap::new();
    let mounts = spec.mounts().as_deref().unwrap_or(&[]);
    for (mount_index, mount) in mounts.iter().enumerate() {
        let marker_count = mount
            .options()
            .iter()
            .flatten()
            .filter(|option| *option == KATA_WATCHABLE_CONFIGMAP_MOUNT)
            .count();
        if marker_count == 0 {
            continue;
        }
        let destination = mount.destination();
        ensure!(
            marker_count == 1
                && mount.typ().as_deref() == Some("bind")
                && destination.is_absolute()
                && destination != Path::new("/")
                && !destination
                    .as_os_str()
                    .as_encoded_bytes()
                    .windows(2)
                    .any(|w| w == b"..")
                && mounts
                    .iter()
                    .filter(|m| m.destination() == destination)
                    .count()
                    == 1,
            "invalid watchable mount {destination:?}"
        );
        ensure!(
            spec.linux()
                .as_ref()
                .and_then(|linux| linux.rootfs_propagation().as_deref())
                .is_none_or(str::is_empty),
            "watchable mounts require default rootfs propagation"
        );
        let source = mount
            .source()
            .as_deref()
            .context("watchable mount has no source")?;
        let mut storage_matches = storages
            .iter()
            .enumerate()
            .filter(|(_, storage)| Path::new(&storage.source) == source);
        let (storage_index, storage) = storage_matches
            .next()
            .context("watchable mount has no storage")?;
        ensure!(
            storage_matches.next().is_none()
                && mounts
                    .iter()
                    .filter(|m| m.source().as_deref() == Some(source))
                    .count()
                    == 1,
            "watchable mount {destination:?} must have exclusive use of its storage"
        );
        check_watchable_volume_storage(storage)?;
        bindings.insert(storage_index, mount_index);
    }
    Ok(bindings)
}

fn check_watchable_volume_storage(storage: &Storage) -> Result<()> {
    check_guest_volume_storage(storage)?;
    ensure!(
        storage.mount_point.is_empty()
            && storage.driver_options.is_empty()
            && storage.fs_group.is_none()
            && !storage.shared,
        "unexpected watchable volume storage settings"
    );
    Ok(())
}

fn do_setup_guest_volumes(
    volumes_dir: &Path,
    storages: &mut [Storage],
    spec: &mut Spec,
) -> Result<()> {
    for storage in storages {
        if !storage.mount_point.is_empty() {
            if Path::new(&storage.mount_point).starts_with(volumes_dir) {
                bail!(
                    "storage mount point {} is reserved for the guest",
                    storage.mount_point
                );
            }
            continue;
        }

        check_guest_volume_storage(storage)?;

        fs::create_dir_all(volumes_dir).with_context(|| format!("create {volumes_dir:?}"))?;
        let mount_point = random_mount_source(volumes_dir)?;
        let mut used = false;

        for m in spec.mounts_mut().iter_mut().flatten() {
            if m.typ().as_deref() == Some("bind")
                && m.source().as_deref() == Some(Path::new(&storage.source))
            {
                m.set_source(Some(mount_point.clone()));
                // The bind mount into the container does not inherit these
                // from the volume mount: remounting it read-only sets exactly
                // the flags its options list.
                m.set_options(Some(container_mount_options(m.options())));
                used = true;
            }
        }

        if !used {
            bail!("no container mount uses volume {}", storage.source);
        }

        storage.options = storage
            .options
            .iter()
            .filter(|o| o.starts_with(X_KATA_PREFIX))
            .cloned()
            .chain(MOUNT_OPTIONS.iter().map(|o| o.to_string()))
            .collect();

        storage.mount_point = mount_point
            .to_str()
            .ok_or_else(|| anyhow!("invalid mount point {mount_point:?}"))?
            .to_string();
    }

    Ok(())
}

fn container_mount_options(options: &Option<Vec<String>>) -> Vec<String> {
    options
        .iter()
        .flatten()
        .filter(|o| {
            !CONFLICTING_OPTIONS.contains(&o.as_str()) && !MOUNT_OPTIONS.contains(&o.as_str())
        })
        .cloned()
        .chain(MOUNT_OPTIONS.iter().map(|o| o.to_string()))
        .collect()
}

fn check_guest_volume_storage(storage: &Storage) -> Result<()> {
    if storage.source.is_empty() {
        bail!("volume without a mount point has no source");
    }

    if !BLOCK_DRIVERS.contains(&storage.driver.as_str()) {
        bail!(
            "volume {} without a mount point uses driver {:?}, rather than a block device",
            storage.source,
            storage.driver
        );
    }

    if storage.fstype != EROFS_FS_TYPE {
        bail!(
            "volume {} without a mount point has file system type {:?}, rather than {EROFS_FS_TYPE}",
            storage.source,
            storage.fstype
        );
    }

    if !is_dmverity_enabled(storage) {
        bail!(
            "volume {} without a mount point is not protected by dm-verity",
            storage.source
        );
    }

    Ok(())
}

/// Rejects a mounted volume that holds anything other than directories and
/// regular files. A symlink in the volume would resolve against the guest
/// file system.
// Only agents with devicemapper support can mount guest volumes.
#[cfg_attr(not(feature = "devicemapper"), allow(dead_code))]
pub fn check_guest_volume_tree(root: &Path) -> Result<()> {
    let mut directories = vec![root.to_path_buf()];

    while let Some(dir) = directories.pop() {
        for entry in fs::read_dir(&dir).with_context(|| format!("read {dir:?}"))? {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("get the type of {path:?}"))?;

            if file_type.is_dir() {
                directories.push(path);
            } else if !file_type.is_file() {
                bail!(
                    "volume entry {:?} is not a directory or regular file",
                    path.strip_prefix(root).unwrap_or(&path)
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci_spec::runtime::Mount;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    const DM_VERITY_ENABLED: &str = "X-kata.dmverity-enabled=true";

    fn storage(driver: &str, source: &str) -> Storage {
        Storage {
            driver: driver.to_string(),
            source: source.to_string(),
            fstype: EROFS_FS_TYPE.to_string(),
            options: vec![
                "ro".to_string(),
                "exec".to_string(),
                DM_VERITY_ENABLED.to_string(),
                "X-kata.dmverity.roothash=abcd".to_string(),
            ],
            ..Default::default()
        }
    }

    fn mount(destination: &str, source: &str) -> Mount {
        let mut m = Mount::default();
        m.set_destination(PathBuf::from(destination));
        m.set_typ(Some("bind".to_string()));
        m.set_source(Some(PathBuf::from(source)));
        m
    }

    fn spec_with(mounts: Vec<Mount>) -> Spec {
        let mut spec = Spec::default();
        spec.set_mounts(Some(mounts));
        spec
    }

    fn sources(spec: &Spec) -> Vec<PathBuf> {
        spec.mounts()
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.source().clone().unwrap())
            .collect()
    }

    #[test]
    fn test_setup_guest_volumes() {
        let dir = tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");

        let shared = "/run/kata-containers/shared/containers/abc-data";
        let mut storages = vec![
            Storage {
                driver: DRIVER_BLK_PCI_TYPE.to_string(),
                source: "01/02".to_string(),
                mount_point: "/run/kata-containers/sandbox/storage/x".to_string(),
                ..Default::default()
            },
            storage(DRIVER_BLK_PCI_TYPE, "02/00"),
            storage(DRIVER_SCSI_TYPE, "0:0"),
        ];
        let with_options = |mut m: Mount, options: &[&str]| {
            m.set_options(Some(options.iter().map(|o| o.to_string()).collect()));
            m
        };
        let mut spec = spec_with(vec![
            with_options(mount("/data", shared), &["rbind", "rw", "exec"]),
            // Options that would undo the volume mount options get dropped.
            with_options(
                mount("/etc/config", "02/00"),
                &["rbind", "rprivate", "rw", "exec", "suid", "dev"],
            ),
            with_options(
                mount("/var/run/secrets/kubernetes.io/serviceaccount", "0:0"),
                &["rbind", "rprivate", "ro"],
            ),
        ]);

        let mut retry_storages = storages.clone();
        let mut retry_spec = spec.clone();
        do_setup_guest_volumes(&volumes_dir, &mut storages, &mut spec).unwrap();
        do_setup_guest_volumes(&volumes_dir, &mut retry_storages, &mut retry_spec).unwrap();

        // Storages that come with a mount point are left alone.
        assert_eq!(
            storages[0].mount_point,
            "/run/kata-containers/sandbox/storage/x"
        );

        let mount_sources = sources(&spec);
        assert_eq!(mount_sources[0], Path::new(shared));
        assert_ne!(mount_sources[1], mount_sources[2]);
        for (storage, source) in storages[1..].iter().zip(&mount_sources[1..]) {
            assert_eq!(Path::new(&storage.mount_point), source);
            assert_eq!(source.parent(), Some(volumes_dir.as_path()));
            let name = source.file_name().unwrap().to_str().unwrap();
            assert_eq!(name.len(), 32);
            assert!(name.bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_eq!(
                storage.options,
                vec![
                    DM_VERITY_ENABLED,
                    "X-kata.dmverity.roothash=abcd",
                    "ro",
                    "nosuid",
                    "nodev",
                    "noexec"
                ]
            );
        }

        assert!(sources(&retry_spec)[1..]
            .iter()
            .all(|path| !mount_sources.contains(path)));

        let options: Vec<Vec<String>> = spec
            .mounts()
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.options().clone().unwrap_or_default())
            .collect();
        // Mounts of other storages are left alone.
        assert_eq!(options[0], vec!["rbind", "rw", "exec"]);
        for options in &options[1..] {
            assert_eq!(
                options,
                &vec!["rbind", "rprivate", "ro", "nosuid", "nodev", "noexec"]
            );
        }
    }

    #[test]
    fn test_setup_guest_volumes_rejects_bad_storages() {
        let dir = tempdir().unwrap();
        let volumes_dir = dir.path().join("volumes");

        let mut ext4 = storage(DRIVER_BLK_PCI_TYPE, "02/00");
        ext4.fstype = "ext4".to_string();

        let mut unverified = storage(DRIVER_BLK_PCI_TYPE, "02/00");
        unverified.options.retain(|o| o != DM_VERITY_ENABLED);

        for bad in [
            storage("virtio-fs", "02/00"),
            storage(DRIVER_BLK_PCI_TYPE, ""),
            ext4,
            unverified,
        ] {
            let mut spec = spec_with(vec![mount("/etc/config", "02/00")]);
            assert!(
                do_setup_guest_volumes(&volumes_dir, &mut [bad.clone()], &mut spec).is_err(),
                "{:?}",
                bad
            );
        }

        // A mount point that only the guest can pick.
        let mut reserved = storage(DRIVER_BLK_PCI_TYPE, "02/00");
        reserved.mount_point = volumes_dir.join("cid-0").display().to_string();
        let mut spec = spec_with(vec![mount("/etc/config", "02/00")]);
        assert!(do_setup_guest_volumes(&volumes_dir, &mut [reserved], &mut spec).is_err());

        // A volume that no container mount uses.
        let mut spec = spec_with(vec![mount("/etc/config", "03/00")]);
        assert!(do_setup_guest_volumes(
            &volumes_dir,
            &mut [storage(DRIVER_BLK_PCI_TYPE, "02/00")],
            &mut spec
        )
        .is_err());
    }

    #[test]
    fn marked_configmap_requires_a_dedicated_verified_storage() {
        let mut mount = mount("/config", "02/00");
        mount.set_options(Some(vec![KATA_WATCHABLE_CONFIGMAP_MOUNT.into()]));
        let storages = [storage(DRIVER_BLK_PCI_TYPE, "02/00")];
        let spec = spec_with(vec![mount.clone()]);
        assert_eq!(
            watchable_bindings(&spec, &storages).unwrap().get(&0),
            Some(&0)
        );
        assert!(watchable_bindings(&spec, &[]).is_err());
        assert!(watchable_bindings(&spec, &[storages[0].clone(), storages[0].clone()]).is_err());

        let mut alias = mount.clone();
        alias.set_destination("/alias".into());
        alias.set_options(None);
        assert!(watchable_bindings(&spec_with(vec![mount, alias]), &storages).is_err());
    }

    #[cfg(not(all(feature = "devicemapper", feature = "agent-policy")))]
    #[tokio::test]
    async fn marked_configmap_requires_devices_and_policy_support() {
        let dir = tempdir().unwrap();
        let mut mount = mount("/config", "02/00");
        mount.set_options(Some(vec![KATA_WATCHABLE_CONFIGMAP_MOUNT.into()]));
        let mut spec = spec_with(vec![mount]);
        let storages = vec![storage(DRIVER_BLK_PCI_TYPE, "02/00")];
        let logger = slog::Logger::root(slog::Discard, o!());
        let sandbox = Arc::new(Mutex::new(Sandbox::new(&logger).unwrap()));
        assert!(
            setup_guest_volumes_in(dir.path(), storages, &mut spec, &sandbox, "test")
                .await
                .is_err()
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn test_check_guest_volume_tree() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");

        fs::create_dir_all(root.join("a/b")).unwrap();
        fs::write(root.join("file"), b"data").unwrap();
        fs::write(root.join("a/b/file"), b"data").unwrap();
        check_guest_volume_tree(&root).unwrap();

        symlink("/etc/shadow", root.join("a/b/link")).unwrap();
        assert!(check_guest_volume_tree(&root).is_err());
    }

    #[test]
    fn test_check_guest_volume_tree_rejects_special_files() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();

        nix::unistd::mkfifo(&root.join("fifo"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        assert!(check_guest_volume_tree(&root).is_err());
    }

    #[test]
    fn test_is_guest_volume() {
        let volume = guest_volumes_dir().join("cid-1");
        assert!(is_guest_volume(volume.to_str().unwrap()));
        assert!(!is_guest_volume("/run/kata-containers/sandbox/storage/x"));
        assert!(!is_guest_volume(""));
    }
}
