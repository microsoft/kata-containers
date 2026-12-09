// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use serde_json::Value;

use super::{RootfsSnapshotArtifacts, SnapshotDiskPath};

fn matching_disk<'a>(
    artifacts: &'a [RootfsSnapshotArtifacts],
    live_path: &Path,
    pmem: bool,
) -> Option<&'a SnapshotDiskPath> {
    artifacts.iter().find_map(|artifact| {
        if pmem {
            return artifact
                .pmem_devices
                .iter()
                .find(|device| device.live_path == live_path);
        }
        artifact
            .readonly_disk
            .iter()
            .chain(artifact.writable_disk.iter())
            .filter(|disk| disk.live_path == live_path)
            .next()
    })
}

pub fn validate_pmem_snapshot_device(device: &Value, path: &Path) -> Result<()> {
    super::erofs_rootfs::validate_pmem_backing_filesystem(path)?;
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("stat PMEM snapshot image {}", path.display()))?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() % (2 * 1024 * 1024) != 0
        || device.get("discard_writes").and_then(Value::as_bool) != Some(true)
    {
        return Err(anyhow!(
            "PMEM snapshot requires a readonly, nonempty, 2 MiB-aligned image: {}",
            path.display()
        ));
    }
    if let Some(size) = device.get("size").filter(|size| !size.is_null()) {
        if size.as_u64() != Some(metadata.len()) {
            return Err(anyhow!(
                "PMEM snapshot device size does not match image {}",
                path.display()
            ));
        }
    }
    Ok(())
}

fn is_external_restored_container_disk(path: &Path, snapshot_root: &Path) -> bool {
    let path_string = path.to_string_lossy();
    path_string.contains("/restore/containers/")
        || (path.starts_with(snapshot_root) && path_string.contains("/containers/"))
}

pub fn finalize_snapshot_config(
    snapshot_dir: &Path,
    snapshot_root: &Path,
    artifacts: &[RootfsSnapshotArtifacts],
) -> Result<()> {
    let config_path = snapshot_dir.join("config.json");
    let memory_ranges = snapshot_dir.join("memory-ranges");
    if !config_path.is_file() {
        return Err(anyhow!(
            "snapshot config is unavailable: {}",
            config_path.display()
        ));
    }
    if !memory_ranges.is_file() {
        return Err(anyhow!(
            "snapshot memory ranges are unavailable: {}",
            memory_ranges.display()
        ));
    }
    let data = fs::read(&config_path)
        .with_context(|| format!("read snapshot config {}", config_path.display()))?;
    let mut config: Value = serde_json::from_slice(&data)
        .with_context(|| format!("parse snapshot config {}", config_path.display()))?;

    // A VM cloned from the template factory can retain memory.file and
    // zones[].file paths to the source template backing. This snapshot has
    // its own memory-ranges file, so remove those host-local references to
    // make CLH restore from the portable snapshot memory instead.
    let memory = config
        .get_mut("memory")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| anyhow!("snapshot config missing memory object"))?;
    memory.remove("file");

    if let Some(zones) = memory.get_mut("zones") {
        match zones {
            Value::Null => {}
            Value::Array(zones) => {
                for zone in zones {
                    let zone = zone
                        .as_object_mut()
                        .ok_or_else(|| anyhow!("snapshot config has invalid memory zone"))?;
                    zone.remove("file");
                }
            }
            _ => return Err(anyhow!("snapshot config has invalid memory zones")),
        }
    }

    for (collection, path_key, pmem) in [("disks", "path", false), ("pmem", "file", true)] {
        let expected = artifacts
            .iter()
            .flat_map(|artifact| {
                if pmem {
                    artifact.pmem_devices.iter().collect::<Vec<_>>()
                } else {
                    artifact
                        .readonly_disk
                        .iter()
                        .chain(artifact.writable_disk.iter())
                        .collect()
                }
            })
            .map(|device| device.live_path.clone())
            .collect::<HashSet<_>>();
        if pmem && config.get(collection).is_none_or(Value::is_null) && expected.is_empty() {
            continue;
        }
        let disks = config
            .get_mut(collection)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| anyhow!("snapshot config missing {collection}"))?;
        let mut rewritten = HashSet::<PathBuf>::new();
        // Replace every live rootfs path captured by CLH with its packaged path in
        // the final snapshot. Packaged VMDK extents are relative, so the live
        // extent anchor must not follow the artifact to another host or directory.
        let mut retained_disks = Vec::with_capacity(disks.len());
        for mut disk in std::mem::take(disks) {
            let disk_config = disk
                .as_object_mut()
                .ok_or_else(|| anyhow!("snapshot config has invalid disk"))?;
            let Some(live_path) = disk_config
                .get(path_key)
                .and_then(Value::as_str)
                .map(PathBuf::from)
            else {
                if pmem {
                    return Err(anyhow!("snapshot config PMEM device has no backing file"));
                }
                retained_disks.push(disk);
                continue;
            };
            let Some(mapping) = matching_disk(artifacts, &live_path, pmem) else {
                // CLH keeps boot-disk entries in its saved static config after a
                // successful vm.remove-device. Omit those detached, inactive
                // restored disks from the next generation's restore config.
                if !is_external_restored_container_disk(&live_path, snapshot_root) {
                    if pmem {
                        return Err(anyhow!(
                            "snapshot config references unpackaged PMEM image {}",
                            live_path.display()
                        ));
                    }
                    retained_disks.push(disk);
                }
                continue;
            };
            if pmem {
                validate_pmem_snapshot_device(&Value::Object(disk_config.clone()), &live_path)?;
            }
            if !rewritten.insert(live_path.clone()) {
                return Err(anyhow!(
                    "snapshot config contains duplicate disk path {}",
                    live_path.display()
                ));
            }
            disk_config.insert(
                path_key.to_string(),
                Value::String(mapping.snapshot_path.display().to_string()),
            );
            disk_config.remove("extent_anchor_path");
            retained_disks.push(disk);
        }
        *disks = retained_disks;

        if rewritten != expected {
            let missing = expected.difference(&rewritten).collect::<Vec<_>>();
            return Err(anyhow!(
                "snapshot config did not reference packaged disks: {missing:?}"
            ));
        }
    }

    let temporary = config_path.with_extension("json.tmp");
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?
        .write_all(&serde_json::to_vec(&config)?)
        .with_context(|| format!("write temporary snapshot config {}", temporary.display()))?;
    fs::rename(&temporary, &config_path).with_context(|| {
        format!(
            "replace snapshot config {} with {}",
            config_path.display(),
            temporary.display()
        )
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn packages_pmem_config_and_rejects_unsafe_devices() {
        let snapshot = tempfile::tempdir().unwrap();
        let live = snapshot.path().join("live.erofs");
        fs::File::create(&live)
            .unwrap()
            .set_len(2 * 1024 * 1024)
            .unwrap();
        fs::write(snapshot.path().join("memory-ranges"), b"memory").unwrap();
        let destination = snapshot.path().join("containers/app/lower.erofs");
        let artifacts = vec![RootfsSnapshotArtifacts {
            cri_name: "app".into(),
            source_host_id: "host".into(),
            snapshot_guest_id: "guest".into(),
            readonly_disk: None,
            pmem_devices: vec![SnapshotDiskPath {
                live_path: live.clone(),
                snapshot_path: destination.clone(),
            }],
            writable_disk: None,
            files: Vec::new(),
        }];
        let valid = serde_json::json!({
            "id": "pmem0", "file": live, "size": 2097152, "discard_writes": true
        });
        for device in [
            valid.clone(),
            serde_json::json!({"id": "pmem0", "discard_writes": true}),
            serde_json::json!({"id": "pmem0", "file": live, "discard_writes": false}),
            serde_json::json!({"id": "pmem0", "file": live, "size": 4096, "discard_writes": true}),
            serde_json::json!({"id": "pmem0", "file": "/unpackaged.erofs", "discard_writes": true}),
        ] {
            fs::write(
                snapshot.path().join("config.json"),
                serde_json::to_vec(
                    &serde_json::json!({"memory": {}, "disks": [], "pmem": [device.clone()]}),
                )
                .unwrap(),
            )
            .unwrap();
            let result = finalize_snapshot_config(snapshot.path(), snapshot.path(), &artifacts);
            if device == valid {
                result.unwrap();
                let config: Value =
                    serde_json::from_slice(&fs::read(snapshot.path().join("config.json")).unwrap())
                        .unwrap();
                assert_eq!(config["pmem"][0]["file"], destination.display().to_string());
                assert_eq!(config["pmem"][0]["id"], "pmem0");
                assert_eq!(config["pmem"][0]["discard_writes"], true);
            } else {
                assert!(result.is_err(), "accepted {}", device);
            }
        }
        fs::File::create(&live).unwrap().set_len(4096).unwrap();
        assert!(validate_pmem_snapshot_device(&valid, &live).is_err());
    }

    use super::*;

    #[test]
    fn rewrites_packaged_disks_and_memory_backing() {
        let snapshot = tempfile::tempdir().unwrap();
        let container = snapshot.path().join("containers/host-workload-id");
        fs::create_dir_all(&container).unwrap();
        let vmdk = container.join("rootfs.vmdk");
        let writable = container.join("rwlayer.img");
        fs::write(&vmdk, b"descriptor").unwrap();
        fs::write(&writable, b"rw").unwrap();
        fs::write(snapshot.path().join("memory-ranges"), b"memory").unwrap();
        fs::write(
            snapshot.path().join("config.json"),
            serde_json::to_vec(&serde_json::json!({
                "memory": {"zones": [{"id": "mem0", "file": "/run/live-memory"}]},
                "disks": [
                    {"id": "ro", "path": "/run/live/rootfs.vmdk", "extent_anchor_path": "/"},
                    {"id": "rw", "path": "/var/lib/containerd/rwlayer.img", "extent_anchor_path": "/"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let artifacts = vec![RootfsSnapshotArtifacts {
            cri_name: "workload".to_string(),
            source_host_id: "host-workload-id".to_string(),
            snapshot_guest_id: "guest-workload-id".to_string(),
            readonly_disk: Some(SnapshotDiskPath {
                live_path: "/run/live/rootfs.vmdk".into(),
                snapshot_path: vmdk.clone(),
            }),
            pmem_devices: Vec::new(),
            writable_disk: Some(SnapshotDiskPath {
                live_path: "/var/lib/containerd/rwlayer.img".into(),
                snapshot_path: writable.clone(),
            }),
            files: vec![vmdk.clone(), writable.clone()],
        }];

        finalize_snapshot_config(snapshot.path(), snapshot.path(), &artifacts).unwrap();

        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(snapshot.path().join("config.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let config: Value =
            serde_json::from_slice(&fs::read(snapshot.path().join("config.json")).unwrap())
                .unwrap();
        assert!(config["memory"].get("file").is_none());
        assert!(config["memory"]["zones"][0].get("file").is_none());
        assert_eq!(config["disks"][0]["path"], vmdk.display().to_string());
        assert!(config["disks"][0].get("extent_anchor_path").is_none());
        assert_eq!(config["disks"][1]["path"], writable.display().to_string());
        assert!(config["disks"][1].get("extent_anchor_path").is_none());
    }

    #[test]
    fn accepts_memory_ranges_without_saved_memory_zones() {
        let snapshot = tempfile::tempdir().unwrap();
        let container = snapshot.path().join("containers/host-workload-id");
        fs::create_dir_all(&container).unwrap();
        let vmdk = container.join("rootfs.vmdk");
        fs::write(&vmdk, b"descriptor").unwrap();
        fs::write(snapshot.path().join("memory-ranges"), b"memory").unwrap();
        fs::write(
            snapshot.path().join("config.json"),
            serde_json::to_vec(&serde_json::json!({
                "memory": {"file": "/run/live-memory", "zones": null},
                "disks": [
                    {"id": "ro", "path": "/run/live/rootfs.vmdk", "extent_anchor_path": "/"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let artifacts = vec![RootfsSnapshotArtifacts {
            cri_name: "workload".to_string(),
            source_host_id: "host-workload-id".to_string(),
            snapshot_guest_id: "guest-workload-id".to_string(),
            readonly_disk: Some(SnapshotDiskPath {
                live_path: "/run/live/rootfs.vmdk".into(),
                snapshot_path: vmdk.clone(),
            }),
            pmem_devices: Vec::new(),
            writable_disk: None,
            files: vec![vmdk.clone()],
        }];

        finalize_snapshot_config(snapshot.path(), snapshot.path(), &artifacts).unwrap();

        let config: Value =
            serde_json::from_slice(&fs::read(snapshot.path().join("config.json")).unwrap())
                .unwrap();
        assert!(config["memory"].get("file").is_none());
        assert!(config["memory"]["zones"].is_null());
        assert_eq!(config["disks"][0]["path"], vmdk.display().to_string());
        assert!(config["disks"][0].get("extent_anchor_path").is_none());
    }

    #[test]
    fn rewrites_one_shared_readonly_disk_for_multiple_containers() {
        let snapshot = tempfile::tempdir().unwrap();
        let shared = snapshot
            .path()
            .join("containers/host-first/lower-0000.erofs");
        let first_writable = snapshot.path().join("containers/host-first/rwlayer.img");
        let second_writable = snapshot.path().join("containers/host-second/rwlayer.img");
        fs::write(snapshot.path().join("memory-ranges"), b"memory").unwrap();
        fs::write(
            snapshot.path().join("config.json"),
            serde_json::to_vec(&serde_json::json!({
                "memory": {},
                "disks": [
                    {"id": "shared", "path": "/live/shared.erofs"},
                    {"id": "first-rw", "path": "/live/first-rw.img"},
                    {"id": "second-rw", "path": "/live/second-rw.img"}
                ]
            }))
            .unwrap(),
        )
        .unwrap();
        let artifacts = vec![
            RootfsSnapshotArtifacts {
                cri_name: "first".to_string(),
                source_host_id: "host-first".to_string(),
                snapshot_guest_id: "guest-first".to_string(),
                readonly_disk: Some(SnapshotDiskPath {
                    live_path: "/live/shared.erofs".into(),
                    snapshot_path: shared.clone(),
                }),
                pmem_devices: Vec::new(),
                writable_disk: Some(SnapshotDiskPath {
                    live_path: "/live/first-rw.img".into(),
                    snapshot_path: first_writable.clone(),
                }),
                files: Vec::new(),
            },
            RootfsSnapshotArtifacts {
                cri_name: "second".to_string(),
                source_host_id: "host-second".to_string(),
                snapshot_guest_id: "guest-second".to_string(),
                readonly_disk: Some(SnapshotDiskPath {
                    live_path: "/live/shared.erofs".into(),
                    snapshot_path: shared.clone(),
                }),
                pmem_devices: Vec::new(),
                writable_disk: Some(SnapshotDiskPath {
                    live_path: "/live/second-rw.img".into(),
                    snapshot_path: second_writable.clone(),
                }),
                files: Vec::new(),
            },
        ];

        finalize_snapshot_config(snapshot.path(), snapshot.path(), &artifacts).unwrap();

        let config: Value =
            serde_json::from_slice(&fs::read(snapshot.path().join("config.json")).unwrap())
                .unwrap();
        assert_eq!(config["disks"][0]["path"], shared.display().to_string());
        assert_eq!(
            config["disks"][1]["path"],
            first_writable.display().to_string()
        );
        assert_eq!(
            config["disks"][2]["path"],
            second_writable.display().to_string()
        );
    }

    #[test]
    fn removes_inactive_restored_container_disks() {
        let configured_root = Path::new("/srv/custom-kata-snapshots");
        assert!(is_external_restored_container_disk(
            Path::new("/srv/custom-kata-snapshots/source/containers/deleted/rwlayer.img"),
            configured_root,
        ));
        assert!(!is_external_restored_container_disk(
            Path::new("/var/lib/kata-containers/snapshots/source/containers/deleted/rwlayer.img"),
            configured_root,
        ));

        let snapshot = tempfile::tempdir().unwrap();
        fs::write(snapshot.path().join("memory-ranges"), b"memory").unwrap();
        fs::write(
            snapshot.path().join("config.json"),
            serde_json::to_vec(&serde_json::json!({
                "memory": {},
                "disks": [
                    {
                        "id": "private-stale-rw",
                        "path": "/run/kata/sandbox/restore/containers/deleted/rwlayer.img"
                    },
                    {
                        "id": "custom-root-stale-ro",
                        "path": "/srv/custom-kata-snapshots/source/containers/deleted/rootfs.vmdk"
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        finalize_snapshot_config(snapshot.path(), configured_root, &[]).unwrap();

        let config: Value =
            serde_json::from_slice(&fs::read(snapshot.path().join("config.json")).unwrap())
                .unwrap();
        assert_eq!(config["disks"].as_array().unwrap().len(), 0);
    }
}
