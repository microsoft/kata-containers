// Copyright (c) 2026 Kata Containers community
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use common::error::Error as CommonError;
use kata_types::{
    config::CheckpointImmutableRootfsMode,
    vmdk::{validate_vmdk_layout, VmdkConfig},
};

use super::super::manifest::{
    CheckpointVmdk, CheckpointVmdkExtent, VmdkBacking, WORKLOAD_CHECKPOINT_STORAGE,
};
use super::rootfs::{restore_bundled_rootfs, PendingImmutableRootfs, PinnedImmutableRootfs};

fn invalid(message: impl Into<String>) -> anyhow::Error {
    CommonError::InvalidSandboxOperation(message.into()).into()
}

pub(in crate::sandbox::checkpoint_restore) fn validate_backend(hypervisor: &str) -> Result<()> {
    match hypervisor {
        hypervisor::HYPERVISOR_NAME_CH => Ok(()),
        hypervisor::HYPERVISOR_QEMU => Err(CommonError::SandboxOperationUnsupported(
            "QEMU VMDK checkpoint/restore is unsupported: the VMDK driver blocks VM migration"
                .into(),
        )
        .into()),
        other => Err(CommonError::SandboxOperationUnsupported(format!(
            "VMDK checkpoint/restore is unsupported by hypervisor {other}"
        ))
        .into()),
    }
}

pub(in crate::sandbox::checkpoint_restore) fn validate_source(
    config: &hypervisor::BlockConfigModern,
    backend: &str,
) -> Result<()> {
    let hypervisor::BlockSourceFormat::Vmdk(layout) = &config.source else {
        return Ok(());
    };
    validate_backend(backend)?;
    if !config.is_readonly || config.driver_option != hypervisor::KATA_BLK_DEV_TYPE {
        return Err(CommonError::SandboxOperationUnsupported(
            "VMDK checkpoint/restore requires a readonly virtio-blk rootfs lower".into(),
        )
        .into());
    }
    if !Path::new(&config.path_on_host).is_absolute() {
        return Err(invalid("VMDK descriptor path must be absolute"));
    }
    let geometry = validate_vmdk_layout(layout)?;
    let mut checked = HashSet::new();
    for extent in &layout.extents {
        if extent.sectors == 0 {
            return Err(invalid("VMDK extent is empty"));
        }
        if checked.insert(&extent.path_on_host) {
            let pinned = PinnedImmutableRootfs::open(Path::new(&extent.path_on_host))?;
            let required = geometry
                .required_sectors_for(&extent.path_on_host)
                .context("VMDK backing is absent from layout")?;
            if required > pinned.size() / 512 {
                return Err(invalid(format!(
                    "VMDK backing {} is too short",
                    extent.path_on_host
                )));
            }
        }
    }
    Ok(())
}

fn backing_name(position: usize, backing: usize) -> String {
    format!("rootfs-{position}-lower-{backing}.raw")
}

pub(super) struct PreparedVmdk {
    pub(super) layout: CheckpointVmdk,
    pub(super) pending: Vec<PendingImmutableRootfs>,
}

impl PreparedVmdk {
    pub(super) fn prepare(
        config: &VmdkConfig,
        helpers: &[PathBuf],
        mode: CheckpointImmutableRootfsMode,
        checkpoint_root: &Path,
        position: usize,
    ) -> Result<Self> {
        let geometry = validate_vmdk_layout(config)?;
        let mut paths = HashMap::new();
        let mut backings = Vec::new();
        let mut pending = Vec::new();
        let mut extents = Vec::with_capacity(config.extents.len());
        let mut layer = 0;
        for extent in &config.extents {
            if extent.sectors == 0 {
                return Err(invalid("VMDK extent is empty"));
            }
            let backing = match paths.get(&extent.path_on_host) {
                Some(index) => *index,
                None => {
                    let path = Path::new(&extent.path_on_host);
                    let pinned = PinnedImmutableRootfs::open(path)?;
                    let size = pinned.size();
                    let required = geometry
                        .required_sectors_for(&extent.path_on_host)
                        .context("VMDK backing is absent from layout")?;
                    if required > size / 512 {
                        return Err(invalid(format!(
                            "VMDK backing {} is too short",
                            path.display()
                        )));
                    }
                    let helper = helpers.iter().any(|owned| owned == path);
                    let index = backings.len();
                    let backing = if helper || mode == CheckpointImmutableRootfsMode::Bundled {
                        let file = format!(
                            "{WORKLOAD_CHECKPOINT_STORAGE}/{}",
                            backing_name(position, index)
                        );
                        pending.push(PendingImmutableRootfs {
                            pinned,
                            destination: checkpoint_root.join(&file),
                        });
                        if helper {
                            VmdkBacking::Helper { file, size }
                        } else {
                            layer += 1;
                            VmdkBacking::Bundled { file, size }
                        }
                    } else {
                        let backing = VmdkBacking::Reference { layer, size };
                        layer += 1;
                        backing
                    };
                    paths.insert(extent.path_on_host.clone(), index);
                    backings.push(backing);
                    index
                }
            };
            extents.push(CheckpointVmdkExtent {
                backing,
                sectors: extent.sectors,
                file_offset: extent.file_offset,
            });
        }
        if layer == 0 {
            return Err(invalid("VMDK rootfs has no layer backings"));
        }
        Ok(Self {
            layout: CheckpointVmdk { backings, extents },
            pending,
        })
    }
}

impl CheckpointVmdk {
    pub(in crate::sandbox::checkpoint_restore) fn has_bundled_layers(&self) -> bool {
        self.backings
            .iter()
            .any(|backing| matches!(backing, VmdkBacking::Bundled { .. }))
    }

    pub(in crate::sandbox::checkpoint_restore) fn helper_paths(
        &self,
        restore_dir: &Path,
        position: usize,
    ) -> Vec<PathBuf> {
        self.backings
            .iter()
            .enumerate()
            .filter(|(_, backing)| matches!(backing, VmdkBacking::Helper { .. }))
            .map(|(index, _)| restore_dir.join(backing_name(position, index)))
            .collect()
    }

    pub(super) fn restore(
        &self,
        layers: Option<&[String]>,
        checkpoint_root: &Path,
        restore_dir: &Path,
        position: usize,
    ) -> Result<VmdkConfig> {
        if self.has_bundled_layers() && layers.is_some() {
            return Err(invalid("bundled VMDK conflicts with caller resolution"));
        }
        let paths = self.resolve_backings(
            layers.unwrap_or_default(),
            checkpoint_root,
            restore_dir,
            position,
        )?;
        let mut config = VmdkConfig::default();
        let mut used = HashSet::new();
        for extent in &self.extents {
            let path = paths
                .get(extent.backing)
                .ok_or_else(|| invalid("VMDK extent references an unknown backing"))?;
            if extent.sectors == 0 {
                return Err(invalid("VMDK extent is empty"));
            }
            config.push_extent(&path.to_string_lossy(), extent.sectors, extent.file_offset);
            used.insert(extent.backing);
        }
        let geometry = validate_vmdk_layout(&config)?;
        if used.len() != self.backings.len() {
            return Err(invalid("VMDK checkpoint contains unused backings"));
        }
        for (index, backing) in self.backings.iter().enumerate() {
            let size = match backing {
                VmdkBacking::Reference { size, .. }
                | VmdkBacking::Bundled { size, .. }
                | VmdkBacking::Helper { size, .. } => *size,
            };
            let required = geometry
                .required_sectors_for(&paths[index].to_string_lossy())
                .context("VMDK backing is absent from restored layout")?;
            if required > size / 512 {
                return Err(invalid("VMDK extent exceeds its backing"));
            }
        }
        // Validate the full layout before creating any private backing files.
        for (index, backing) in self.backings.iter().enumerate() {
            if let VmdkBacking::Bundled { file, size } | VmdkBacking::Helper { file, size } =
                backing
            {
                restore_bundled_rootfs(&checkpoint_root.join(file), &paths[index], *size)?;
            }
        }
        Ok(config)
    }

    fn resolve_backings(
        &self,
        layers: &[String],
        checkpoint_root: &Path,
        restore_dir: &Path,
        position: usize,
    ) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::with_capacity(self.backings.len());
        let mut next_layer = 0;
        let mut bundled_layers = 0;
        for (index, backing) in self.backings.iter().enumerate() {
            let path = match backing {
                VmdkBacking::Reference { layer, size } => {
                    let path = layers
                        .get(*layer)
                        .ok_or_else(|| invalid("VMDK layer resolution is missing"))?;
                    let pinned = PinnedImmutableRootfs::open(Path::new(path))?;
                    if *layer != next_layer || pinned.size() != *size {
                        return Err(invalid(format!(
                            "VMDK layer {layer} does not match checkpoint"
                        )));
                    }
                    next_layer += 1;
                    PathBuf::from(path)
                }
                VmdkBacking::Bundled { file, size } | VmdkBacking::Helper { file, size } => {
                    let name = backing_name(position, index);
                    if *file != format!("{WORKLOAD_CHECKPOINT_STORAGE}/{name}") || *size == 0 {
                        return Err(invalid("invalid VMDK backing artifact"));
                    }
                    let pinned = PinnedImmutableRootfs::open(&checkpoint_root.join(file))?;
                    if pinned.size() != *size {
                        return Err(invalid("VMDK backing artifact size does not match"));
                    }
                    if matches!(backing, VmdkBacking::Bundled { .. }) {
                        bundled_layers += 1;
                    }
                    restore_dir.join(name)
                }
            };
            paths.push(path);
        }
        if next_layer != layers.len()
            || (next_layer == 0 && bundled_layers == 0)
            || (next_layer != 0 && bundled_layers != 0)
        {
            return Err(invalid(
                "VMDK layer resolution does not match backing inventory",
            ));
        }
        Ok(paths)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::manifest::{CheckpointRootfs, CheckpointTask, ImmutableRootfsSource};
    use super::super::rootfs::{RootfsCheckpoint, RootfsRestore};
    use super::*;
    use common::types::{PrepareRestoreContainer, PrepareRestoreOptions, SandboxCheckpointTask};
    use hypervisor::{BlockConfigModern, BlockDeviceModern, BlockSourceFormat};
    use kata_types::gpt_disk::{generate_gpt_metadata, ErofsLayer};
    use kata_types::mount::Mount;
    use std::{convert::TryFrom, fs};

    fn fixture(root: &Path) -> (VmdkConfig, Vec<PathBuf>, Vec<String>) {
        fs::create_dir(root).unwrap();
        let mut layers = Vec::new();
        for (index, size) in [4096, 8192].iter().enumerate() {
            let path = root.join(format!("layer-{index}.erofs"));
            fs::write(&path, vec![index as u8 + 1; *size]).unwrap();
            layers.push(ErofsLayer {
                path: path.to_str().unwrap().into(),
                size_sectors: *size as u64 / 512,
                snapshot_id: format!("source-{index}"),
            });
        }
        let paths = layers.iter().map(|layer| layer.path.clone()).collect();
        let (gpt, files) = generate_gpt_metadata("sandbox", "container", layers, root).unwrap();
        let mut layout = VmdkConfig::default();
        layout.push_extent(files.head_path.to_str().unwrap(), files.head_sectors, 0);
        let mut helpers = vec![files.head_path];
        let mut end = files.head_sectors;
        for (index, partition) in gpt.partitions.iter().enumerate() {
            if partition.start_lba > end {
                let path = root.join(format!("pad-{index}.raw"));
                let sectors = partition.start_lba - end;
                fs::write(&path, vec![0; usize::try_from(sectors * 512).unwrap()]).unwrap();
                layout.push_extent(path.to_str().unwrap(), sectors, 0);
                helpers.push(path);
            }
            layout.push_extent(&partition.layer.path, 1, 0);
            layout.push_extent(&partition.layer.path, partition.layer.size_sectors - 1, 1);
            end = partition.end_lba + 1;
        }
        (layout, helpers, paths)
    }

    fn disk_bytes(layout: &VmdkConfig) -> Vec<u8> {
        let mut contents = Vec::new();
        for extent in &layout.extents {
            let bytes = fs::read(&extent.path_on_host).unwrap();
            let start = usize::try_from(extent.file_offset * 512).unwrap();
            let count = usize::try_from(extent.sectors * 512).unwrap();
            contents.extend_from_slice(&bytes[start..start + count]);
        }
        contents
    }

    #[tokio::test]
    async fn both_modes_round_trip_relocated_backings_and_recheckpoint() {
        for mode in [
            CheckpointImmutableRootfsMode::Reference,
            CheckpointImmutableRootfsMode::Bundled,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let source = directory.path().join("source");
            let (layout, helpers, mut layers) = fixture(&source);
            let expected = disk_bytes(&layout);
            let writable = source.join("upper.raw");
            fs::write(&writable, b"writable upper state").unwrap();
            let mut task = SandboxCheckpointTask {
                checkpoint_key: "counter".into(),
                task_id: "source-id".into(),
                rootfs_device_ids: vec!["upper".into(), "lower".into()],
                rootfs_helper_paths: helpers,
            };
            let mut blocks = vec![
                BlockDeviceModern {
                    device_id: "upper".into(),
                    config: BlockConfigModern {
                        path_on_host: writable.to_str().unwrap().into(),
                        index: 3,
                        ..Default::default()
                    },
                    ..Default::default()
                },
                BlockDeviceModern {
                    device_id: "lower".into(),
                    config: BlockConfigModern {
                        path_on_host: source.join("absent.vmdk").to_str().unwrap().into(),
                        source: BlockSourceFormat::Vmdk(layout),
                        is_readonly: true,
                        index: 4,
                        virt_path: "/dev/vde".into(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ];
            for generation in 0..2 {
                let checkpoint = directory.path().join(format!("checkpoint-{generation}"));
                let restore = directory.path().join(format!("restore-{generation}"));
                fs::create_dir(&checkpoint).unwrap();
                fs::create_dir(&restore).unwrap();
                let saved =
                    RootfsCheckpoint::prepare(checkpoint.clone(), vec![task.clone()], blocks, mode)
                        .unwrap()
                        .write()
                        .unwrap();
                // Only the writable sparse artifact is published while the VM is paused.
                assert_eq!(
                    fs::read_dir(checkpoint.join(WORKLOAD_CHECKPOINT_STORAGE))
                        .unwrap()
                        .count(),
                    1
                );
                let artifacts = saved.finalize().unwrap();
                let serialized = serde_json::to_string(&artifacts).unwrap();
                assert!(!serialized.contains(source.to_str().unwrap()));
                let artifacts: Vec<CheckpointRootfs> = serde_json::from_str(&serialized).unwrap();
                if generation == 0 {
                    if mode == CheckpointImmutableRootfsMode::Reference {
                        for (index, path) in layers.iter_mut().enumerate() {
                            let relocated =
                                directory.path().join(format!("relocated-{index}.erofs"));
                            fs::rename(&*path, &relocated).unwrap();
                            *path = relocated.to_str().unwrap().into();
                        }
                    }
                    fs::remove_dir_all(&source).unwrap();
                } else {
                    for helper in &task.rootfs_helper_paths {
                        fs::remove_file(helper).unwrap();
                    }
                }
                let prepare = PrepareRestoreOptions {
                    checkpoint_path: checkpoint.to_str().unwrap().into(),
                    options: HashMap::new(),
                    operation_id: format!("restore-{generation}"),
                    containers: vec![PrepareRestoreContainer {
                        name: "counter".into(),
                        image_ref: "sha256:counter".into(),
                        image_mounts: layers
                            .iter()
                            .map(|path| Mount {
                                source: path.clone(),
                                fs_type: "erofs".into(),
                                options: vec!["ro".into(), "loop".into()],
                                read_only: true,
                                ..Default::default()
                            })
                            .collect(),
                    }],
                };
                let resolutions =
                    crate::sandbox::checkpoint_restore::validation::restore_rootfs_resolutions(
                        &prepare, &artifacts,
                    )
                    .unwrap();
                blocks = RootfsRestore {
                    checkpoint_root: &checkpoint,
                    tasks: &[CheckpointTask {
                        checkpoint_key: "counter".into(),
                        task_id: task.task_id.clone(),
                    }],
                    immutable_resolutions: resolutions,
                    rootfs: &artifacts,
                    restore_dir: &restore,
                    sync_private_copy: true,
                }
                .restore()
                .await
                .unwrap();
                assert_eq!(
                    fs::read(&blocks[0].config.path_on_host).unwrap(),
                    b"writable upper state"
                );
                assert_eq!(blocks[1].device_id, "lower");
                assert_eq!(blocks[1].config.index, 4);
                assert_eq!(blocks[1].config.virt_path, "/dev/vde");
                assert!(blocks[1].config.is_readonly);
                assert!(!Path::new(&blocks[1].config.path_on_host).exists());
                let BlockSourceFormat::Vmdk(layout) = &blocks[1].config.source else {
                    panic!("expected structured VMDK source");
                };
                assert_eq!(disk_bytes(layout), expected);
                let ImmutableRootfsSource::Vmdk { layout } =
                    &artifacts[0].immutable_lower.as_ref().unwrap().source
                else {
                    panic!("expected portable VMDK layout");
                };
                task.rootfs_helper_paths = layout.helper_paths(&restore, 0);
                task.task_id = format!("restored-{generation}");
            }
        }
    }

    #[test]
    fn clh_source_requires_readonly_valid_backings_and_preserves_raw_backend_policy() {
        let root = tempfile::tempdir().unwrap();
        let (layout, _, _) = fixture(&root.path().join("source"));
        let config = BlockConfigModern {
            path_on_host: root.path().join("reserved.vmdk").to_str().unwrap().into(),
            source: BlockSourceFormat::Vmdk(layout),
            is_readonly: true,
            driver_option: hypervisor::KATA_BLK_DEV_TYPE.into(),
            ..Default::default()
        };
        validate_source(&config, hypervisor::HYPERVISOR_NAME_CH).unwrap();
        for case in 0..5 {
            let mut config = config.clone();
            match case {
                0 => config.is_readonly = false,
                1 => config.driver_option = "scsi".into(),
                2 => config.path_on_host = "relative.vmdk".into(),
                3 => config.source = BlockSourceFormat::Vmdk(Default::default()),
                _ => {
                    if let BlockSourceFormat::Vmdk(layout) = &mut config.source {
                        layout.extents[0].sectors += 1;
                    }
                }
            }
            assert!(validate_source(&config, hypervisor::HYPERVISOR_NAME_CH).is_err());
        }
        let error = validate_source(&config, hypervisor::HYPERVISOR_QEMU).unwrap_err();
        assert!(format!("{error:#}").contains("blocks VM migration"));
        validate_source(&BlockConfigModern::default(), hypervisor::HYPERVISOR_QEMU).unwrap();
        validate_source(
            &BlockConfigModern::default(),
            hypervisor::HYPERVISOR_DRAGONBALL,
        )
        .unwrap();
    }

    #[test]
    fn pinned_helpers_and_bundled_layers_cannot_change_before_publication() {
        for mutate_layer in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let (layout, helpers, layers) = fixture(&directory.path().join("source"));
            let snapshot = directory.path().join("snapshot");
            fs::create_dir(&snapshot).unwrap();
            let prepared = PreparedVmdk::prepare(
                &layout,
                &helpers,
                CheckpointImmutableRootfsMode::Bundled,
                &snapshot,
                0,
            )
            .unwrap();
            let changed = if mutate_layer {
                Path::new(&layers[0])
            } else {
                &helpers[0]
            };
            fs::write(changed, b"changed").unwrap();
            fs::create_dir(snapshot.join(WORKLOAD_CHECKPOINT_STORAGE)).unwrap();
            let saved = super::super::rootfs::SavedRootfs {
                artifacts: Vec::new(),
                pending_lowers: prepared.pending,
            };
            assert!(saved.finalize().is_err());
        }
    }

    #[test]
    fn restore_rejects_invalid_resolution_and_extents_before_copying_helpers() {
        for case in 0..12 {
            let directory = tempfile::tempdir().unwrap();
            let (config, helpers, mut layers) = fixture(&directory.path().join("source"));
            let snapshot = directory.path().join("snapshot");
            let restore = directory.path().join("restore");
            fs::create_dir(&snapshot).unwrap();
            fs::create_dir(snapshot.join(WORKLOAD_CHECKPOINT_STORAGE)).unwrap();
            fs::create_dir(&restore).unwrap();
            let prepared = PreparedVmdk::prepare(
                &config,
                &helpers,
                CheckpointImmutableRootfsMode::Reference,
                &snapshot,
                0,
            )
            .unwrap();
            let mut layout = prepared.layout;
            for pending in prepared.pending {
                super::super::rootfs::copy_pinned_immutable_rootfs(
                    pending.pinned,
                    &pending.destination,
                )
                .unwrap();
            }
            match case {
                0 => {
                    layers.pop();
                }
                1 => layers.push(layers[0].clone()),
                2 => {
                    fs::write(&layers[0], b"short").unwrap();
                }
                3 => layout.extents[0].backing = usize::MAX,
                4 => layout.extents[0].sectors = 0,
                5 => layout.extents[0].file_offset = u64::MAX,
                6 => layout.extents[0].sectors += 1,
                7 => {
                    if let VmdkBacking::Helper { file, .. } = &mut layout.backings[0] {
                        *file = "../outside".into();
                    }
                }
                8 => {
                    let link = directory.path().join("link");
                    std::os::unix::fs::symlink(&layers[0], &link).unwrap();
                    layers[0] = link.to_str().unwrap().into();
                }
                9 => {
                    let count = layout.backings.len();
                    layout.backings.push(VmdkBacking::Reference {
                        layer: 2,
                        size: 4096,
                    });
                    layers.push(layers[0].clone());
                    assert_eq!(layout.backings.len(), count + 1);
                }
                10 => {
                    layers[0] = "relative.erofs".into();
                }
                _ => layers.clear(),
            }
            assert!(
                layout
                    .restore(Some(&layers), &snapshot, &restore, 0)
                    .is_err(),
                "case {}",
                case
            );
            assert_eq!(fs::read_dir(&restore).unwrap().count(), 0, "case {}", case);
        }
    }
}
