// Copyright (c) 2026 Kata Containers community
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use common::error::Error as CommonError;
use hypervisor::{BlockConfigModern, BlockSourceFormat, HYPERVISOR_NAME_CH, KATA_BLK_DEV_TYPE};
use kata_types::vmdk::{validate_vmdk_layout, VmdkConfig};

use super::super::manifest::{
    CheckpointVmdk, CheckpointVmdkExtent, VmdkBacking, WORKLOAD_CHECKPOINT_STORAGE,
};
use super::{rootfs::ImmutableLayerOption, RestoreArtifact};

fn invalid(message: impl Into<String>) -> anyhow::Error {
    CommonError::InvalidSandboxOperation(message.into()).into()
}

fn inspect_backing(path: &Path, readonly: bool) -> Result<u64> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect VMDK backing {}", path.display()))?;
    if !path.is_absolute()
        || metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() == 0
        || (readonly && metadata.permissions().mode() & 0o222 != 0)
    {
        return Err(invalid(format!("invalid VMDK backing {}", path.display())));
    }
    Ok(metadata.len())
}

pub(in crate::sandbox::checkpoint_restore) fn validate_source(
    config: &BlockConfigModern,
    hypervisor: &str,
) -> Result<()> {
    let BlockSourceFormat::Vmdk(vmdk) = &config.source else {
        return Ok(());
    };
    validate_hypervisor(hypervisor)?;
    if !config.is_readonly || config.driver_option != KATA_BLK_DEV_TYPE {
        return Err(CommonError::SandboxOperationUnsupported(
            "VMDK checkpoint/restore requires a readonly virtio-blk rootfs lower".into(),
        )
        .into());
    }
    if !Path::new(&config.path_on_host).is_absolute() {
        return Err(invalid("VMDK descriptor path must be absolute"));
    }
    validate_backings(vmdk)
}

pub(in crate::sandbox::checkpoint_restore) fn validate_hypervisor(hypervisor: &str) -> Result<()> {
    match hypervisor {
        HYPERVISOR_NAME_CH => Ok(()),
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

fn validate_backings(vmdk: &VmdkConfig) -> Result<()> {
    let layout = validate_vmdk_layout(vmdk)?;
    let mut checked = HashSet::new();
    for extent in &vmdk.extents {
        if extent.sectors == 0 {
            return Err(invalid("VMDK checkpoint extent is empty"));
        }
        if checked.insert(&extent.path_on_host) {
            let size = inspect_backing(Path::new(&extent.path_on_host), false)?;
            let required = layout
                .required_sectors_for(&extent.path_on_host)
                .context("VMDK backing is absent from layout")?;
            if required > size / 512 {
                return Err(invalid(format!(
                    "VMDK backing {} is too short",
                    extent.path_on_host
                )));
            }
        }
    }
    Ok(())
}

fn helper_name(position: usize, backing: usize) -> String {
    format!("rootfs-{position}-lower-{backing}.raw")
}

fn copy_helper(source: &Path, destination: PathBuf, size: u64) -> Result<()> {
    RestoreArtifact {
        source: source.to_path_buf(),
        destination,
        expected_size: size,
        mode: 0o400,
        sync_destination: true,
    }
    .copy_private(false)
}

pub(super) fn checkpoint(
    config: &VmdkConfig,
    helpers: &[PathBuf],
    layers: &[ImmutableLayerOption],
    checkpoint_root: &Path,
    position: usize,
) -> Result<CheckpointVmdk> {
    validate_backings(config)?;
    let mut paths = HashMap::new();
    let mut backings = Vec::new();
    let mut extents = Vec::with_capacity(config.extents.len());
    let mut layer = 0;
    for extent in &config.extents {
        let backing = match paths.get(&extent.path_on_host) {
            Some(index) => *index,
            None => {
                let path = Path::new(&extent.path_on_host);
                let index = backings.len();
                let owned = helpers.iter().any(|helper| helper == path);
                let size = inspect_backing(path, !owned)?;
                let backing = if owned {
                    let file = format!(
                        "{WORKLOAD_CHECKPOINT_STORAGE}/{}",
                        helper_name(position, index)
                    );
                    copy_helper(path, checkpoint_root.join(&file), size)?;
                    VmdkBacking::Artifact { file, size }
                } else {
                    let identity = layers
                        .get(layer)
                        .ok_or_else(|| invalid("VMDK immutable layer identity is missing"))?;
                    if Path::new(&identity.path) != path || identity.size != size {
                        return Err(invalid(format!(
                            "VMDK immutable layer {layer} does not match backing"
                        )));
                    }
                    let backing = VmdkBacking::Layer {
                        layer,
                        size,
                        sha256: identity.sha256.to_lowercase(),
                    };
                    layer += 1;
                    backing
                };
                backings.push(backing);
                paths.insert(extent.path_on_host.clone(), index);
                index
            }
        };
        extents.push(CheckpointVmdkExtent {
            backing,
            sectors: extent.sectors,
            file_offset: extent.file_offset,
        });
    }
    if layer != layers.len() || layer == 0 {
        return Err(invalid(
            "VMDK immutable layer inventory does not match backing files",
        ));
    }
    Ok(CheckpointVmdk { backings, extents })
}

impl CheckpointVmdk {
    pub(in crate::sandbox::checkpoint_restore) fn helper_paths(
        &self,
        restore_dir: &Path,
        position: usize,
    ) -> Vec<PathBuf> {
        self.backings
            .iter()
            .enumerate()
            .filter(|(_, backing)| matches!(backing, VmdkBacking::Artifact { .. }))
            .map(|(index, _)| restore_dir.join(helper_name(position, index)))
            .collect()
    }

    fn resolve_backings(
        &self,
        layers: &[ImmutableLayerOption],
        checkpoint_root: &Path,
        restore_dir: &Path,
        position: usize,
    ) -> Result<Vec<PathBuf>> {
        let mut paths = Vec::with_capacity(self.backings.len());
        let mut next_layer = 0;
        for (index, backing) in self.backings.iter().enumerate() {
            let path = match backing {
                VmdkBacking::Layer {
                    layer,
                    size,
                    sha256,
                } => {
                    let identity = layers
                        .get(*layer)
                        .ok_or_else(|| invalid("VMDK immutable layer resolution is missing"))?;
                    let path = PathBuf::from(&identity.path);
                    if *layer != next_layer
                        || *size != identity.size
                        || *sha256 != identity.sha256.to_lowercase()
                        || inspect_backing(&path, true)? != *size
                    {
                        return Err(invalid(format!(
                            "VMDK immutable layer {layer} does not match checkpoint"
                        )));
                    }
                    next_layer += 1;
                    path
                }
                VmdkBacking::Artifact { file, size } => {
                    let name = helper_name(position, index);
                    if *file != format!("{WORKLOAD_CHECKPOINT_STORAGE}/{name}") || *size == 0 {
                        return Err(invalid("invalid VMDK helper artifact"));
                    }
                    let source = checkpoint_root.join(file);
                    if inspect_backing(&source, true)? != *size {
                        return Err(invalid("VMDK helper artifact size does not match"));
                    }
                    restore_dir.join(name)
                }
            };
            paths.push(path);
        }
        if next_layer != layers.len() || next_layer == 0 {
            return Err(invalid(
                "VMDK immutable layer resolution contains unknown layers",
            ));
        }
        Ok(paths)
    }

    pub(super) fn restore(
        &self,
        layers: &[ImmutableLayerOption],
        checkpoint_root: &Path,
        restore_dir: &Path,
        position: usize,
    ) -> Result<VmdkConfig> {
        let paths = self.resolve_backings(layers, checkpoint_root, restore_dir, position)?;
        let mut used = HashSet::new();
        let mut config = VmdkConfig::default();
        for extent in &self.extents {
            let path = paths
                .get(extent.backing)
                .ok_or_else(|| invalid("VMDK extent references an unknown backing"))?;
            if extent.sectors == 0 {
                return Err(invalid("VMDK checkpoint extent is empty"));
            }
            config.push_extent(&path.to_string_lossy(), extent.sectors, extent.file_offset);
            used.insert(extent.backing);
        }
        let layout = validate_vmdk_layout(&config)?;
        if used.len() != self.backings.len() {
            return Err(invalid("VMDK checkpoint contains unused backings"));
        }
        for (index, backing) in self.backings.iter().enumerate() {
            let size = match backing {
                VmdkBacking::Layer { size, .. } | VmdkBacking::Artifact { size, .. } => *size,
            };
            let required = layout
                .required_sectors_for(&paths[index].to_string_lossy())
                .context("VMDK backing is absent from restored layout")?;
            if required > size / 512 {
                return Err(invalid("VMDK checkpoint extent exceeds its backing"));
            }
        }
        for (index, backing) in self.backings.iter().enumerate() {
            if let VmdkBacking::Artifact { file, size } = backing {
                copy_helper(&checkpoint_root.join(file), paths[index].clone(), *size)?;
            }
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn fixture(root: &Path) -> (VmdkConfig, Vec<PathBuf>, Vec<ImmutableLayerOption>) {
        let helper = root.join("gpt-head");
        let layer = root.join("layer.erofs");
        fs::write(&helper, vec![0x11; 512]).unwrap();
        fs::write(&layer, vec![0x22; 1024]).unwrap();
        fs::set_permissions(&layer, fs::Permissions::from_mode(0o444)).unwrap();
        let mut config = VmdkConfig::default();
        config.push_extent(helper.to_str().unwrap(), 1, 0);
        config.push_extent(layer.to_str().unwrap(), 1, 0);
        config.push_extent(layer.to_str().unwrap(), 1, 1);
        let layers = vec![ImmutableLayerOption {
            path: layer.to_str().unwrap().into(),
            size: 1024,
            sha256: "a".repeat(64),
        }];
        (config, vec![helper], layers)
    }

    #[test]
    fn source_validation_is_clh_readonly_and_extent_aware() {
        let root = tempfile::tempdir().unwrap();
        let (layout, _, _) = fixture(root.path());
        let mut config = BlockConfigModern {
            path_on_host: root.path().join("absent.vmdk").to_str().unwrap().into(),
            source: BlockSourceFormat::Vmdk(layout),
            is_readonly: true,
            driver_option: KATA_BLK_DEV_TYPE.into(),
            ..Default::default()
        };
        validate_source(&config, HYPERVISOR_NAME_CH).unwrap();
        let descriptor = std::mem::replace(&mut config.path_on_host, "relative.vmdk".into());
        assert!(validate_source(&config, HYPERVISOR_NAME_CH).is_err());
        config.path_on_host = descriptor;
        for hypervisor in [
            hypervisor::HYPERVISOR_QEMU,
            hypervisor::HYPERVISOR_DRAGONBALL,
        ] {
            assert!(validate_source(&config, hypervisor).is_err());
        }
        config.is_readonly = false;
        assert!(validate_source(&config, HYPERVISOR_NAME_CH).is_err());
        config.is_readonly = true;
        if let BlockSourceFormat::Vmdk(layout) = &mut config.source {
            layout.extents[1].sectors = 3;
        }
        assert!(validate_source(&config, HYPERVISOR_NAME_CH).is_err());
    }

    #[test]
    fn capture_requires_exact_layer_inventory_and_explicit_helper_ownership() {
        let root = tempfile::tempdir().unwrap();
        let (config, helpers, layers) = fixture(root.path());
        let snapshot = root.path().join("snapshot");
        fs::create_dir(&snapshot).unwrap();
        fs::create_dir(snapshot.join(WORKLOAD_CHECKPOINT_STORAGE)).unwrap();
        assert!(checkpoint(&config, &[], &layers, &snapshot, 0).is_err());
        assert!(checkpoint(&config, &helpers, &[], &snapshot, 0).is_err());
    }

    #[test]
    fn qemu_vmdk_rejection_names_migration_and_does_not_change_raw_support() {
        let error = validate_hypervisor(hypervisor::HYPERVISOR_QEMU).unwrap_err();
        assert!(matches!(error.downcast_ref::<CommonError>(),
            Some(CommonError::SandboxOperationUnsupported(message)) if message.contains("blocks VM migration")));
        validate_source(&BlockConfigModern::default(), hypervisor::HYPERVISOR_QEMU).unwrap();
    }

    #[test]
    fn restore_rejects_invalid_backings_and_layout_before_copying_helpers() {
        for case in 0..11 {
            let root = tempfile::tempdir().unwrap();
            let (config, helpers, mut layers) = fixture(root.path());
            let snapshot = root.path().join("snapshot");
            let restore = root.path().join("restore");
            fs::create_dir(&snapshot).unwrap();
            fs::create_dir(snapshot.join(WORKLOAD_CHECKPOINT_STORAGE)).unwrap();
            fs::create_dir(&restore).unwrap();
            let mut saved = checkpoint(&config, &helpers, &layers, &snapshot, 0).unwrap();
            match case {
                0 => layers.clear(),
                1 => layers[0].sha256 = "b".repeat(64),
                2 => layers[0].size += 512,
                3 => layers.push(layers[0].clone()),
                4 => saved.extents[0].backing = usize::MAX,
                5 => saved.extents[0].sectors = 0,
                6 => saved.extents[1].file_offset = u64::MAX,
                7 => {
                    if let VmdkBacking::Artifact { file, .. } = &mut saved.backings[0] {
                        *file = "../outside".into();
                    }
                }
                8 => {
                    let link = root.path().join("symlink");
                    symlink(&layers[0].path, &link).unwrap();
                    layers[0].path = link.to_str().unwrap().into();
                }
                9 => {
                    fs::set_permissions(&layers[0].path, fs::Permissions::from_mode(0o644))
                        .unwrap();
                }
                _ => saved.extents[1].sectors = 3,
            }
            assert!(
                saved.restore(&layers, &snapshot, &restore, 0).is_err(),
                "case {}",
                case
            );
            assert_eq!(fs::read_dir(&restore).unwrap().count(), 0, "case {case}");
        }
    }
}
