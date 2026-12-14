// Copyright (c) 2026 Ant Group
//
// SPDX-License-Identifier: Apache-2.0

use super::super::{
    manifest::{CheckpointRootfs, CheckpointTask, ImmutableRootfs, WORKLOAD_CHECKPOINT_STORAGE},
    sparse::{decode_sparse_artifact, encode_sparse_artifact, SparseMeta, SPARSE_FORMAT},
};
use super::{run_artifact_worker, vmdk};
use anyhow::{Context, Result};
use common::{error::Error as CommonError, types::SandboxCheckpointTask};
use hypervisor::{BlockConfigModern, BlockDeviceAio, BlockDeviceModern, BlockSourceFormat};
use serde::Deserialize;
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Instant,
};

pub(in crate::sandbox::checkpoint_restore) const IMMUTABLE_ROOTFS_OPTION: &str =
    "io.katacontainers.checkpoint.rootfs.immutable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImmutableRootfsOption {
    checkpoint_key: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    layers: Option<Vec<ImmutableLayerOption>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImmutableLayerOption {
    pub(super) path: String,
    pub(super) size: u64,
    pub(super) sha256: String,
}

fn valid_identity(size: u64, sha256: &str) -> bool {
    size != 0 && sha256.len() == 64 && sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl ImmutableRootfsOption {
    fn from_options(options: &HashMap<String, String>) -> Result<HashMap<String, Self>> {
        let Some(value) = options.get(IMMUTABLE_ROOTFS_OPTION) else {
            return Ok(HashMap::new());
        };

        let entries: Vec<ImmutableRootfsOption> = serde_json::from_str(value).map_err(|err| {
            CommonError::InvalidSandboxOperation(format!(
                "decode immutable rootfs inventory: {err}"
            ))
        })?;
        let mut result = HashMap::with_capacity(entries.len());
        for entry in entries {
            let valid = match &entry.layers {
                None => valid_identity(entry.size, &entry.sha256),
                Some(layers) => {
                    let mut paths = std::collections::HashSet::new();
                    entry.path.is_empty()
                        && entry.size == 0
                        && entry.sha256.is_empty()
                        && !layers.is_empty()
                        && layers.iter().all(|layer| {
                            Path::new(&layer.path).is_absolute()
                                && valid_identity(layer.size, &layer.sha256)
                                && paths.insert(&layer.path)
                        })
                }
            };
            if entry.checkpoint_key.is_empty()
                || !valid
                || result.insert(entry.checkpoint_key.clone(), entry).is_some()
            {
                return Err(CommonError::InvalidSandboxOperation(
                    "invalid or duplicate immutable rootfs inventory".to_string(),
                )
                .into());
            }
        }

        Ok(result)
    }
}

fn rootfs_artifact_name(task_count: usize, position: usize) -> String {
    if task_count == 1 {
        "rootfs-base.sparse".to_string()
    } else {
        format!("rootfs-{position}-base.sparse")
    }
}

fn flush_managed_rootfs(source: &Path) -> Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(source)
        .context(format!(
            "open managed rootfs block file {} for flush",
            source.display()
        ))?
        .sync_all()
        .with_context(|| format!("flush managed rootfs block file {}", source.display()))?;

    Ok(())
}

/// Inputs for saving managed task rootfs devices into a checkpoint.
pub(in crate::sandbox::checkpoint_restore) struct RootfsCheckpoint<'a> {
    pub(in crate::sandbox::checkpoint_restore) checkpoint_root: &'a Path,
    pub(in crate::sandbox::checkpoint_restore) tasks: &'a [SandboxCheckpointTask],
    pub(in crate::sandbox::checkpoint_restore) options: &'a HashMap<String, String>,
    pub(in crate::sandbox::checkpoint_restore) blocks: Vec<BlockDeviceModern>,
}

impl RootfsCheckpoint<'_> {
    pub(in crate::sandbox::checkpoint_restore) fn write(mut self) -> Result<Vec<CheckpointRootfs>> {
        let checkpoint_root = self.checkpoint_root;
        let tasks = self.tasks;
        let options = self.options;
        let blocks = std::mem::take(&mut self.blocks);
        let mut blocks_by_id = blocks
            .into_iter()
            .map(|block| (block.device_id.clone(), block))
            .collect::<HashMap<_, _>>();

        let storage_dir = checkpoint_root.join(WORKLOAD_CHECKPOINT_STORAGE);
        fs::create_dir(&storage_dir).context("create checkpoint rootfs storage directory")?;

        let mut immutable_options = ImmutableRootfsOption::from_options(options)?;
        let task_count = tasks.len();
        let mut artifacts = Vec::with_capacity(task_count);

        for (position, task) in tasks.iter().enumerate() {
            artifacts.push(self.write_task(
                task,
                position,
                &mut blocks_by_id,
                &mut immutable_options,
            )?);
        }

        if !immutable_options.is_empty() {
            return Err(CommonError::InvalidSandboxOperation(
                "immutable rootfs inventory contains unknown tasks".to_string(),
            )
            .into());
        }

        fs::File::open(&storage_dir)?.sync_all()?;

        Ok(artifacts)
    }

    fn write_task(
        &self,
        task: &SandboxCheckpointTask,
        position: usize,
        blocks_by_id: &mut HashMap<String, BlockDeviceModern>,
        immutable_options: &mut HashMap<String, ImmutableRootfsOption>,
    ) -> Result<CheckpointRootfs> {
        let checkpoint_root = self.checkpoint_root;
        let task_count = self.tasks.len();
        if task.rootfs_device_ids.is_empty() || task.rootfs_device_ids.len() > 2 {
            return Err(CommonError::SandboxOperationUnsupported(format!(
                "checkpoint task {} requires one writable rootfs and at most one immutable lower",
                task.task_id
            ))
            .into());
        }

        let mut task_blocks = Vec::with_capacity(task.rootfs_device_ids.len());
        for device_id in &task.rootfs_device_ids {
            let Some(block) = blocks_by_id.remove(device_id) else {
                return Err(CommonError::SandboxOperationPrecondition(format!(
                    "checkpoint task {} rootfs device {} is absent",
                    task.task_id, device_id
                ))
                .into());
            };
            task_blocks.push(block);
        }

        let writable_position = task_blocks
            .iter()
            .position(|block| !block.config.is_readonly)
            .ok_or_else(|| {
                CommonError::SandboxOperationPrecondition(format!(
                    "checkpoint task {} has no writable rootfs device",
                    task.task_id
                ))
            })?;

        if task_blocks
            .iter()
            .filter(|block| !block.config.is_readonly)
            .count()
            != 1
        {
            return Err(CommonError::SandboxOperationUnsupported(format!(
                "checkpoint task {} has multiple writable rootfs devices",
                task.task_id
            ))
            .into());
        }

        let block = task_blocks.remove(writable_position);
        let immutable_lower = match task_blocks.pop() {
            None => {
                if immutable_options.remove(&task.checkpoint_key).is_some() {
                    return Err(CommonError::InvalidSandboxOperation(format!(
                        "task {} supplied immutable rootfs identity without a readonly device",
                        task.task_id
                    ))
                    .into());
                }
                None
            }
            Some(lower) if lower.config.is_readonly => {
                let identity = immutable_options
                    .remove(&task.checkpoint_key)
                    .ok_or_else(|| {
                        CommonError::InvalidSandboxOperation(format!(
                            "task {} is missing immutable rootfs identity",
                            task.task_id
                        ))
                    })?;

                let vmdk = self.checkpoint_lower(&lower.config, &identity, task, position)?;

                Some(ImmutableRootfs {
                    device_id: lower.device_id,
                    index: lower.config.index,
                    driver_option: lower.config.driver_option,
                    virt_path: lower.config.virt_path,
                    is_direct: lower.config.is_direct,
                    discard_unmap: lower.config.discard_unmap,
                    aio: lower.config.blkdev_aio.to_string(),
                    queue_size: lower.config.queue_size,
                    num_queues: lower.config.num_queues,
                    logical_sector_size: lower.config.logical_sector_size,
                    physical_sector_size: lower.config.physical_sector_size,
                    serial_override: lower.config.serial_override,
                    size: identity.size,
                    sha256: identity.sha256.to_lowercase(),
                    vmdk,
                })
            }

            Some(_) => {
                return Err(CommonError::SandboxOperationUnsupported(format!(
                    "checkpoint task {} has multiple writable rootfs devices",
                    task.task_id
                ))
                .into())
            }
        };

        let source = Path::new(&block.config.path_on_host);
        let metadata = fs::symlink_metadata(source)?;

        if !source.is_absolute()
            || metadata.file_type().is_symlink()
            || !metadata.is_file()
            || !matches!(block.config.source, BlockSourceFormat::Raw)
        {
            return Err(CommonError::SandboxOperationPrecondition(format!(
                "managed rootfs block file {} is not a regular raw file",
                source.display()
            ))
            .into());
        }

        flush_managed_rootfs(source)?;

        let relative = format!(
            "{WORKLOAD_CHECKPOINT_STORAGE}/{}",
            rootfs_artifact_name(task_count, position)
        );
        let destination = checkpoint_root.join(&relative);
        let partial = destination.with_extension("sparse.partial");

        let encode_started = Instant::now();
        let encoded = match encode_sparse_artifact(source, &partial) {
            Ok(encoded) => encoded,
            Err(err) => {
                let _ = fs::remove_file(&partial);
                return Err(err);
            }
        };

        fs::rename(&partial, &destination)?;
        debug!(
            sl!(),
            "encoded canonical sparse rootfs artifact";
            "logical_bytes" => encoded.logical_size,
            "encoded_bytes" => encoded.encoded_size,
            "non_zero_chunks" => encoded.non_zero_chunks,
            "candidate_chunks" => encoded.stats.candidate_chunks,
            "candidate_bytes" => encoded.stats.candidate_bytes,
            "written_bytes" => encoded.stats.written_bytes,
            "elapsed_us" => encode_started.elapsed().as_micros(),
        );

        Ok(CheckpointRootfs {
            checkpoint_key: task.checkpoint_key.clone(),
            file: relative,
            format: SPARSE_FORMAT.to_string(),
            device_id: block.device_id.clone(),
            index: block.config.index,
            driver_option: block.config.driver_option.clone(),
            virt_path: block.config.virt_path.clone(),
            is_direct: block.config.is_direct,
            discard_unmap: block.config.discard_unmap,
            aio: block.config.blkdev_aio.to_string(),
            queue_size: block.config.queue_size,
            num_queues: block.config.num_queues,
            logical_sector_size: block.config.logical_sector_size,
            physical_sector_size: block.config.physical_sector_size,
            serial_override: block.config.serial_override.clone(),
            logical_size: encoded.logical_size,
            encoded_size: encoded.encoded_size,
            immutable_lower,
        })
    }

    fn checkpoint_lower(
        &self,
        config: &BlockConfigModern,
        identity: &ImmutableRootfsOption,
        task: &SandboxCheckpointTask,
        position: usize,
    ) -> Result<Option<super::super::manifest::CheckpointVmdk>> {
        match (&config.source, &identity.layers) {
            (BlockSourceFormat::Vmdk(layout), Some(layers)) => vmdk::checkpoint(
                layout,
                &task.rootfs_helper_paths,
                layers,
                self.checkpoint_root,
                position,
            )
            .map(Some),
            (BlockSourceFormat::Raw, None) => {
                let source = Path::new(&config.path_on_host);
                let metadata = fs::symlink_metadata(source)
                    .context(format!("inspect immutable rootfs {}", source.display()))?;
                if !source.is_absolute()
                    || metadata.file_type().is_symlink()
                    || !metadata.is_file()
                    || metadata.len() != identity.size
                    || metadata.permissions().mode() & 0o222 != 0
                    || !identity.path.is_empty()
                {
                    return Err(CommonError::InvalidSandboxOperation(format!(
                        "task {} immutable rootfs identity is invalid",
                        task.task_id
                    ))
                    .into());
                }
                Ok(None)
            }
            _ => Err(CommonError::InvalidSandboxOperation(
                "immutable rootfs identity does not match its source format".into(),
            )
            .into()),
        }
    }
}

/// Inputs for decoding rootfs artifacts and rebuilding their device configurations.
pub(in crate::sandbox::checkpoint_restore) struct RootfsRestore<'a> {
    pub(in crate::sandbox::checkpoint_restore) checkpoint_root: &'a Path,
    pub(in crate::sandbox::checkpoint_restore) tasks: &'a [CheckpointTask],
    pub(in crate::sandbox::checkpoint_restore) options: &'a HashMap<String, String>,
    pub(in crate::sandbox::checkpoint_restore) rootfs: &'a [CheckpointRootfs],
    pub(in crate::sandbox::checkpoint_restore) restore_dir: &'a Path,
    pub(in crate::sandbox::checkpoint_restore) sync_private_copy: bool,
}

impl RootfsRestore<'_> {
    pub(in crate::sandbox::checkpoint_restore) async fn restore(
        self,
    ) -> Result<Vec<BlockDeviceModern>> {
        let tasks = self.tasks;
        let options = self.options;
        let rootfs = self.rootfs;
        let restore_dir = self.restore_dir;
        if rootfs.len() != tasks.len() {
            return Err(CommonError::InvalidSandboxOperation(
                "restore rootfs inventory does not match tasks".to_string(),
            )
            .into());
        }

        let tasks = tasks
            .iter()
            .map(|task| (task.checkpoint_key.as_str(), task))
            .collect::<HashMap<_, _>>();

        let mut immutable_options = ImmutableRootfsOption::from_options(options)?;
        let mut blocks = Vec::with_capacity(rootfs.len() * 2);

        for (position, artifact) in rootfs.iter().enumerate() {
            let task = tasks.get(artifact.checkpoint_key.as_str()).ok_or_else(|| {
                CommonError::InvalidSandboxOperation(format!(
                    "rootfs checkpoint key {} has no restored task",
                    artifact.checkpoint_key
                ))
            })?;
            self.restore_one(
                artifact,
                position,
                task,
                &mut immutable_options,
                &mut blocks,
            )
            .await?;
        }

        if !immutable_options.is_empty() {
            return Err(CommonError::InvalidSandboxOperation(
                "immutable rootfs resolution contains unknown tasks".to_string(),
            )
            .into());
        }

        fs::File::open(restore_dir)?.sync_all()?;

        Ok(blocks)
    }

    async fn restore_one(
        &self,
        artifact: &CheckpointRootfs,
        position: usize,
        task: &CheckpointTask,
        immutable_options: &mut HashMap<String, ImmutableRootfsOption>,
        blocks: &mut Vec<BlockDeviceModern>,
    ) -> Result<()> {
        let checkpoint_root = self.checkpoint_root;
        let restore_dir = self.restore_dir;
        let sync_private_copy = self.sync_private_copy;
        let task_count = self.rootfs.len();
        let expected = format!(
            "{WORKLOAD_CHECKPOINT_STORAGE}/{}",
            rootfs_artifact_name(task_count, position)
        );

        if artifact.file != expected
            || artifact.format != SPARSE_FORMAT
            || task.checkpoint_key.is_empty()
        {
            return Err(CommonError::InvalidSandboxOperation(
                "invalid rootfs artifact path or task key".to_string(),
            )
            .into());
        }

        let source = checkpoint_root.join(&artifact.file);
        let metadata = fs::symlink_metadata(&source)?;

        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.permissions().mode() & 0o222 != 0
        {
            return Err(CommonError::InvalidSandboxOperation(format!(
                "checkpoint rootfs artifact {} is invalid",
                source.display()
            ))
            .into());
        }

        let private = if task_count == 1 {
            restore_dir.join("rootfs.raw")
        } else {
            restore_dir.join(format!("rootfs-{position}.raw"))
        };

        let source_clone = source.clone();
        let private_clone = private.clone();
        let encoded_size = artifact.encoded_size;
        let logical_size = artifact.logical_size;

        run_artifact_worker(move || {
            let decode_started = Instant::now();
            let decoded = decode_sparse_artifact(
                &source_clone,
                &private_clone,
                SparseMeta {
                    encoded_size,
                    logical_size,
                },
                0o600,
                sync_private_copy,
            )?;

            debug!(
                sl!(),
                "decoded canonical sparse rootfs artifact";
                "logical_bytes" => logical_size,
                "encoded_bytes" => encoded_size,
                "records" => decoded.records,
                "written_bytes" => decoded.written_bytes,
                "elapsed_us" => decode_started.elapsed().as_micros(),
            );

            Ok(())
        })
        .await?;

        let block = BlockDeviceModern {
            device_id: artifact.device_id.clone(),
            config: BlockConfigModern {
                path_on_host: private.display().to_string(),
                is_readonly: false,
                discard_unmap: artifact.discard_unmap,
                source: BlockSourceFormat::Raw,
                is_direct: artifact.is_direct,
                index: artifact.index,
                blkdev_aio: BlockDeviceAio::new(&artifact.aio),
                driver_option: artifact.driver_option.clone(),
                virt_path: artifact.virt_path.clone(),
                queue_size: artifact.queue_size,
                num_queues: artifact.num_queues,
                logical_sector_size: artifact.logical_sector_size,
                physical_sector_size: artifact.physical_sector_size,
                serial_override: artifact.serial_override.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        blocks.push(block);

        if let Some(lower) = &artifact.immutable_lower {
            let identity = immutable_options
                .remove(&artifact.checkpoint_key)
                .ok_or_else(|| {
                    CommonError::InvalidSandboxOperation(format!(
                        "rootfs {} is missing immutable lower resolution",
                        artifact.checkpoint_key
                    ))
                })?;

            let (path_on_host, source) = self.restore_lower(lower, &identity, position).await?;

            blocks.push(BlockDeviceModern {
                device_id: lower.device_id.clone(),
                config: BlockConfigModern {
                    path_on_host,
                    is_readonly: true,
                    discard_unmap: lower.discard_unmap,
                    source,
                    is_direct: lower.is_direct,
                    index: lower.index,
                    blkdev_aio: BlockDeviceAio::new(&lower.aio),
                    driver_option: lower.driver_option.clone(),
                    virt_path: lower.virt_path.clone(),
                    queue_size: lower.queue_size,
                    num_queues: lower.num_queues,
                    logical_sector_size: lower.logical_sector_size,
                    physical_sector_size: lower.physical_sector_size,
                    serial_override: lower.serial_override.clone(),
                    ..Default::default()
                },
                ..Default::default()
            });
        }
        Ok(())
    }

    async fn restore_lower(
        &self,
        lower: &ImmutableRootfs,
        identity: &ImmutableRootfsOption,
        position: usize,
    ) -> Result<(String, BlockSourceFormat)> {
        match (&lower.vmdk, &identity.layers) {
            (Some(layout), Some(layers)) if lower.size == 0 && lower.sha256.is_empty() => {
                let layout = layout.clone();
                let layers = layers.clone();
                let checkpoint_root = self.checkpoint_root.to_path_buf();
                let restore_dir = self.restore_dir.to_path_buf();
                let config = run_artifact_worker(move || {
                    layout.restore(&layers, &checkpoint_root, &restore_dir, position)
                })
                .await?;
                let path = self
                    .restore_dir
                    .join(format!("rootfs-{position}-lower.vmdk"));
                Ok((
                    path.to_string_lossy().into_owned(),
                    BlockSourceFormat::Vmdk(config),
                ))
            }
            (None, None) => {
                let source = Path::new(&identity.path);
                let metadata = fs::symlink_metadata(source)?;
                if !source.is_absolute()
                    || metadata.file_type().is_symlink()
                    || !metadata.is_file()
                    || metadata.permissions().mode() & 0o222 != 0
                    || metadata.len() != lower.size
                    || identity.size != lower.size
                    || identity.sha256.to_lowercase() != lower.sha256
                {
                    return Err(CommonError::InvalidSandboxOperation(
                        "immutable lower does not match checkpoint".into(),
                    )
                    .into());
                }
                Ok((identity.path.clone(), BlockSourceFormat::Raw))
            }
            _ => Err(CommonError::InvalidSandboxOperation(
                "immutable lower resolution does not match its source format".into(),
            )
            .into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kata_types::{
        gpt_disk::{generate_gpt_metadata, ErofsLayer},
        vmdk::VmdkConfig,
    };
    use std::convert::TryFrom;

    fn file_identity(path: &Path) -> serde_json::Value {
        let contents = fs::read(path).unwrap();
        let digest = ring::digest::digest(&ring::digest::SHA256, &contents);
        let sha256: String = digest
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        serde_json::json!({"path": path, "size": contents.len(), "sha256": sha256})
    }

    fn virtual_disk(config: &BlockConfigModern) -> Vec<u8> {
        let BlockSourceFormat::Vmdk(layout) = &config.source else {
            panic!("expected a VMDK disk");
        };
        let mut disk = Vec::new();
        for extent in &layout.extents {
            let contents = fs::read(&extent.path_on_host).unwrap();
            let start = usize::try_from(extent.file_offset * 512).unwrap();
            let length = usize::try_from(extent.sectors * 512).unwrap();
            disk.extend_from_slice(&contents[start..start + length]);
        }
        disk
    }

    fn layered_disk(
        source: &Path,
    ) -> (
        BlockConfigModern,
        Vec<std::path::PathBuf>,
        serde_json::Value,
    ) {
        fs::create_dir(source).unwrap();
        let mut layers = Vec::new();
        for (index, contents) in [vec![0xa5; 4096], vec![0x5a; 8192]].iter().enumerate() {
            let path = source.join(format!("layer-{index}.erofs"));
            fs::write(&path, contents).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o444)).unwrap();
            layers.push(ErofsLayer {
                path: path.to_str().unwrap().into(),
                size_sectors: contents.len() as u64 / 512,
                snapshot_id: format!("source-snapshot-{index}"),
            });
        }
        let identities = layers
            .iter()
            .map(|layer| file_identity(Path::new(&layer.path)))
            .collect::<Vec<_>>();
        let (gpt, files) = generate_gpt_metadata("source", "app", layers, source).unwrap();
        let mut vmdk = VmdkConfig::default();
        vmdk.push_extent(files.head_path.to_str().unwrap(), files.head_sectors, 0);
        let mut helpers = vec![files.head_path];
        let mut end = files.head_sectors;
        for (index, partition) in gpt.partitions.iter().enumerate() {
            if partition.start_lba > end {
                let path = source.join(format!("pad-{index}"));
                let sectors = partition.start_lba - end;
                fs::write(&path, vec![0; usize::try_from(sectors * 512).unwrap()]).unwrap();
                vmdk.push_extent(path.to_str().unwrap(), sectors, 0);
                helpers.push(path);
            }
            // Repeated backing references exercise extent deduplication and offsets.
            vmdk.push_extent(&partition.layer.path, 1, 0);
            vmdk.push_extent(&partition.layer.path, partition.layer.size_sectors - 1, 1);
            end = partition.end_lba + 1;
        }
        (
            BlockConfigModern {
                path_on_host: source
                    .join("not-materialized.vmdk")
                    .to_str()
                    .unwrap()
                    .into(),
                source: BlockSourceFormat::Vmdk(vmdk),
                is_readonly: true,
                index: 4,
                driver_option: "blk".into(),
                virt_path: "/dev/vde".into(),
                ..Default::default()
            },
            helpers,
            serde_json::json!([{"checkpoint_key": "app", "layers": identities}]),
        )
    }

    #[tokio::test]
    async fn vmdk_rootfs_round_trip_relocates_layers_and_supports_chained_checkpoints() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let (lower, helpers, mut identities) = layered_disk(&source);
        assert!(!Path::new(&lower.path_on_host).exists());
        vmdk::validate_source(&lower, hypervisor::HYPERVISOR_NAME_CH).unwrap();
        let expected = virtual_disk(&lower);
        let writable = source.join("upper.raw");
        fs::write(&writable, vec![0x42; 4096]).unwrap();
        let mut blocks = vec![
            BlockDeviceModern {
                device_id: "upper".into(),
                config: BlockConfigModern {
                    path_on_host: writable.to_str().unwrap().into(),
                    index: 3,
                    driver_option: "blk".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            BlockDeviceModern {
                device_id: "lower".into(),
                config: lower,
                ..Default::default()
            },
        ];
        let mut task = SandboxCheckpointTask {
            checkpoint_key: "app".into(),
            task_id: "old-app".into(),
            rootfs_device_ids: vec!["upper".into(), "lower".into()],
            rootfs_helper_paths: helpers,
        };
        let relocated = directory.path().join("relocated");
        fs::create_dir(&relocated).unwrap();
        for generation in 0..2 {
            let checkpoint = directory.path().join(format!("checkpoint-{generation}"));
            let restore = directory.path().join(format!("restore-{generation}"));
            fs::create_dir(&checkpoint).unwrap();
            fs::create_dir(&restore).unwrap();
            let options = HashMap::from([(IMMUTABLE_ROOTFS_OPTION.into(), identities.to_string())]);
            let artifacts = RootfsCheckpoint {
                checkpoint_root: &checkpoint,
                tasks: &[task.clone()],
                options: &options,
                blocks,
            }
            .write()
            .unwrap();
            let serialized = serde_json::to_string(&artifacts).unwrap();
            assert!(!serialized.contains(source.to_str().unwrap()));
            let artifacts: Vec<CheckpointRootfs> = serde_json::from_str(&serialized).unwrap();

            if generation == 0 {
                for (index, layer) in identities[0]["layers"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .enumerate()
                {
                    let path = relocated.join(format!("new-snapshot-{index}.erofs"));
                    fs::copy(layer["path"].as_str().unwrap(), &path).unwrap();
                    layer["path"] = serde_json::json!(path);
                }

                fs::remove_dir_all(&source).unwrap();
            } else {
                // The second checkpoint owns its metadata independently of the first restore.
                for path in &task.rootfs_helper_paths {
                    fs::remove_file(path).unwrap();
                }
            }
            let options = HashMap::from([(IMMUTABLE_ROOTFS_OPTION.into(), identities.to_string())]);
            blocks = RootfsRestore {
                checkpoint_root: &checkpoint,
                tasks: &[CheckpointTask {
                    checkpoint_key: "app".into(),
                    task_id: task.task_id.clone(),
                }],
                options: &options,
                rootfs: &artifacts,
                restore_dir: &restore,
                sync_private_copy: true,
            }
            .restore()
            .await
            .unwrap();
            assert_eq!(
                fs::read(&blocks[0].config.path_on_host).unwrap(),
                vec![0x42; 4096]
            );
            assert_eq!(virtual_disk(&blocks[1].config), expected);
            assert_eq!(blocks[1].device_id, "lower");
            assert_eq!(blocks[1].config.index, 4);
            assert_eq!(blocks[1].config.virt_path, "/dev/vde");
            assert!(blocks[1].config.is_readonly);
            task.task_id = format!("restored-{generation}");
            task.rootfs_helper_paths = artifacts[0]
                .immutable_lower
                .as_ref()
                .unwrap()
                .vmdk
                .as_ref()
                .unwrap()
                .helper_paths(&restore, 0);
        }
    }

    #[tokio::test]
    async fn raw_lower_keeps_existing_identity_and_resolution_contract() {
        let directory = tempfile::tempdir().unwrap();
        let checkpoint = directory.path().join("checkpoint");
        let restore = directory.path().join("restore");
        fs::create_dir(&checkpoint).unwrap();
        fs::create_dir(&restore).unwrap();
        let upper = directory.path().join("upper");
        let lower = directory.path().join("lower");
        fs::write(&upper, vec![0x11; 4096]).unwrap();
        fs::write(&lower, vec![0x22; 4096]).unwrap();
        fs::set_permissions(&lower, fs::Permissions::from_mode(0o444)).unwrap();
        let mut identity = file_identity(&lower);
        identity["checkpoint_key"] = serde_json::json!("app");
        identity["path"] = serde_json::json!("");
        let options = HashMap::from([(
            IMMUTABLE_ROOTFS_OPTION.into(),
            serde_json::json!([identity.clone()]).to_string(),
        )]);
        let task = SandboxCheckpointTask {
            checkpoint_key: "app".into(),
            task_id: "old-app".into(),
            rootfs_device_ids: vec!["upper".into(), "lower".into()],
            rootfs_helper_paths: Vec::new(),
        };
        let blocks = vec![
            BlockDeviceModern {
                device_id: "upper".into(),
                config: BlockConfigModern {
                    path_on_host: upper.to_str().unwrap().into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            BlockDeviceModern {
                device_id: "lower".into(),
                config: BlockConfigModern {
                    path_on_host: lower.to_str().unwrap().into(),
                    is_readonly: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        let artifacts = RootfsCheckpoint {
            checkpoint_root: &checkpoint,
            tasks: &[task],
            options: &options,
            blocks,
        }
        .write()
        .unwrap();
        let mut legacy = serde_json::to_value(&artifacts).unwrap();
        legacy[0]["immutable_lower"]
            .as_object_mut()
            .unwrap()
            .remove("vmdk");
        let artifacts: Vec<CheckpointRootfs> = serde_json::from_value(legacy).unwrap();
        let resolved = directory.path().join("resolved-lower");
        fs::rename(&lower, &resolved).unwrap();
        identity["path"] = serde_json::json!(resolved);
        let options = HashMap::from([(
            IMMUTABLE_ROOTFS_OPTION.into(),
            serde_json::json!([identity]).to_string(),
        )]);
        let blocks = RootfsRestore {
            checkpoint_root: &checkpoint,
            tasks: &[CheckpointTask {
                checkpoint_key: "app".into(),
                task_id: "old-app".into(),
            }],
            options: &options,
            rootfs: &artifacts,
            restore_dir: &restore,
            sync_private_copy: true,
        }
        .restore()
        .await
        .unwrap();
        assert_eq!(blocks[1].config.source, BlockSourceFormat::Raw);
        assert_eq!(Path::new(&blocks[1].config.path_on_host), resolved);
    }

    #[tokio::test]
    async fn rootfs_round_trip_uses_only_artifact_inputs() {
        let directory = tempfile::tempdir().unwrap();
        let checkpoint_root = directory.path().join("checkpoint");
        let restore_root = directory.path().join("restore");
        fs::create_dir(&checkpoint_root).unwrap();
        fs::create_dir(&restore_root).unwrap();
        let source = directory.path().join("writable.raw");
        let mut contents = vec![0; 128 * 1024];
        contents[65536..65548].copy_from_slice(b"rootfs-state");
        fs::write(&source, &contents).unwrap();
        let tasks = vec![SandboxCheckpointTask {
            checkpoint_key: "app".into(),
            task_id: "old-app".into(),
            rootfs_device_ids: vec!["rootfs-device".into()],
            rootfs_helper_paths: Vec::new(),
        }];
        let block = BlockDeviceModern {
            device_id: "rootfs-device".into(),
            config: BlockConfigModern {
                path_on_host: source.display().to_string(),
                source: BlockSourceFormat::Raw,
                index: 3,
                driver_option: "virtio-blk".into(),
                virt_path: "/dev/vdd".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let options = HashMap::new();
        let artifacts = RootfsCheckpoint {
            checkpoint_root: &checkpoint_root,
            tasks: &tasks,
            options: &options,
            blocks: vec![block],
        }
        .write()
        .unwrap();

        let error = RootfsRestore {
            checkpoint_root: &checkpoint_root,
            tasks: &[],
            options: &options,
            rootfs: &artifacts,
            restore_dir: &restore_root,
            sync_private_copy: true,
        }
        .restore()
        .await
        .expect_err("task inventory mismatch must fail");
        assert!(matches!(
            error.downcast_ref::<CommonError>(),
            Some(CommonError::InvalidSandboxOperation(message))
                if message == "restore rootfs inventory does not match tasks"
        ));
        assert!(!restore_root.join("rootfs.raw").exists());

        let restored = RootfsRestore {
            checkpoint_root: &checkpoint_root,
            tasks: &[CheckpointTask {
                checkpoint_key: "app".into(),
                task_id: "old-app".into(),
            }],
            options: &options,
            rootfs: &artifacts,
            restore_dir: &restore_root,
            sync_private_copy: true,
        }
        .restore()
        .await
        .unwrap();
        assert_eq!(restored.len(), 1);
        let block = &restored[0];
        assert_eq!(block.device_id, "rootfs-device");
        assert_eq!(block.config.index, 3);
        assert_eq!(block.config.driver_option, "virtio-blk");
        assert_eq!(block.config.virt_path, "/dev/vdd");
        assert!(!block.config.is_readonly);
        assert_eq!(fs::read(&block.config.path_on_host).unwrap(), contents);
    }

    #[test]
    fn immutable_rootfs_inventory_is_strict_and_keyed() {
        let mut options = HashMap::new();
        options.insert(
            IMMUTABLE_ROOTFS_OPTION.to_string(),
            format!(
                r#"[{{"checkpoint_key":"app","size":4096,"sha256":"{}"}}]"#,
                "a".repeat(64)
            ),
        );
        let entries = ImmutableRootfsOption::from_options(&options).unwrap();
        let entry = entries.get("app").unwrap();
        assert_eq!(entry.size, 4096);
        assert!(entry.path.is_empty());

        options.insert(
            IMMUTABLE_ROOTFS_OPTION.to_string(),
            r#"[{"checkpoint_key":"app","size":4096,"sha256":"bad"}]"#.to_string(),
        );
        assert!(ImmutableRootfsOption::from_options(&options).is_err());
    }

    #[test]
    fn vmdk_identity_inventory_rejects_mixed_duplicate_and_invalid_layers() {
        let identity = serde_json::json!({"checkpoint_key": "app", "layers": [
            {"path": "/layers/first", "size": 4096, "sha256": "a".repeat(64)}
        ]});
        for case in 0..5 {
            let mut value = identity.clone();
            match case {
                0 => value["sha256"] = serde_json::json!("b".repeat(64)),
                1 => value["layers"][0]["path"] = serde_json::json!("relative"),
                2 => value["layers"][0]["size"] = serde_json::json!(0),
                3 => value["layers"] = serde_json::json!([]),
                _ => value["layers"]
                    .as_array_mut()
                    .unwrap()
                    .push(identity["layers"][0].clone()),
            }
            let options = HashMap::from([(
                IMMUTABLE_ROOTFS_OPTION.into(),
                serde_json::json!([value]).to_string(),
            )]);
            assert!(
                ImmutableRootfsOption::from_options(&options).is_err(),
                "case {}",
                case
            );
        }
    }

    #[test]
    fn managed_rootfs_flushes_a_regular_file() {
        let directory = tempfile::tempdir().unwrap();
        let rootfs = directory.path().join("rootfs.raw");
        fs::write(&rootfs, b"rootfs contents").unwrap();

        flush_managed_rootfs(&rootfs).unwrap();
    }
}
