// Copyright (c) 2026 Ant Group
//
// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;

use anyhow::{Context, Result};
use common::error::Error as CommonError;
use common::types::{
    CheckpointSandboxRequest, PrepareRestoreOptions, RestoreSandboxRequest, RestoredSandboxTask,
};
use hypervisor::device::DeviceType;
use hypervisor::{
    self, BlockDeviceModern, VmResourceTopology, KATA_BLK_DEV_TYPE, VIRTIO_BLOCK_MMIO,
    VIRTIO_BLOCK_PCI,
};
use kata_types::config::hypervisor::Hypervisor as HypervisorConfig;
use resource::ResourceManager;
use serde::Deserialize;

use crate::sandbox::StartMode;

use super::artifacts::{rootfs, vm, vmdk};
use super::identity::{uses_source_layout, RUNTIME_ASSET_IDENTITY_OPTION};
use super::manifest::{
    CheckpointManifest, CheckpointRootfs, ImmutableRootfsSource, VmdkBacking,
    WORKLOAD_CHECKPOINT_MANIFEST, WORKLOAD_CHECKPOINT_STATE, WORKLOAD_CHECKPOINT_STORAGE,
};
use super::PendingRestore;

const IMMUTABLE_ROOTFS_RESOLUTION_OPTION: &str = "io.katacontainers.checkpoint.rootfs.immutable";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImmutableRootfsResolutionOption {
    checkpoint_key: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    layers: Option<Vec<String>>,
}

pub(super) fn immutable_rootfs_resolutions(
    options: &HashMap<String, String>,
) -> Result<Option<HashMap<String, rootfs::ImmutableRootfsResolution>>> {
    let Some(value) = options.get(IMMUTABLE_ROOTFS_RESOLUTION_OPTION) else {
        return Ok(None);
    };

    let entries: Vec<ImmutableRootfsResolutionOption> =
        serde_json::from_str(value).map_err(|err| {
            CommonError::InvalidSandboxOperation(format!(
                "decode immutable rootfs resolutions: {err}"
            ))
        })?;
    let mut result = HashMap::with_capacity(entries.len());
    for entry in entries {
        let resolution = match (entry.path, entry.layers) {
            (Some(path), None) if !path.is_empty() => rootfs::ImmutableRootfsResolution::new(path),
            (None, Some(layers)) if !layers.is_empty() => {
                let mut unique = HashSet::new();
                if layers
                    .iter()
                    .any(|path| !Path::new(path).is_absolute() || !unique.insert(path))
                {
                    return Err(CommonError::InvalidSandboxOperation(
                        "VMDK layer resolution paths must be absolute and distinct".into(),
                    )
                    .into());
                }
                rootfs::ImmutableRootfsResolution::Layers(layers)
            }
            _ => {
                return Err(CommonError::InvalidSandboxOperation(
                    "immutable rootfs resolution requires either path or layers".into(),
                )
                .into())
            }
        };
        if entry.checkpoint_key.is_empty()
            || result.insert(entry.checkpoint_key, resolution).is_some()
        {
            return Err(CommonError::InvalidSandboxOperation(
                "invalid or duplicate immutable rootfs resolution".to_string(),
            )
            .into());
        }
    }

    Ok(Some(result))
}

pub(super) fn restore_rootfs_resolutions(
    prepare: &PrepareRestoreOptions,
    rootfs: &[CheckpointRootfs],
) -> Result<Option<HashMap<String, rootfs::ImmutableRootfsResolution>>> {
    let mut resolutions = immutable_rootfs_resolutions(&prepare.options)?;
    let mut containers = HashMap::new();
    for container in &prepare.containers {
        if container.name.is_empty()
            || containers
                .insert(container.name.as_str(), container)
                .is_some()
        {
            return Err(CommonError::InvalidSandboxOperation(
                "restore preparation has invalid or duplicate container names".into(),
            )
            .into());
        }
    }

    for artifact in rootfs {
        let Some(lower) = artifact.immutable_lower.as_ref() else {
            continue;
        };
        let referenced = match &lower.source {
            ImmutableRootfsSource::Reference { .. } => true,
            ImmutableRootfsSource::Vmdk { layout } => layout
                .backings
                .iter()
                .any(|backing| matches!(backing, VmdkBacking::Reference { .. })),
            ImmutableRootfsSource::Bundled { .. } => false,
        };
        if !referenced {
            continue;
        }
        let Some(container) = containers.get(artifact.checkpoint_key.as_str()) else {
            continue;
        };
        if container.image_mounts.is_empty() {
            continue;
        }
        if resolutions
            .as_ref()
            .is_some_and(|entries| entries.contains_key(&artifact.checkpoint_key))
        {
            return Err(CommonError::InvalidSandboxOperation(format!(
                "conflicting immutable lower resolution for container {}",
                container.name
            ))
            .into());
        }

        let resolution =
            image_mount_resolution(&lower.source, &container.image_mounts).map_err(|error| {
                CommonError::InvalidSandboxOperation(format!(
                    "resolve immutable lower for container {}: {error:#}",
                    container.name
                ))
            })?;
        resolutions
            .get_or_insert_with(HashMap::new)
            .insert(artifact.checkpoint_key.clone(), resolution);
    }
    Ok(resolutions)
}

fn image_mount_resolution(
    source: &ImmutableRootfsSource,
    mounts: &[kata_types::mount::Mount],
) -> Result<rootfs::ImmutableRootfsResolution> {
    use resource::rootfs::{erofs_lower_layout, ErofsLowerLayout};

    let layout = erofs_lower_layout(mounts)?.context("image mounts have no EROFS block lower")?;
    let compatible = match (source, &layout) {
        (ImmutableRootfsSource::Reference { .. }, ErofsLowerLayout::Raw(_)) => true,
        (
            ImmutableRootfsSource::Vmdk { layout: saved },
            ErofsLowerLayout::Vmdk(_) | ErofsLowerLayout::GptVmdk(_),
        ) => {
            let gpt = saved
                .backings
                .iter()
                .any(|backing| matches!(backing, VmdkBacking::Helper { .. }));
            gpt == matches!(layout, ErofsLowerLayout::GptVmdk(_))
        }
        _ => false,
    };
    if !compatible {
        return Err(anyhow::anyhow!(
            "image mount lower layout does not match checkpoint"
        ));
    }
    let mut paths = layout.backing_paths()?;
    if paths.iter().any(|path| !Path::new(path).is_absolute()) {
        return Err(anyhow::anyhow!("image backing paths must be absolute"));
    }
    let mut unique = HashSet::new();
    paths.retain(|path| unique.insert(path.clone()));
    Ok(match layout {
        ErofsLowerLayout::Raw(path) => rootfs::ImmutableRootfsResolution::new(path),
        _ => rootfs::ImmutableRootfsResolution::Layers(paths),
    })
}

/// Check runtime configuration before checkpoint or restore work begins.
pub(super) struct RuntimeValidation<'a> {
    pub(super) resources: &'a ResourceManager,
}

impl RuntimeValidation<'_> {
    fn validate_config(hypervisor_name: &str, config: &HypervisorConfig) -> Result<()> {
        if config.security_info.confidential_guest {
            return Err(CommonError::SandboxOperationPrecondition(
                "workload checkpoint/restore does not support confidential guests".to_string(),
            )
            .into());
        }

        // FIXME: The shared_fs check is a temporary workaround for.
        // In future, we should support shared_fs=virtio-fs for checkpoint/restore.
        if !matches!(config.shared_fs.shared_fs.as_deref(), None | Some("none")) {
            return Err(CommonError::SandboxOperationPrecondition(
                "workload checkpoint/restore requires shared_fs=none".to_string(),
            )
            .into());
        }

        match hypervisor_name {
            hypervisor::HYPERVISOR_QEMU => {
                if config.blockdev_info.block_device_driver != VIRTIO_BLOCK_PCI {
                    return Err(CommonError::SandboxOperationPrecondition(
                        "QEMU checkpoint/restore requires block_device_driver=virtio-blk-pci"
                            .to_string(),
                    )
                    .into());
                }
            }
            hypervisor::HYPERVISOR_NAME_CH => {
                if config.blockdev_info.block_device_driver != VIRTIO_BLOCK_PCI {
                    return Err(CommonError::SandboxOperationPrecondition(
                        "Cloud Hypervisor checkpoint/restore requires block_device_driver=virtio-blk-pci"
                            .to_string(),
                    )
                    .into());
                }
            }
            hypervisor::HYPERVISOR_DRAGONBALL => {
                if config.blockdev_info.block_device_driver != VIRTIO_BLOCK_MMIO
                    || config.boot_info.vm_rootfs_driver != VIRTIO_BLOCK_MMIO
                {
                    return Err(CommonError::SandboxOperationPrecondition(
                        "Dragonball checkpoint/restore requires block_device_driver and vm_rootfs_driver to use virtio-blk-mmio"
                            .to_string(),
                    )
                    .into());
                }
                if !config.network_info.disable_vhost_net {
                    return Err(CommonError::SandboxOperationPrecondition(
                        "Dragonball checkpoint/restore requires disable_vhost_net=true".to_string(),
                    )
                    .into());
                }
                if !config.machine_info.entropy_source.is_empty() {
                    return Err(CommonError::SandboxOperationPrecondition(
                        "Dragonball checkpoint/restore does not support a virtio-rng device"
                            .to_string(),
                    )
                    .into());
                }
                // FIXME: The reclaim_guest_freed_memory check is a temporary workaround for Dragonball checkpoint/restore.
                // In future, we should support reclaim_guest_freed_memory for Dragonball checkpoint/restore.
                if config.device_info.reclaim_guest_freed_memory {
                    return Err(CommonError::SandboxOperationPrecondition(
                        "Dragonball checkpoint/restore does not support a balloon device"
                            .to_string(),
                    )
                    .into());
                }
            }
            other => {
                return Err(CommonError::SandboxOperationUnsupported(format!(
                    "workload checkpoint/restore is unsupported by hypervisor {other}"
                ))
                .into())
            }
        }

        Ok(())
    }
}

impl RuntimeValidation<'_> {
    pub(super) async fn validate(&self) -> Result<()> {
        let config = self.resources.config().await;
        if config.runtime.passfd_listener_port != 0 {
            return Err(CommonError::SandboxOperationPrecondition(
                "workload checkpoint/restore requires passfd_listener_port=0".to_string(),
            )
            .into());
        }

        let hypervisor_name = config.runtime.hypervisor_name.as_str();
        let hypervisor_config = config.hypervisor.get(hypervisor_name).ok_or_else(|| {
            CommonError::SandboxOperationPrecondition(format!(
                "missing configuration for hypervisor {hypervisor_name}"
            ))
        })?;
        Self::validate_config(hypervisor_name, hypervisor_config)?;

        Ok(())
    }
}

/// Check tasks, runtime profile, sandbox identity, options, and output directory.
pub(super) struct CheckpointRequestValidation<'a> {
    pub(super) sandbox_id: &'a str,
    pub(super) request: &'a CheckpointSandboxRequest,
    pub(super) resources: &'a ResourceManager,
}

impl CheckpointRequestValidation<'_> {
    pub(super) async fn validate(&self) -> Result<()> {
        let req = self.request;
        validate_task_count(req.tasks.len())?;
        RuntimeValidation {
            resources: self.resources,
        }
        .validate()
        .await?;

        if req.sandbox_id != self.sandbox_id {
            return Err(CommonError::InvalidSandboxOperation(
                "checkpoint sandbox id does not match runtime sandbox".to_string(),
            )
            .into());
        }

        if req
            .options
            .keys()
            .any(|key| !checkpoint_option_supported(key))
        {
            return Err(CommonError::InvalidSandboxOperation(
                "unsupported checkpoint option".to_string(),
            )
            .into());
        }

        // Validate only the namespace owned by Kata. Other producers may keep
        // entries in the shared directory (for example an NFS silly-rename).
        super::checkpoint_files(&req.output_path)?;
        validate_checkpoint_output_names(Path::new(&req.output_path))?;

        Ok(())
    }
}

fn validate_checkpoint_output_names(output: &Path) -> Result<()> {
    for name in [
        WORKLOAD_CHECKPOINT_MANIFEST,
        "manifest.json.partial",
        WORKLOAD_CHECKPOINT_STATE,
        WORKLOAD_CHECKPOINT_STORAGE,
    ] {
        match fs::symlink_metadata(output.join(name)) {
            Ok(_) => {
                return Err(CommonError::InvalidSandboxOperation(format!(
                    "checkpoint output already contains Kata-owned entry {name}"
                ))
                .into())
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("inspect checkpoint output namespace"),
        }
    }
    Ok(())
}

/// Read live devices, check rootfs ownership and networks, and return their MACs.
/// Run again after freezing tasks; the earlier inventory must not be reused.
pub(super) struct CheckpointInventoryValidation<'a> {
    pub(super) request: &'a CheckpointSandboxRequest,
    pub(super) resources: &'a ResourceManager,
}

impl CheckpointInventoryValidation<'_> {
    fn validate_blocks(
        req: &CheckpointSandboxRequest,
        blocks: &HashMap<String, BlockDeviceModern>,
    ) -> Result<()> {
        let mut rootfs_ids = HashSet::with_capacity(req.tasks.len());
        for task in &req.tasks {
            if task.rootfs_device_ids.is_empty() {
                return Err(CommonError::SandboxOperationPrecondition(format!(
                    "checkpoint task {} has no resolved rootfs device",
                    task.task_id
                ))
                .into());
            }

            for rootfs_device_id in &task.rootfs_device_ids {
                if !rootfs_ids.insert(rootfs_device_id.clone()) {
                    return Err(CommonError::SandboxOperationPrecondition(format!(
                        "checkpoint rootfs device {rootfs_device_id} is used by multiple tasks"
                    ))
                    .into());
                }

                if !blocks.contains_key(rootfs_device_id) {
                    return Err(CommonError::SandboxOperationPrecondition(format!(
                        "checkpoint task {} rootfs device {} is absent",
                        task.task_id, rootfs_device_id
                    ))
                    .into());
                }
            }
        }

        let external_blocks = blocks
            .keys()
            .filter(|device_id| !rootfs_ids.contains(*device_id))
            .count();

        if external_blocks != 0 {
            return Err(CommonError::SandboxOperationUnsupported(
                "external block volumes require a stable storage snapshot identity".to_string(),
            )
            .into());
        }

        Ok(())
    }
}

impl CheckpointInventoryValidation<'_> {
    pub(super) async fn validate(&self) -> Result<Vec<[u8; 6]>> {
        let req = self.request;
        let device_manager = self.resources.get_device_manager().await;
        let device_manager = device_manager.read().await;
        let config = self.resources.config().await;
        let hypervisor_name = config.runtime.hypervisor_name.as_str();
        let hypervisor_config = config.hypervisor.get(hypervisor_name).ok_or_else(|| {
            CommonError::SandboxOperationPrecondition(format!(
                "missing configuration for hypervisor {hypervisor_name}"
            ))
        })?;
        let devices = device_manager.checkpoint_devices().await;

        validate_checkpoint_device_inventory(
            &devices,
            hypervisor_name,
            &hypervisor_config.boot_info.initrd,
        )
        .await?;

        let blocks = device_manager
            .checkpoint_block_devices()
            .await
            .into_iter()
            .map(|block| (block.device_id.clone(), block))
            .collect::<HashMap<_, _>>();

        Self::validate_blocks(req, &blocks)?;

        let network_macs = device_manager.checkpoint_network_macs().await;
        validate_network_count(network_macs.len())?;

        Ok(network_macs)
    }
}

/// Check manifest counts, format, hypervisor, topology, and native inventory.
pub(super) struct RestoreManifestValidation<'a> {
    pub(super) manifest: &'a CheckpointManifest,
    pub(super) resources: &'a ResourceManager,
}

impl RestoreManifestValidation<'_> {
    fn validate_topology(vm_vcpus: u32, vm_memory_mb: u32) -> Result<()> {
        if vm_vcpus == 0 || vm_memory_mb == 0 {
            return Err(CommonError::InvalidSandboxOperation(
                "checkpoint is missing VM resource topology".to_string(),
            )
            .into());
        }

        Ok(())
    }
}

impl<'a> RestoreManifestValidation<'a> {
    pub(super) async fn validate(&self) -> Result<vm::ValidatedVmArtifacts<'a>> {
        let manifest = self.manifest;
        if manifest.rootfs.iter().any(|rootfs| {
            rootfs.immutable_lower.as_ref().is_some_and(|lower| {
                matches!(
                    lower.source,
                    super::manifest::ImmutableRootfsSource::Vmdk { .. }
                )
            })
        }) {
            vmdk::validate_backend(&manifest.hypervisor)?;
        }
        validate_task_count(manifest.tasks.len())?;
        validate_network_count(manifest.network_macs.len())?;

        let config = self.resources.config().await;
        let target_hypervisor = &config.runtime.hypervisor_name;
        let source_layout = uses_source_layout(target_hypervisor);
        if manifest.hypervisor != *target_hypervisor {
            return Err(CommonError::InvalidSandboxOperation(
                "checkpoint hypervisor does not match the target".to_string(),
            )
            .into());
        }

        let dynamic = !config.runtime.static_sandbox_resource_mgmt;
        if manifest.resource_baselines.is_some() != (source_layout && dynamic)
            || manifest
                .resource_baselines
                .is_some_and(|base| !base.cpu.is_finite() || base.cpu < 0.0)
        {
            return Err(CommonError::InvalidSandboxOperation(
                "checkpoint resource baselines are incompatible with the target sizing mode".into(),
            )
            .into());
        }

        Self::validate_topology(manifest.vm_vcpus, manifest.vm_memory_mb)?;
        let native = vm::VmCheckpointArtifact::from_manifest(&manifest.vm_state)?;
        let hypervisor_name = manifest.hypervisor.as_str();

        vm::VmArtifacts::validate_source_layout(hypervisor_name, &native, source_layout)?;
        let artifacts = vm::VmArtifacts {
            hypervisor_name,
            artifacts: native,
            topology: VmResourceTopology {
                vcpus: manifest.vm_vcpus,
                memory_mb: manifest.vm_memory_mb,
            },
        };
        artifacts.validate().await
    }
}

/// Check registered devices before starting a restored VM; skip normal startup.
pub(in crate::sandbox) struct RestoreInventoryValidation<'a> {
    pub(in crate::sandbox) mode: StartMode,
    pub(in crate::sandbox) resources: &'a ResourceManager,
}

impl RestoreInventoryValidation<'_> {
    pub(in crate::sandbox) async fn validate(&self) -> Result<()> {
        if !matches!(self.mode, StartMode::Restore) {
            // No restore device inventory validation is required if the sandbox is not restoring from a checkpoint.
            return Ok(());
        }

        let device_manager = self.resources.get_device_manager().await;
        let device_manager = device_manager.read().await;
        let config = self.resources.config().await;
        let hypervisor_name = config.runtime.hypervisor_name.as_str();
        let hypervisor_config = config.hypervisor.get(hypervisor_name).ok_or_else(|| {
            CommonError::SandboxOperationPrecondition(format!(
                "missing configuration for hypervisor {hypervisor_name}"
            ))
        })?;
        let devices = device_manager.checkpoint_devices().await;

        validate_checkpoint_device_inventory(
            &devices,
            hypervisor_name,
            &hypervisor_config.boot_info.initrd,
        )
        .await
    }
}

/// Check the prepared request and task/rootfs mappings before guest rebinding.
/// The caller owns taking pending state and performing the Agent RPC.
pub(super) struct RestoreBindingValidation<'a> {
    pub(super) request: &'a RestoreSandboxRequest,
    pub(super) pending: &'a PendingRestore,
}

impl RestoreBindingValidation<'_> {
    fn map_tasks(&self) -> Result<(Vec<agent::ContainerIDMapping>, Vec<RestoredSandboxTask>)> {
        let req = self.request;
        let manifest = &self.pending.manifest;
        if manifest.tasks.len() != req.tasks.len() || req.tasks.is_empty() {
            return Err(CommonError::InvalidSandboxOperation(
                "restore task inventory does not match checkpoint".to_string(),
            )
            .into());
        }

        let source_tasks = manifest
            .tasks
            .iter()
            .map(|task| (task.checkpoint_key.as_str(), task.task_id.as_str()))
            .collect::<HashMap<_, _>>();

        if source_tasks.len() != manifest.tasks.len() {
            return Err(CommonError::InvalidSandboxOperation(
                "checkpoint contains duplicate task keys".to_string(),
            )
            .into());
        }

        let source_rootfs = manifest
            .rootfs
            .iter()
            .enumerate()
            .map(|(position, rootfs)| (rootfs.checkpoint_key.as_str(), (position, rootfs)))
            .collect::<HashMap<_, _>>();

        if source_rootfs.len() != manifest.rootfs.len()
            || source_rootfs.len() != source_tasks.len()
            || source_rootfs.values().any(|(_, rootfs)| {
                rootfs.device_id.is_empty()
                    || rootfs
                        .immutable_lower
                        .as_ref()
                        .is_some_and(|lower| lower.device_id.is_empty())
            })
        {
            return Err(CommonError::InvalidSandboxOperation(
                "checkpoint contains invalid rootfs inventory".to_string(),
            )
            .into());
        }

        let task_count = req.tasks.len();
        let mut mappings = Vec::with_capacity(task_count);
        let mut tasks = Vec::with_capacity(task_count);
        let mut restore_keys = HashSet::with_capacity(task_count);
        let mut new_ids = HashSet::with_capacity(task_count);

        for task in &req.tasks {
            if task.checkpoint_key.is_empty() || !restore_keys.insert(task.checkpoint_key.as_str())
            {
                return Err(CommonError::InvalidSandboxOperation(
                    "invalid or duplicate restore checkpoint key".to_string(),
                )
                .into());
            }

            let old_id = source_tasks
                .get(task.checkpoint_key.as_str())
                .ok_or_else(|| {
                    CommonError::InvalidSandboxOperation(format!(
                        "restore task key {} is absent",
                        task.checkpoint_key
                    ))
                })?;

            let (position, rootfs) =
                source_rootfs
                    .get(task.checkpoint_key.as_str())
                    .ok_or_else(|| {
                        CommonError::InvalidSandboxOperation(format!(
                            "restore task key {} has no rootfs",
                            task.checkpoint_key
                        ))
                    })?;

            if task.task_id.is_empty() || !new_ids.insert(task.task_id.as_str()) {
                return Err(CommonError::InvalidSandboxOperation(format!(
                    "invalid or duplicate restored task id {}",
                    task.task_id
                ))
                .into());
            }

            let mut rootfs_device_ids =
                Vec::with_capacity(1 + usize::from(rootfs.immutable_lower.is_some()));
            rootfs_device_ids.push(rootfs.device_id.clone());
            if let Some(lower) = &rootfs.immutable_lower {
                rootfs_device_ids.push(lower.device_id.clone());
            }

            // Process and resource config is already in the checkpointed guest.
            mappings.push(agent::ContainerIDMapping {
                old_id: (*old_id).to_string(),
                new_id: task.task_id.clone(),
            });

            tasks.push(RestoredSandboxTask {
                checkpoint_key: task.checkpoint_key.clone(),
                task_id: task.task_id.clone(),
                rootfs_device_ids,
                rootfs_helper_paths: rootfs
                    .immutable_lower
                    .as_ref()
                    .and_then(|lower| {
                        if let super::manifest::ImmutableRootfsSource::Vmdk { layout } =
                            &lower.source
                        {
                            Some(layout.helper_paths(&self.pending.artifact_dir, *position))
                        } else {
                            None
                        }
                    })
                    .unwrap_or_default(),
            });
        }

        Ok((mappings, tasks))
    }
}

impl RestoreBindingValidation<'_> {
    pub(super) async fn validate(
        &self,
    ) -> Result<(Vec<agent::ContainerIDMapping>, Vec<RestoredSandboxTask>)> {
        let req = self.request;
        let pending = self.pending;

        if pending.checkpoint_path != req.checkpoint_path || pending.options != req.options {
            return Err(CommonError::InvalidSandboxOperation(
                "restore request does not match prepared checkpoint".to_string(),
            )
            .into());
        }

        if pending.boot.is_some() {
            return Err(CommonError::SandboxOperationPrecondition(
                "restored VM has not consumed its prepared boot state".to_string(),
            )
            .into());
        }

        self.map_tasks()
    }
}

async fn validate_checkpoint_device_inventory(
    devices: &[DeviceType],
    hypervisor_name: &str,
    initrd: &str,
) -> Result<()> {
    for device in devices {
        match device {
            DeviceType::Vsock(_)
            | DeviceType::HybridVsock(_)
            | DeviceType::PortDevice(_)
            | DeviceType::Network(_) => {}
            DeviceType::BlockModern(block) => {
                let block = block.lock().await;
                if matches!(block.config.source, hypervisor::BlockSourceFormat::Vmdk(_)) {
                    vmdk::validate_source(&block.config, hypervisor_name)?;
                    continue;
                }
                // Preserve the other backends' existing raw-device policy.
                if hypervisor_name != hypervisor::HYPERVISOR_QEMU
                    || block.config.path_on_host == initrd
                {
                    continue;
                }

                let path = Path::new(&block.config.path_on_host);
                let valid_backing = fs::symlink_metadata(path)
                    .map(|metadata| {
                        !metadata.file_type().is_symlink()
                            && (metadata.is_file() || metadata.file_type().is_block_device())
                    })
                    .unwrap_or(false);

                if !path.is_absolute()
                    || block.config.driver_option != KATA_BLK_DEV_TYPE
                    || !valid_backing
                {
                    return Err(CommonError::SandboxOperationUnsupported(format!(
                        "workload checkpoint/restore does not support external device {device}"
                    ))
                    .into());
                }
            }
            _ if hypervisor_name != hypervisor::HYPERVISOR_QEMU => {}
            _ => {
                return Err(CommonError::SandboxOperationUnsupported(format!(
                    "workload checkpoint/restore does not support external device {device}"
                ))
                .into())
            }
        }
    }

    Ok(())
}

fn validate_task_count(task_count: usize) -> Result<()> {
    if task_count == 0 {
        return Err(CommonError::SandboxOperationPrecondition(
            "workload checkpoint/restore requires at least one task".to_string(),
        )
        .into());
    }

    Ok(())
}

fn validate_network_count(count: usize) -> Result<()> {
    if count > 1 {
        return Err(CommonError::SandboxOperationUnsupported(
            "multiple network interfaces require stable checkpoint-to-CNI interface mapping"
                .to_string(),
        )
        .into());
    }

    Ok(())
}

fn checkpoint_option_supported(key: &str) -> bool {
    key == RUNTIME_ASSET_IDENTITY_OPTION
}

#[cfg(test)]
mod tests {
    use super::*;

    fn restore_preparation() -> PrepareRestoreOptions {
        PrepareRestoreOptions {
            checkpoint_path: "/checkpoints/pod".into(),
            options: HashMap::new(),
            operation_id: "restore-pod".into(),
            containers: vec![
                common::types::PrepareRestoreContainer {
                    name: "a".into(),
                    image_ref: "sha256:a".into(),
                    image_mounts: vec![kata_types::mount::Mount {
                        source: "/new/a.erofs".into(),
                        fs_type: "erofs".into(),
                        options: vec!["ro".into()],
                        read_only: true,
                        ..Default::default()
                    }],
                },
                common::types::PrepareRestoreContainer {
                    name: "b".into(),
                    image_ref: "sha256:b".into(),
                    image_mounts: vec![kata_types::mount::Mount {
                        fs_type: "overlay".into(),
                        ..Default::default()
                    }],
                },
            ],
        }
    }

    #[test]
    fn typed_mounts_resolve_reference_lowers_and_reject_option_conflicts() {
        let (_, manifest) = restore_inventory();
        let mut prepare = restore_preparation();
        let mut entries = restore_rootfs_resolutions(&prepare, &manifest.rootfs)
            .unwrap()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert!(matches!(
            entries.remove("a"),
            Some(rootfs::ImmutableRootfsResolution::Raw(path)) if path == "/new/a.erofs"
        ));

        prepare.options.insert(
            IMMUTABLE_ROOTFS_RESOLUTION_OPTION.into(),
            r#"[{"checkpoint_key":"a","path":"/legacy/a.erofs"}]"#.into(),
        );
        assert!(restore_rootfs_resolutions(&prepare, &manifest.rootfs)
            .err()
            .expect("typed and explicit resolutions must conflict")
            .to_string()
            .contains("conflicting immutable lower resolution for container a"));
        prepare.containers[0].image_mounts.clear();
        let mut entries = restore_rootfs_resolutions(&prepare, &manifest.rootfs)
            .unwrap()
            .unwrap();
        assert!(matches!(
            entries.remove("a"),
            Some(rootfs::ImmutableRootfsResolution::Raw(path)) if path == "/legacy/a.erofs"
        ));
        prepare.options.clear();
        assert!(restore_rootfs_resolutions(&prepare, &manifest.rootfs)
            .unwrap()
            .is_none());
        prepare.containers.push(prepare.containers[0].clone());
        assert!(restore_rootfs_resolutions(&prepare, &manifest.rootfs).is_err());
    }

    #[test]
    fn typed_mounts_ignore_bundled_and_blockfile_lowers() {
        let (_, mut manifest) = restore_inventory();
        manifest.rootfs[0].immutable_lower.as_mut().unwrap().source =
            ImmutableRootfsSource::Bundled {
                file: "storage/lower.raw".into(),
                format: "raw".into(),
                size: 4096,
            };
        let mut prepare = restore_preparation();
        prepare.containers[0].image_mounts[0].fs_type = "unsupported".into();
        assert!(restore_rootfs_resolutions(&prepare, &manifest.rootfs)
            .unwrap()
            .is_none());
    }

    #[test]
    fn typed_mounts_reject_incompatible_layouts_and_relative_paths() {
        let (_, manifest) = restore_inventory();
        let mut prepare = restore_preparation();
        let raw = prepare.containers[0].image_mounts[0].clone();
        for image_mounts in [
            vec![kata_types::mount::Mount {
                fs_type: "overlay".into(),
                ..raw.clone()
            }],
            vec![raw.clone(), raw.clone()],
            vec![kata_types::mount::Mount {
                source: "relative.erofs".into(),
                ..raw.clone()
            }],
            vec![kata_types::mount::Mount {
                options: vec!["ro".into(), "device=/new/data".into()],
                ..raw.clone()
            }],
            vec![kata_types::mount::Mount {
                options: vec!["ro".into(), "X-containerd.dmverity=/new/a.dmverity".into()],
                ..raw
            }],
        ] {
            prepare.containers[0].image_mounts = image_mounts;
            let error = restore_rootfs_resolutions(&prepare, &manifest.rootfs)
                .err()
                .expect("incompatible image mounts must be rejected");
            assert!(error
                .to_string()
                .contains("resolve immutable lower for container a"));
        }
    }

    #[test]
    fn fsmerge_mounts_resolve_distinct_backings_and_reject_gpt() {
        let directory = tempfile::tempdir().unwrap();
        let fsmeta = directory.path().join("fsmeta");
        let data = directory.path().join("data");
        let empty = directory.path().join("empty");
        fs::write(&fsmeta, [1; 4096]).unwrap();
        fs::write(&data, [2; 8192]).unwrap();
        fs::write(&empty, []).unwrap();
        let saved = super::super::manifest::CheckpointVmdk {
            backings: vec![
                VmdkBacking::Reference {
                    layer: 0,
                    size: 4096,
                },
                VmdkBacking::Reference {
                    layer: 1,
                    size: 8192,
                },
            ],
            extents: [0, 1, 0]
                .map(|backing| super::super::manifest::CheckpointVmdkExtent {
                    backing,
                    sectors: if backing == 0 { 8 } else { 16 },
                    file_offset: 0,
                })
                .to_vec(),
        };
        let source = ImmutableRootfsSource::Vmdk { layout: saved };
        let mount = kata_types::mount::Mount {
            source: fsmeta.to_str().unwrap().into(),
            fs_type: "erofs".into(),
            options: vec![
                "ro".into(),
                format!("device={}", empty.display()),
                format!("device={}", data.display()),
                format!("device={}", fsmeta.display()),
            ],
            read_only: true,
            ..Default::default()
        };
        let rootfs::ImmutableRootfsResolution::Layers(paths) =
            image_mount_resolution(&source, &[mount]).unwrap()
        else {
            panic!("expected VMDK backing paths");
        };
        assert_eq!(paths, [fsmeta.to_str().unwrap(), data.to_str().unwrap()]);
        let gpt = [fsmeta, data].map(|path| kata_types::mount::Mount {
            source: path.to_str().unwrap().into(),
            fs_type: "erofs".into(),
            ..Default::default()
        });
        assert!(image_mount_resolution(&source, &gpt).is_err());
    }

    #[test]
    fn manifest_rejects_zero_vm_resource_topology() {
        for (vm_vcpus, vm_memory_mb) in [(0, 128), (1, 0)] {
            let error = RestoreManifestValidation::validate_topology(vm_vcpus, vm_memory_mb)
                .expect_err("zero VM topology must be rejected");
            assert!(error
                .to_string()
                .contains("checkpoint is missing VM resource topology"));
        }
    }

    #[test]
    fn checkpoint_runtime_profile_is_validated() {
        let mut qemu = HypervisorConfig::default();
        qemu.blockdev_info.block_device_driver = VIRTIO_BLOCK_PCI.to_string();
        RuntimeValidation::validate_config(hypervisor::HYPERVISOR_QEMU, &qemu)
            .expect("valid QEMU checkpoint profile");
        qemu.shared_fs.shared_fs = Some("virtio-fs".to_string());
        assert!(RuntimeValidation::validate_config(hypervisor::HYPERVISOR_QEMU, &qemu).is_err());

        let mut dragonball = HypervisorConfig::default();
        dragonball.blockdev_info.block_device_driver = VIRTIO_BLOCK_MMIO.to_string();
        dragonball.boot_info.vm_rootfs_driver = VIRTIO_BLOCK_MMIO.to_string();
        dragonball.network_info.disable_vhost_net = true;
        dragonball.machine_info.entropy_source.clear();
        dragonball.device_info.reclaim_guest_freed_memory = false;
        RuntimeValidation::validate_config(hypervisor::HYPERVISOR_DRAGONBALL, &dragonball)
            .expect("valid Dragonball checkpoint profile");
        dragonball.machine_info.entropy_source = "/dev/urandom".to_string();
        assert!(
            RuntimeValidation::validate_config(hypervisor::HYPERVISOR_DRAGONBALL, &dragonball,)
                .is_err()
        );

        assert!(RuntimeValidation::validate_config("unsupported-vmm", &qemu).is_err());
    }

    #[test]
    fn checkpoint_options_exclude_restore_only_resolution() {
        assert!(!checkpoint_option_supported(
            "io.katacontainers.checkpoint.rootfs.immutable"
        ));
        assert!(checkpoint_option_supported(RUNTIME_ASSET_IDENTITY_OPTION));
        assert!(!checkpoint_option_supported("unknown"));
    }

    #[test]
    fn immutable_rootfs_resolution_is_strict_and_keyed() {
        let mut options = HashMap::from([(
            IMMUTABLE_ROOTFS_RESOLUTION_OPTION.to_string(),
            r#"[{"checkpoint_key":"app","path":"/cache/layer.erofs"}]"#.to_string(),
        )]);
        let entries = immutable_rootfs_resolutions(&options).unwrap().unwrap();
        assert!(entries.contains_key("app"));

        options.insert(IMMUTABLE_ROOTFS_RESOLUTION_OPTION.to_string(), "[]".into());
        let entries = immutable_rootfs_resolutions(&options).unwrap().unwrap();
        assert!(entries.is_empty());

        options.insert(
            IMMUTABLE_ROOTFS_RESOLUTION_OPTION.to_string(),
            r#"[{"checkpoint_key":"app","path":""}]"#.to_string(),
        );
        assert!(immutable_rootfs_resolutions(&options).is_err());
    }

    #[test]
    fn vmdk_restore_resolution_accepts_only_an_ordered_path_inventory() {
        let valid =
            serde_json::json!([{"checkpoint_key":"counter","layers":["/cache/a","/cache/b"]}]);
        let options =
            HashMap::from([(IMMUTABLE_ROOTFS_RESOLUTION_OPTION.into(), valid.to_string())]);
        let mut entries = immutable_rootfs_resolutions(&options).unwrap().unwrap();
        assert!(matches!(entries.remove("counter"),
            Some(rootfs::ImmutableRootfsResolution::Layers(paths)) if paths == ["/cache/a", "/cache/b"]));
        for value in [
            serde_json::json!([{"checkpoint_key":"counter","layers":[]}]),
            serde_json::json!([{"checkpoint_key":"counter","path":"/cache/a","layers":["/cache/a"]}]),
            serde_json::json!([{"checkpoint_key":"counter","layers":["relative"]}]),
            serde_json::json!([{"checkpoint_key":"counter","layers":["/cache/a","/cache/a"]}]),
            serde_json::json!([{"checkpoint_key":"counter","layers":["/cache/a"],"sha256":"obsolete"}]),
            serde_json::json!([valid[0].clone(), valid[0].clone()]),
        ] {
            let options =
                HashMap::from([(IMMUTABLE_ROOTFS_RESOLUTION_OPTION.into(), value.to_string())]);
            assert!(immutable_rootfs_resolutions(&options).is_err());
        }
    }

    #[tokio::test]
    async fn vmdk_checkpoint_accepts_clh_and_rejects_unsupported_backends() {
        let directory = tempfile::tempdir().unwrap();
        let layer = directory.path().join("layer.erofs");
        fs::write(&layer, vec![0x11; 4096]).unwrap();
        let descriptor = directory.path().join("not-materialized.vmdk");
        let mut layout = kata_types::vmdk::VmdkConfig::default();
        layout.push_extent(layer.to_str().unwrap(), 8, 0);
        let device = DeviceType::BlockModern(std::sync::Arc::new(tokio::sync::Mutex::new(
            BlockDeviceModern {
                device_id: "lower".into(),
                config: hypervisor::BlockConfigModern {
                    path_on_host: descriptor.to_str().unwrap().into(),
                    source: hypervisor::BlockSourceFormat::Vmdk(layout),
                    is_readonly: true,
                    driver_option: KATA_BLK_DEV_TYPE.into(),
                    ..Default::default()
                },
                ..Default::default()
            },
        )));
        assert!(!descriptor.exists());
        validate_checkpoint_device_inventory(
            std::slice::from_ref(&device),
            hypervisor::HYPERVISOR_NAME_CH,
            "",
        )
        .await
        .unwrap();
        for backend in [
            hypervisor::HYPERVISOR_QEMU,
            hypervisor::HYPERVISOR_DRAGONBALL,
        ] {
            let error =
                validate_checkpoint_device_inventory(std::slice::from_ref(&device), backend, "")
                    .await
                    .unwrap_err();
            let expected = if backend == hypervisor::HYPERVISOR_QEMU {
                "blocks VM migration"
            } else {
                "unsupported by hypervisor"
            };
            assert!(format!("{error:#}").contains(expected));
        }
    }

    #[test]
    fn checkpoint_output_allows_unknown_entries_and_rejects_owned_names() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join(".nfs00000001"), b"containerd log").unwrap();
        fs::write(directory.path().join("other-producer"), b"data").unwrap();
        validate_checkpoint_output_names(directory.path()).unwrap();

        for name in [
            WORKLOAD_CHECKPOINT_MANIFEST,
            "manifest.json.partial",
            WORKLOAD_CHECKPOINT_STATE,
            WORKLOAD_CHECKPOINT_STORAGE,
        ] {
            let owned = directory.path().join(name);
            std::os::unix::fs::symlink("missing", &owned).unwrap();
            assert!(validate_checkpoint_output_names(directory.path()).is_err());
            fs::remove_file(owned).unwrap();
        }
    }

    fn restore_inventory() -> (RestoreSandboxRequest, CheckpointManifest) {
        let rootfs = |key: &str| {
            serde_json::json!({
                "checkpoint_key": key, "file": format!("storage/{key}.sparse"),
                "format": "kata-sparse-raw-v1", "device_id": format!("dev-{key}"),
                "index": 1, "driver_option": "virtio-blk", "virt_path": "/dev/vdb",
                "is_direct": null, "discard_unmap": false, "aio": "threads",
                "queue_size": 128, "num_queues": 1, "logical_sector_size": 512,
                "physical_sector_size": 512, "serial_override": "",
                "logical_size": 4096, "encoded_size": 32
            })
        };
        let mut a = rootfs("a");
        a["immutable_lower"] = serde_json::json!({
            "device_id": "lower-a", "index": 2, "driver_option": "virtio-blk",
            "virt_path": "/dev/vdc", "is_direct": null, "discard_unmap": false,
            "aio": "threads", "queue_size": 128, "num_queues": 1,
            "logical_sector_size": 512, "physical_sector_size": 512,
            "serial_override": "", "source": {
                "mode": "reference", "size": 4096
            }
        });
        let manifest = serde_json::from_value(serde_json::json!({
            "format_version": super::super::manifest::WORKLOAD_CHECKPOINT_FORMAT_VERSION, "hypervisor": "qemu",
            "tasks": [
                {"checkpoint_key": "a", "task_id": "old-a"},
                {"checkpoint_key": "b", "task_id": "old-b"}
            ],
            "rootfs": [a, rootfs("b")], "network_macs": [],
            "vm_vcpus": 1, "vm_memory_mb": 128, "vm_state": [],
            "runtime_fingerprint": "test"
        }))
        .unwrap();
        let request = RestoreSandboxRequest {
            sandbox_id: "inventory-test".into(),
            operation_id: "restore-inventory-test".into(),
            sandbox_config: common::types::SandboxConfig {
                sandbox_id: "inventory-test".into(),
                cgroup_parent: None,
                hostname: "inventory-test".into(),
                dns: Vec::new(),
                network_env: common::SandboxNetworkEnv::default(),
                annotations: HashMap::new(),
                hooks: None,
                state: runtime_spec::State {
                    version: Default::default(),
                    id: String::new(),
                    status: runtime_spec::ContainerState::Creating,
                    pid: 0,
                    bundle: String::new(),
                    annotations: Default::default(),
                },
                shm_size: 0,
                config_path: None,
            },
            checkpoint_path: "/unused-inventory-test".into(),
            options: HashMap::new(),
            containers: Vec::new(),
            tasks: ["b", "a"]
                .iter()
                .map(|&key| common::types::SandboxRestoreTask {
                    checkpoint_key: key.into(),
                    task_id: format!("new-{key}"),
                })
                .collect(),
            operation_timeout: None,
        };
        (request, manifest)
    }

    #[tokio::test]
    async fn restore_mapping_preserves_task_order() {
        let (request, manifest) = restore_inventory();
        let pending = pending_restore(&request, manifest);
        let (mappings, tasks) = RestoreBindingValidation {
            request: &request,
            pending: &pending,
        }
        .validate()
        .await
        .unwrap();
        assert_eq!(
            mappings
                .iter()
                .map(|mapping| (mapping.old_id.as_str(), mapping.new_id.as_str()))
                .collect::<Vec<_>>(),
            [("old-b", "new-b"), ("old-a", "new-a")]
        );
        assert_eq!(
            tasks
                .iter()
                .map(|task| (task.checkpoint_key.as_str(), task.task_id.as_str()))
                .collect::<Vec<_>>(),
            [("b", "new-b"), ("a", "new-a")]
        );
        assert_eq!(tasks[0].rootfs_device_ids, ["dev-b"]);
        assert_eq!(tasks[1].rootfs_device_ids, ["dev-a", "lower-a"]);
    }

    #[tokio::test]
    async fn restore_binding_carries_only_generated_helper_ownership() {
        use super::super::manifest::{CheckpointVmdk, ImmutableRootfsSource, VmdkBacking};
        let (request, mut manifest) = restore_inventory();
        manifest.rootfs[0].immutable_lower.as_mut().unwrap().source = ImmutableRootfsSource::Vmdk {
            layout: CheckpointVmdk {
                backings: vec![
                    VmdkBacking::Helper {
                        file: "storage/rootfs-0-lower-0.raw".into(),
                        size: 512,
                    },
                    VmdkBacking::Bundled {
                        file: "storage/rootfs-0-lower-1.raw".into(),
                        size: 4096,
                    },
                ],
                extents: Vec::new(),
            },
        };
        let pending = pending_restore(&request, manifest);
        let (_, tasks) = RestoreBindingValidation {
            request: &request,
            pending: &pending,
        }
        .validate()
        .await
        .unwrap();
        assert!(tasks[0].rootfs_helper_paths.is_empty());
        assert_eq!(
            tasks[1].rootfs_helper_paths,
            [std::path::PathBuf::from(
                "/private-restore/rootfs-0-lower-0.raw"
            )]
        );
    }

    #[tokio::test]
    async fn restore_mapping_preserves_error_order() {
        for case in 0..16 {
            let (mut request, mut manifest) = restore_inventory();
            let expected = match case {
                0 => {
                    request.tasks.pop();
                    "restore task inventory does not match checkpoint"
                }
                1 => {
                    request.tasks.clear();
                    manifest.tasks.clear();
                    manifest.rootfs.clear();
                    "restore task inventory does not match checkpoint"
                }
                2 => {
                    manifest.tasks[1].checkpoint_key = "a".into();
                    "checkpoint contains duplicate task keys"
                }
                3 => {
                    manifest.rootfs.pop();
                    "checkpoint contains invalid rootfs inventory"
                }
                4 => {
                    manifest.rootfs[1].checkpoint_key = "a".into();
                    "checkpoint contains invalid rootfs inventory"
                }
                5 => {
                    manifest.rootfs[0].device_id.clear();
                    "checkpoint contains invalid rootfs inventory"
                }
                6 => {
                    manifest.rootfs[0]
                        .immutable_lower
                        .as_mut()
                        .unwrap()
                        .device_id
                        .clear();
                    "checkpoint contains invalid rootfs inventory"
                }
                7 => {
                    request.tasks[0].checkpoint_key = "missing".into();
                    "restore task key missing is absent"
                }
                8 => {
                    manifest.rootfs[0].checkpoint_key = "missing".into();
                    "restore task key a has no rootfs"
                }
                9 => {
                    request.tasks[0].task_id.clear();
                    "invalid or duplicate restored task id"
                }
                10 => {
                    request.tasks[1].task_id = request.tasks[0].task_id.clone();
                    "invalid or duplicate restored task id"
                }
                11 => {
                    manifest.rootfs[0].device_id.clear();
                    request.tasks[0].checkpoint_key = "missing".into();
                    "checkpoint contains invalid rootfs inventory"
                }
                12 => {
                    request.tasks[0].checkpoint_key = "missing".into();
                    request.tasks[0].task_id.clear();
                    "restore task key missing is absent"
                }
                13 => {
                    manifest.rootfs[1].checkpoint_key = "a".into();
                    manifest.rootfs[0].device_id.clear();
                    "checkpoint contains invalid rootfs inventory"
                }
                14 => {
                    request.tasks.pop();
                    manifest.tasks[1].checkpoint_key = "a".into();
                    "restore task inventory does not match checkpoint"
                }
                15 => {
                    request.tasks[1].checkpoint_key = request.tasks[0].checkpoint_key.clone();
                    "invalid or duplicate restore checkpoint key"
                }
                _ => unreachable!(),
            };
            let pending = pending_restore(&request, manifest);
            let error = RestoreBindingValidation {
                request: &request,
                pending: &pending,
            }
            .validate()
            .await
            .err()
            .expect("invalid inventory must be rejected");
            assert!(matches!(
                error.downcast_ref::<CommonError>(),
                Some(CommonError::InvalidSandboxOperation(_))
            ));
            assert!(
                error.to_string().contains(expected),
                "case {}: {}",
                case,
                error
            );
        }
    }

    fn pending_restore(
        request: &RestoreSandboxRequest,
        manifest: CheckpointManifest,
    ) -> PendingRestore {
        PendingRestore {
            boot: None,
            checkpoint_path: request.checkpoint_path.clone(),
            options: request.options.clone(),
            manifest,
            artifact_dir: "/private-restore".into(),
        }
    }

    #[tokio::test]
    async fn restore_binding_checks_prepared_request_before_task_inventory() {
        for mismatched_options in [false, true] {
            let (mut request, manifest) = restore_inventory();
            let pending = pending_restore(&request, manifest);
            if mismatched_options {
                request.options.insert("changed".into(), "true".into());
            } else {
                request.checkpoint_path.push_str("-changed");
            }
            request.tasks.clear();
            let error = RestoreBindingValidation {
                request: &request,
                pending: &pending,
            }
            .validate()
            .await
            .err()
            .expect("request mismatch must be rejected first");
            assert!(matches!(
                error.downcast_ref::<CommonError>(),
                Some(CommonError::InvalidSandboxOperation(message))
                    if message == "restore request does not match prepared checkpoint"
            ));
        }
    }
}
