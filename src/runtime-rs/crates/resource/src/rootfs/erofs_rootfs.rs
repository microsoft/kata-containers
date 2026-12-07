// Copyright (c) 2026 Ant Group
//
// SPDX-License-Identifier: Apache-2.0
//
// Handle multi-layer EROFS rootfs.
//
// The containerd erofs snapshotter sends the active snapshot as either:
// - ext4 rwlayer.img + erofs lower + overlay when host rw backing is enabled.
// - erofs lower + overlay when default_size="0"; the agent then uses a
//   guest-memory upper directory under /run.
//
// The overlay mount may be handled by the guest agent if it contains "{{"
// templates in upperdir/workdir.

use super::{Rootfs, ROOTFS};
use crate::{
    block_device::agent_storage_source_from_block_config,
    share_fs::{do_get_guest_path, do_get_host_path},
};
use agent::Storage;
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use hypervisor::{
    device::{
        device_manager::{do_handle_device, get_block_device_info, DeviceManager},
        DeviceConfig, DeviceType,
    },
    virtio_blk_modern::BlockSourceFormat,
    BlockConfigModern, BlockDeviceAio,
};
use kata_types::mount::Mount;
use kata_types::{
    config::hypervisor::{VIRTIO_BLK_PCI, VIRTIO_PMEM},
    gpt_disk::{
        extract_dmverity_annotation, extract_snapshot_id, generate_dmverity_options,
        generate_gpt_metadata, generate_padding_file, get_erofs_layer_size,
        parse_dmverity_metadata_file, ErofsLayer, GptDiskLayout, GptMetadataFiles,
    },
    vmdk::VmdkConfig,
};
use nix::sys::statfs::{statfs, FsType, TMPFS_MAGIC};
use oci_spec::runtime as oci;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;

/// EROFS rootfs type identifier
pub(crate) const EROFS_ROOTFS_TYPE: &str = "erofs";
/// RW layer rootfs type identifier, used for multi-layer EROFS as the writable upper layer
/// Typically ext4 format, but can be extended to other fs types in the future.
pub(crate) const RW_LAYER_ROOTFS_TYPE: &str = "ext4";
/// VMDK file extension for merged EROFS image
const EROFS_MERGED_VMDK: &str = "merged_fs.vmdk";

/// Maximum number of rootfs layer devices (erofs + rw layer) allowed in multi-layer EROFS mode.
/// This is a pre-flight sanity check before VMDK merging, to prevent excessive block devices
/// when many layers are used without fsmerge.
const MAX_ROOTFS_LAYER_DEVICES: usize = 129; // 128 EROFS layers + 1 rw layer (129 total)
/// Default runtime directory for generated multi-layer EROFS metadata.
pub(crate) const DEFAULT_KATA_GUEST_ROOT_SHARED_FS: &str = "/run/kata-containers/";
/// PMEM copies contain whole image layers and must not consume tmpfs memory.
const DEFAULT_KATA_PMEM_DIR: &str = "/var/lib/kata-containers/pmem";
// RAMFS_MAGIC from linux/magic.h is not exported by nix.
const RAMFS_MAGIC: FsType = FsType(0x8584_58f6);
/// Template for mkdir option in overlay mount (X-containerd.mkdir.path)
const X_CONTAINERD_MKDIR_PATH: &str = "X-containerd.mkdir.path=";
/// Template for mkdir option passed to guest agent (X-kata.mkdir.path)
const X_KATA_MKDIR_PATH: &str = "X-kata.mkdir.path=";

/// Create the per-container directory under the shared filesystem root.
pub(crate) fn ensure_container_dir(sid: &str, cid: &str) -> Result<PathBuf> {
    let dir = PathBuf::from(kata_types::prefix_with_rootless_dir(
        DEFAULT_KATA_GUEST_ROOT_SHARED_FS,
    ))
    .join(sid)
    .join(cid);
    fs::create_dir_all(&dir).context(format!(
        "failed to create container directory: {}",
        dir.display()
    ))?;

    Ok(dir)
}

/// Generate a merged VMDK layout from multiple EROFS devices.
///
/// For a single device, the EROFS image is used directly without a VMDK
/// wrapper. For multiple devices, this returns a reserved descriptor path and
/// a structured layout but does not create a file at that path. The QEMU
/// backend serializes the layout after preparing its backing files.
///
/// And `erofs_devices` are for host paths to EROFS image files (from `source` and `device=` options)
async fn generate_merged_erofs_vmdk(
    sid: &str,
    cid: &str,
    erofs_devices: &[String],
) -> Result<(String, BlockSourceFormat)> {
    if erofs_devices.is_empty() {
        return Err(anyhow!("no EROFS devices provided"));
    }

    // Validate all device paths exist and are regular files before proceeding.
    for dev_path in erofs_devices {
        let metadata = fs::metadata(dev_path)
            .context(format!("EROFS device path not accessible: {}", dev_path))?;
        if !metadata.is_file() {
            return Err(anyhow!(
                "EROFS device path is not a regular file: {}",
                dev_path
            ));
        }
    }

    // For a single device, use it directly without a VMDK descriptor.
    if erofs_devices.len() == 1 {
        info!(
            sl!(),
            "single EROFS device, using directly: {}", erofs_devices[0]
        );
        return Ok((erofs_devices[0].clone(), BlockSourceFormat::Raw));
    }

    // This reserved path identifies the block device and is included in logs;
    // no descriptor file is created here. The QEMU backend serializes the
    // structured layout using its fdset transport.
    let container_dir = ensure_container_dir(sid, cid)?;
    let vmdk_path = container_dir.join(EROFS_MERGED_VMDK);

    info!(
        sl!(),
        "creating VMDK layout for {} EROFS devices: {}",
        erofs_devices.len(),
        vmdk_path.display()
    );

    let vmdk = create_vmdk_config(erofs_devices).context("failed to create VMDK layout")?;

    Ok((
        vmdk_path.display().to_string(),
        BlockSourceFormat::Vmdk(vmdk),
    ))
}

fn validate_pmem_backing_filesystem(path: &Path) -> Result<()> {
    let fs_type = statfs(path)
        .with_context(|| format!("statfs PMEM backing path {}", path.display()))?
        .filesystem_type();
    if fs_type == TMPFS_MAGIC || fs_type == RAMFS_MAGIC {
        return Err(anyhow!(
            "PMEM backing path {} is on tmpfs/ramfs; use disk-backed storage to avoid host memory-cgroup OOM",
            path.display()
        ));
    }
    Ok(())
}

/// Cloud Hypervisor maps the entire PMEM range, including its 2 MiB alignment padding.
/// Do not extend snapshotter-owned files, which may also be protected by fs-verity.
fn prepare_pmem_erofs_image(
    source: &Path,
    container_dir: &Path,
) -> Result<(PathBuf, Option<tempfile::NamedTempFile>)> {
    const ALIGNMENT: u64 = 2 * 1024 * 1024;
    let metadata =
        fs::metadata(source).with_context(|| format!("stat EROFS image {}", source.display()))?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err(anyhow!(
            "PMEM EROFS image must be a nonempty regular file: {}",
            source.display()
        ));
    }
    let aligned_size = metadata
        .len()
        .checked_next_multiple_of(ALIGNMENT)
        .context("PMEM image size overflow")?;
    if aligned_size == metadata.len() {
        validate_pmem_backing_filesystem(source)?;
        return Ok((source.to_path_buf(), None));
    }

    validate_pmem_backing_filesystem(container_dir)?;
    let image = tempfile::Builder::new()
        .prefix("erofs-pmem-")
        .suffix(".raw")
        .tempfile_in(container_dir)
        .context("create padded PMEM image")?;
    kata_sys_util::fs::reflink_copy(source, image.path())
        .context("copy EROFS layer for PMEM alignment")?;
    // reflink_copy replaces the destination, so reopen it before extending.
    fs::OpenOptions::new()
        .write(true)
        .open(image.path())?
        .set_len(aligned_size)
        .context("pad PMEM EROFS image")?;
    Ok((image.path().to_path_buf(), Some(image)))
}

fn validate_pmem_erofs_mounts(mounts: &[Mount]) -> Result<()> {
    for mount in mounts
        .iter()
        .filter(|m| m.fs_type.eq_ignore_ascii_case(EROFS_ROOTFS_TYPE))
    {
        let options: HashMap<String, String> = mount
            .options
            .iter()
            .filter_map(|opt| {
                opt.split_once('=')
                    .map(|(key, value)| (key.to_string(), value.to_string()))
            })
            .collect();
        if extract_dmverity_annotation(&options).is_some() {
            return Err(anyhow!(
                    "virtio-pmem EROFS DAX does not support dm-verity; use virtio-blk-pci for verified layers"
                ));
        }
    }
    Ok(())
}

/// Create a VMDK layout for multiple EROFS extents (flatten device).
fn create_vmdk_config(erofs_paths: &[String]) -> Result<VmdkConfig> {
    if erofs_paths.is_empty() {
        return Err(anyhow!("empty EROFS path list, cannot create VMDK layout"));
    }

    struct ExtentInfo {
        path: String,
        total_sectors: u64,
    }

    let mut extents: Vec<ExtentInfo> = Vec::with_capacity(erofs_paths.len());
    let mut total_sectors: u64 = 0;

    for erofs_path in erofs_paths {
        let metadata = fs::metadata(erofs_path)
            .context(format!("failed to stat EROFS file: {}", erofs_path))?;

        let file_size = metadata.len();
        if file_size == 0 {
            warn!(sl!(), "EROFS file {} is zero-length, skipping", erofs_path);
            continue;
        }

        let sectors = file_size.div_ceil(512);

        if file_size % 512 != 0 {
            warn!(
                sl!(),
                "EROFS file {} size ({} bytes) is not 512-byte aligned, \
                 rounding up to {} sectors ({} bytes addressable)",
                erofs_path,
                file_size,
                sectors,
                sectors * 512
            );
        }

        total_sectors = total_sectors.checked_add(sectors).ok_or_else(|| {
            anyhow!(
                "total sector count overflow when adding {} ({} sectors)",
                erofs_path,
                sectors
            )
        })?;

        extents.push(ExtentInfo {
            path: erofs_path.clone(),
            total_sectors: sectors,
        });
    }

    if total_sectors == 0 {
        return Err(anyhow!(
            "no valid EROFS files to create VMDK layout (all files are empty)"
        ));
    }

    let mut vmdk = VmdkConfig::default();
    for extent in &extents {
        vmdk.push_extent_chunked(&extent.path, extent.total_sectors);
        info!(
            sl!(),
            "VMDK extent: {} ({} sectors)", extent.path, extent.total_sectors
        );
    }

    info!(
        sl!(),
        "VMDK layout created: total {} sectors, {} source extents",
        total_sectors,
        extents.len()
    );

    Ok(vmdk)
}

/// Generate a GPT-partitioned VMDK layout for per-partition storage creation.
///
/// Returns a reserved descriptor path, structured VMDK layout, GPT layout,
/// and generated metadata files. This function does not create a descriptor
/// file at that path; the QEMU backend serializes the layout using its fdset
/// transport.
fn generate_gpt_vmdk_with_layout(
    sid: &str,
    cid: &str,
    erofs_layers: Vec<ErofsLayer>,
) -> Result<(String, VmdkConfig, GptDiskLayout, GptMetadataFiles)> {
    if erofs_layers.is_empty() {
        return Err(anyhow!("no EROFS layers provided for GPT VMDK generation"));
    }

    // Validate all layer paths exist and are regular files
    for layer in &erofs_layers {
        let metadata = fs::metadata(&layer.path)
            .context(format!("EROFS layer path not accessible: {}", layer.path))?;
        if !metadata.is_file() {
            return Err(anyhow!(
                "EROFS layer path is not a regular file: {}",
                layer.path
            ));
        }
    }

    // Create container directory
    let container_dir = ensure_container_dir(sid, cid)?;
    let vmdk_path = container_dir.join(EROFS_MERGED_VMDK);

    info!(
        sl!(),
        "creating GPT-partitioned VMDK layout for {} EROFS layers: {}",
        erofs_layers.len(),
        vmdk_path.display()
    );

    // Generate GPT metadata files
    let (layout, mut gpt_files) = generate_gpt_metadata(sid, cid, erofs_layers, &container_dir)
        .context("failed to generate GPT metadata")?;

    let (vmdk, pad_paths) =
        create_gpt_vmdk_config(&layout, &gpt_files).context("failed to create GPT VMDK layout")?;
    gpt_files.pad_paths = pad_paths;

    Ok((vmdk_path.display().to_string(), vmdk, layout, gpt_files))
}

/// Create a structured VMDK layout for a GPT-partitioned disk.
///
/// Returns the list of generated padding file paths for cleanup tracking.
fn create_gpt_vmdk_config(
    layout: &GptDiskLayout,
    gpt_files: &GptMetadataFiles,
) -> Result<(VmdkConfig, Vec<PathBuf>)> {
    let mut vmdk = VmdkConfig::default();
    let mut pad_paths: Vec<PathBuf> = Vec::new();

    // 1. GPT head metadata
    vmdk.push_extent(
        &gpt_files.head_path.display().to_string(),
        gpt_files.head_sectors,
        0,
    );
    info!(
        sl!(),
        "VMDK extent: GPT head ({} sectors) at {}",
        gpt_files.head_sectors,
        gpt_files.head_path.display()
    );

    // 2. Layer extents with padding gaps
    // head ends at LBA 2047, so first gap starts at LBA 2048.
    let mut prev_end_lba = gpt_files.head_sectors - 1;

    let metadata_dir = gpt_files.head_path.parent().ok_or_else(|| {
        anyhow!(
            "GPT head file has no parent directory: {}",
            gpt_files.head_path.display()
        )
    })?;

    for (idx, part) in layout.partitions.iter().enumerate() {
        let gap_start_lba = prev_end_lba + 1;
        if part.start_lba > gap_start_lba {
            let gap_sectors = part.start_lba - gap_start_lba;
            let pad_path = metadata_dir.join(format!("pad-{}.img", idx));

            generate_padding_file(&pad_path, gap_sectors).context(format!(
                "failed to generate padding file: {}",
                pad_path.display()
            ))?;

            vmdk.push_extent(&pad_path.display().to_string(), gap_sectors, 0);
            pad_paths.push(pad_path);
        }

        vmdk.push_extent_chunked(&part.layer.path, part.layer.size_sectors);
        info!(
            sl!(),
            "VMDK extent: {} (partition {}, LBA {}-{}, {} sectors)",
            part.layer.path,
            part.partition_number,
            part.start_lba,
            part.end_lba,
            part.layer.size_sectors
        );

        prev_end_lba = part.end_lba;
    }

    info!(
        sl!(),
        "GPT VMDK layout created: total {} sectors, {} partitions",
        layout.total_sectors,
        layout.partitions.len()
    );

    if vmdk.total_sectors() != Some(layout.total_sectors) {
        return Err(anyhow!(
            "GPT VMDK extent size does not match disk layout: {:?} != {}",
            vmdk.total_sectors(),
            layout.total_sectors
        ));
    }

    Ok((vmdk, pad_paths))
}

async fn extract_block_device_info(
    device_info: &DeviceType,
    read_only: bool,
) -> Result<(agent::Storage, String)> {
    // storage
    let mut storage = agent::Storage {
        options: if read_only {
            vec!["ro".to_string()]
        } else {
            Vec::new()
        },
        ..Default::default()
    };
    let mut device_id = String::new();
    if let DeviceType::BlockModern(device_mod) = device_info.clone() {
        let device = device_mod.lock().await.clone();
        storage.driver = device.config.driver_option.clone();
        storage.source = agent_storage_source_from_block_config(&device.config)?;
        device_id = device.device_id;
    }

    Ok((storage, device_id))
}

async fn attach_pmem_erofs_mount(
    device_manager: &RwLock<DeviceManager>,
    mount: &Mount,
    container_dir: &Path,
    container_path: &str,
    device_ids: &mut Vec<String>,
    cleanup_paths: &mut Vec<PathBuf>,
) -> Result<Storage> {
    let sources = std::iter::once(mount.source.as_str()).chain(
        mount
            .options
            .iter()
            .filter_map(|opt| opt.strip_prefix("device=")),
    );
    let mut storages = Vec::new();
    for source in sources {
        let (path, image) = prepare_pmem_erofs_image(Path::new(source), container_dir)?;
        let config = BlockConfigModern {
            driver_option: VIRTIO_PMEM.to_string(),
            path_on_host: path.display().to_string(),
            is_readonly: true,
            ..Default::default()
        };
        let device = do_handle_device(device_manager, &DeviceConfig::BlockCfgModern(config))
            .await
            .context("attach raw EROFS PMEM image")?;
        if let Some(image) = image {
            let (_, path) = image.keep().context("retain PMEM backing image")?;
            cleanup_paths.push(path);
        }
        let (storage, id) = extract_block_device_info(&device, true).await?;
        storages.push(storage);
        device_ids.push(id);
    }
    let mut storages = storages.into_iter();
    let mut storage = storages.next().context("missing EROFS PMEM source")?;
    storage.options.extend(
        mount
            .options
            .iter()
            .filter(|opt| {
                *opt != "loop"
                    && *opt != "rw"
                    && *opt != "dax"
                    && !opt.starts_with("dax=")
                    && !opt.starts_with("device=")
                    && !opt.starts_with("X-kata.")
            })
            .cloned(),
    );
    storage
        .options
        .extend(storages.map(|s| format!("device={}", s.source)));
    storage.options.extend([
        "dax=always".to_string(),
        "X-kata.overlay-lower".to_string(),
        "X-kata.multi-layer=true".to_string(),
    ]);
    storage.fs_type = EROFS_ROOTFS_TYPE.to_string();
    storage.mount_point = container_path.to_string();
    Ok(storage)
}

/// EROFS Multi-Layer Rootfs with overlay support
///
/// Handles the EROFS Multi-Layer where rootfs consists of:
/// - Optional ext4 rw disk -> virtio-blk when host rw backing exists.
/// - EROFS layers -> virtio-blk via VMDK, or separate raw PMEM images with DAX.
/// - Overlay metadata that combines the writable upper with the EROFS lower.
pub(crate) struct ErofsMultiLayerRootfs {
    guest_path: String,
    device_ids: Vec<String>,
    // Writable layer storage (upper layer), typically ext4 and optional when
    // the agent creates a /run-backed upper.
    rwlayer_storage: Option<Storage>,
    // Read-only EROFS layer storages (lower layers), one per partition in GPT mode
    erofs_storages: Vec<Storage>,
    // Generated VMDK metadata or padded PMEM copies, removed after device teardown.
    cleanup_paths: Vec<PathBuf>,
    // Container-scoped runtime directory that may only contain generated helper artifacts.
    generated_artifacts_dir: PathBuf,
}

impl ErofsMultiLayerRootfs {
    pub async fn new(
        device_manager: &RwLock<DeviceManager>,
        sid: &str,
        cid: &str,
        rootfs_mounts: &[Mount],
        _share_fs: &Option<Arc<dyn crate::share_fs::ShareFs>>,
    ) -> Result<Self> {
        let container_path = do_get_guest_path(ROOTFS, cid, false, false);
        let host_path = do_get_host_path(ROOTFS, sid, cid, false, false);

        fs::create_dir_all(&host_path)
            .map_err(|e| anyhow!("failed to create rootfs dir {}: {:?}", host_path, e))?;

        let mut device_ids = Vec::new();
        let mut rwlayer_storage: Option<Storage> = None;
        let mut erofs_storages: Vec<Storage> = Vec::new();
        let mut cleanup_paths: Vec<PathBuf> = Vec::new();
        // Track whether GPT+VMDK erofs layers have already been processed in bulk.
        let mut gpt_erofs_processed = false;

        // Directories to create (X-containerd.mkdir.path)
        let mut mkdir_dirs: Vec<String> = Vec::new();

        let blkdev_info = get_block_device_info(device_manager).await;
        let block_driver = blkdev_info.block_device_driver.clone();
        let use_pmem = block_driver == VIRTIO_PMEM;
        if use_pmem {
            validate_pmem_erofs_mounts(rootfs_mounts)?;
        }
        let generated_artifacts_dir = if use_pmem {
            PathBuf::from(DEFAULT_KATA_PMEM_DIR)
        } else {
            PathBuf::from(kata_types::prefix_with_rootless_dir(
                DEFAULT_KATA_GUEST_ROOT_SHARED_FS,
            ))
        }
        .join(sid)
        .join(cid);

        // Check block device count limit
        let expected_device_count = rootfs_mounts
            .iter()
            .filter(|m| {
                m.fs_type.eq_ignore_ascii_case(RW_LAYER_ROOTFS_TYPE)
                    || m.fs_type.eq_ignore_ascii_case(EROFS_ROOTFS_TYPE)
            })
            .map(|m| {
                1 + if use_pmem && m.fs_type.eq_ignore_ascii_case(EROFS_ROOTFS_TYPE) {
                    m.options
                        .iter()
                        .filter(|o| o.starts_with("device="))
                        .count()
                } else {
                    0
                }
            })
            .sum::<usize>();

        // TODO(Alex Lyn): fsmerge mode with single erofs mount and multiple device= options
        // may require multiple block devices if containerd does not merge layers into one file.
        // This is a fallback or default mode if fsmerge is not enabled.
        if expected_device_count > MAX_ROOTFS_LAYER_DEVICES {
            return Err(anyhow!(
                "exceeded maximum block devices for multi-layer EROFS: {} > {}",
                expected_device_count,
                MAX_ROOTFS_LAYER_DEVICES
            ));
        }

        // Pre-extract mkdir directives from overlay mounts before the main loop,
        // so they are available regardless of mount ordering.
        for mount in rootfs_mounts {
            if matches!(
                mount.fs_type.as_str(),
                "overlay" | "format/overlay" | "format/mkdir/overlay"
            ) {
                for opt in &mount.options {
                    if let Some(mkdir_spec) = opt.strip_prefix(X_CONTAINERD_MKDIR_PATH) {
                        mkdir_dirs.push(mkdir_spec.to_string());
                    }
                }
            }
        }

        // Process each mount in rootfs_mounts to set up devices and storages
        for mount in rootfs_mounts {
            match mount.fs_type.as_str() {
                fmt if fmt.eq_ignore_ascii_case(RW_LAYER_ROOTFS_TYPE) => {
                    // Mount[0]: rw layer -> virtio-blk device /dev/vdX1
                    info!(
                        sl!(),
                        "multi-layer erofs: adding rw layer: {}", mount.source
                    );

                    let device_config = &mut BlockConfigModern {
                        // The writable upper is not an immutable PMEM image.
                        driver_option: if use_pmem {
                            VIRTIO_BLK_PCI.to_string()
                        } else {
                            block_driver.clone()
                        },
                        path_on_host: mount.source.clone(),
                        blkdev_aio: BlockDeviceAio::new(&blkdev_info.block_device_aio),
                        num_queues: blkdev_info.num_queues,
                        queue_size: blkdev_info.queue_size,
                        ..Default::default()
                    };

                    let device_info = do_handle_device(
                        device_manager,
                        &DeviceConfig::BlockCfgModern(device_config.clone()),
                    )
                    .await
                    .context("failed to attach rw block device")?;

                    let (mut rwlayer, device_id) = extract_block_device_info(&device_info, false)
                        .await
                        .context("failed to get block device for rw layer")?;
                    info!(
                        sl!(),
                        "writable block device attached - device_id: {} guest_path: {}",
                        device_id,
                        rwlayer.source
                    );

                    // Filter out "loop" option which is not needed in VM (device is already /dev/vdX)
                    let mut options: Vec<String> = mount
                        .options
                        .iter()
                        .filter(|o| *o != "loop")
                        .cloned()
                        .collect();

                    // RW layer is the writable upper layer (marked with X-kata.overlay-upper)
                    options.push("X-kata.overlay-upper".to_string());
                    options.push("X-kata.multi-layer=true".to_string());

                    // Set up storage for rw layer (upper layer)
                    rwlayer.fs_type = RW_LAYER_ROOTFS_TYPE.to_string();
                    rwlayer.mount_point = container_path.clone();
                    rwlayer.options = options;

                    rwlayer_storage = Some(rwlayer);
                    device_ids.push(device_id);
                }
                fmt if fmt.eq_ignore_ascii_case(EROFS_ROOTFS_TYPE) => {
                    if use_pmem {
                        fs::create_dir_all(&generated_artifacts_dir)
                            .context("create disk-backed PMEM image directory")?;
                        let storage = attach_pmem_erofs_mount(
                            device_manager,
                            mount,
                            &generated_artifacts_dir,
                            &container_path,
                            &mut device_ids,
                            &mut cleanup_paths,
                        )
                        .await?;
                        erofs_storages.push(storage);
                        continue;
                    }

                    // Mount[1]: erofs layers -> virtio-blk via VMDK /dev/vdX2
                    //
                    // Two modes are supported:
                    // 1. fsmerge mode: Single erofs mount with `device=` options pointing to additional files.
                    //    This is used when containerd has already merged layers into a single file.
                    // 2. GPT+VMDK mode: Independent erofs mounts (each mount is a separate layer file).
                    //    This is used when containerd does NOT use fsmerge, and we need to create GPT partitions.

                    // In GPT mode, all erofs layers are processed in bulk on the first
                    // encounter. Skip subsequent erofs mounts but continue iterating
                    // so that later ext4 rw-layer and overlay mounts are still handled.
                    if gpt_erofs_processed {
                        info!(
                            sl!(),
                            "multi-layer erofs: skipping already-processed erofs mount: {}",
                            mount.source
                        );
                        continue;
                    }

                    // Collect all EROFS mounts once with their original indices.
                    let erofs_mounts_indexed: Vec<(usize, &Mount)> = rootfs_mounts
                        .iter()
                        .enumerate()
                        .filter(|(_, m)| m.fs_type.eq_ignore_ascii_case(EROFS_ROOTFS_TYPE))
                        .collect();
                    let total_erofs_mounts = erofs_mounts_indexed.len();
                    // dm-verity metadata path of each EROFS mount, keyed by mount index.
                    let mut dmverity_paths: HashMap<usize, String> = HashMap::new();
                    for (mount_idx, erofs_mount) in &erofs_mounts_indexed {
                        let options_map: HashMap<String, String> = erofs_mount
                            .options
                            .iter()
                            .filter_map(|opt| {
                                opt.split_once('=')
                                    .map(|(k, v)| (k.to_string(), v.to_string()))
                            })
                            .collect();

                        if let Some(dmverity_path) = extract_dmverity_annotation(&options_map) {
                            dmverity_paths.insert(*mount_idx, dmverity_path.to_string());
                        }
                    }

                    // GPT+VMDK mode: used for multiple independent erofs layer files
                    // or when dm-verity is present.
                    if total_erofs_mounts > 1 || !dmverity_paths.is_empty() {
                        info!(
                            sl!(),
                            "multi-layer erofs: using GPT+VMDK mode for {} independent layers",
                            total_erofs_mounts
                        );

                        let mut erofs_layers = Vec::new();
                        // Map: layer source path -> original mount index (for dm-verity lookup)
                        let mut layer_source_to_mount_idx: HashMap<String, usize> = HashMap::new();

                        for (mount_idx, erofs_mount) in &erofs_mounts_indexed {
                            let layer_path = erofs_mount.source.clone();
                            let size_bytes = get_erofs_layer_size(&layer_path).context(format!(
                                "gptdisk: failed to get size of EROFS layer: {}",
                                layer_path
                            ))?;

                            if size_bytes == 0 {
                                warn!(
                                    sl!(),
                                    "gptdisk: EROFS layer {} is zero-length, skipping", layer_path
                                );
                                continue;
                            }

                            let size_sectors = size_bytes.div_ceil(512);
                            let snapshot_id = extract_snapshot_id(&layer_path);

                            layer_source_to_mount_idx.insert(layer_path.clone(), *mount_idx);
                            erofs_layers.push(ErofsLayer {
                                path: layer_path,
                                size_sectors,
                                snapshot_id,
                            });
                        }

                        if erofs_layers.is_empty() {
                            return Err(anyhow!(
                                "gptdisk: no valid EROFS layers found for GPT VMDK"
                            ));
                        }

                        // Generate GPT-partitioned VMDK and get layout information
                        let (erofs_path, vmdk, layout, gpt_files) =
                            generate_gpt_vmdk_with_layout(sid, cid, erofs_layers)
                                .context("gptdisk: failed to generate GPT VMDK")?;

                        // Track every generated file backing this VMDK for cleanup.
                        cleanup_paths.push(gpt_files.head_path.clone());
                        cleanup_paths.extend(gpt_files.pad_paths.iter().cloned());
                        for idx in 0..layout.partitions.len() {
                            if idx > 0 {
                                // Check for padding files (only created when there are gaps)
                                let pad_path = gpt_files
                                    .head_path
                                    .parent()
                                    .unwrap()
                                    .join(format!("pad-{}.img", idx));
                                if pad_path.exists() {
                                    cleanup_paths.push(pad_path);
                                }
                            }
                        }
                        // GPT assembly always produces a structured VMDK layout.
                        // `erofs_path` is its reserved descriptor path. QEMU leaves
                        // no file there, so cleanup is a no-op until a VMM
                        // materializes the descriptor.
                        cleanup_paths.push(PathBuf::from(&erofs_path));

                        info!(
                            sl!(),
                            "GPT VMDK layout created - id: {}, {} partitions",
                            erofs_path,
                            layout.partitions.len()
                        );

                        let device_config = &mut BlockConfigModern {
                            driver_option: block_driver.clone(),
                            source: BlockSourceFormat::Vmdk(vmdk),
                            path_on_host: erofs_path,
                            is_readonly: true,
                            blkdev_aio: BlockDeviceAio::new(&blkdev_info.block_device_aio),
                            num_queues: blkdev_info.num_queues,
                            queue_size: blkdev_info.queue_size,
                            ..Default::default()
                        };

                        let device_info = do_handle_device(
                            device_manager,
                            &DeviceConfig::BlockCfgModern(device_config.clone()),
                        )
                        .await
                        .context("failed to attach GPT VMDK block device")?;

                        let (base_device, device_id) =
                            extract_block_device_info(&device_info, true).await?;
                        info!(
                            sl!(),
                            "GPT VMDK device attached - device_id: {} guest_path: {}",
                            device_id,
                            &base_device.source
                        );

                        device_ids.push(device_id);

                        // Create a storage entry for each GPT partition.
                        //
                        // Ordering guarantee: partitions in `layout` follow the same
                        // order as `erofs_layers`, which was collected by iterating
                        // `rootfs_mounts`. We use source path as the key to look up
                        // the original mount (for dm-verity annotations), so even if
                        // the mount array is reordered in the future, the mapping
                        // remains correct.
                        for (idx, part) in layout.partitions.iter().enumerate() {
                            // Find the original mount by source path (not by index)
                            let original_mount_idx = layer_source_to_mount_idx
                                .get(&part.layer.path)
                                .ok_or_else(|| {
                                    anyhow!(
                                        "gptdisk: internal error — partition {} source path '{}' \
                                         not found in mount-to-layer map",
                                        idx,
                                        part.layer.path
                                    )
                                })?;

                            let mut rolayer = base_device.clone();
                            let mut options: Vec<String> = vec![
                                "X-kata.overlay-lower".to_string(),
                                "X-kata.multi-layer=true".to_string(),
                                "X-kata.gpt-partitioned=true".to_string(),
                                format!("X-kata.partition-number={}", part.partition_number),
                            ];

                            if let Some(dmverity_path) = dmverity_paths.get(original_mount_idx) {
                                info!(
                                    sl!(),
                                    "Found dm-verity annotation for partition {} from {}",
                                    idx,
                                    dmverity_path
                                );

                                let metadata = parse_dmverity_metadata_file(dmverity_path)
                                    .context(format!(
                                    "failed to parse dm-verity metadata file {} for partition {}",
                                    dmverity_path, idx
                                ))?;

                                info!(
                                    sl!(),
                                    "Parsed dm-verity meta for partition {} roothash={}, hashoffset={}",
                                    idx,
                                    metadata.roothash,
                                    metadata.hashoffset
                                );

                                let dmverity_opts =
                                    generate_dmverity_options(&metadata, Some(&part.layer.path));
                                info!(
                                    sl!(),
                                    "Added dm-verity options to partition {}: {:?}",
                                    idx,
                                    dmverity_opts
                                );
                                options.extend(dmverity_opts);
                            }

                            rolayer.fs_type = EROFS_ROOTFS_TYPE.to_string();
                            rolayer.mount_point = container_path.clone();
                            rolayer.options = options;
                            rolayer.source = base_device.source.clone();

                            info!(
                                sl!(),
                                "Created storage for GPT partition {} (partition number {}, LBA {}-{})",
                                idx, part.partition_number, part.start_lba, part.end_lba
                            );

                            erofs_storages.push(rolayer);
                        }

                        // Mark GPT erofs as processed so subsequent erofs mounts
                        // in the loop are skipped, while still allowing ext4 and
                        // overlay mounts to be visited.
                        gpt_erofs_processed = true;
                    } else {
                        // fsmerge mode: Single erofs mount with device= options
                        info!(
                            sl!(),
                            "multi-layer erofs: using fsmerge mode for erofs layers: {}",
                            mount.source
                        );

                        // Collect all EROFS devices: source + `device=` options
                        let mut erofs_devices = vec![mount.source.clone()];
                        for opt in &mount.options {
                            if let Some(device_path) = opt.strip_prefix("device=") {
                                erofs_devices.push(device_path.to_string());
                            }
                        }

                        info!(sl!(), "EROFS devices count: {}", erofs_devices.len());

                        // Build a merged VMDK layout from all EROFS devices.
                        // Multiple devices use VMDK; a single device remains Raw.
                        let (erofs_path, source) =
                            generate_merged_erofs_vmdk(sid, cid, &erofs_devices)
                                .await
                                .context("failed to generate EROFS VMDK")?;

                        let is_vmdk = matches!(&source, BlockSourceFormat::Vmdk(_));

                        info!(
                            sl!(),
                            "EROFS block device config - path: {}, structured VMDK: {}",
                            erofs_path,
                            is_vmdk
                        );

                        // Only a multi-device result has a structured VMDK layout
                        // and reserves `erofs_path` for its descriptor. A
                        // single-device result is raw EROFS, whose source path must
                        // not be tracked as a generated temporary file.
                        if is_vmdk {
                            cleanup_paths.push(PathBuf::from(&erofs_path));
                        }

                        let device_config = &mut BlockConfigModern {
                            driver_option: block_driver.clone(),
                            source,
                            path_on_host: erofs_path,
                            is_readonly: true, // EROFS layers are read-only, must set to avoid "resize" lock errors
                            blkdev_aio: BlockDeviceAio::new(&blkdev_info.block_device_aio),
                            num_queues: blkdev_info.num_queues,
                            queue_size: blkdev_info.queue_size,
                            ..Default::default()
                        };

                        let device_info = do_handle_device(
                            device_manager,
                            &DeviceConfig::BlockCfgModern(device_config.clone()),
                        )
                        .await
                        .context("failed to attach erofs block device")?;

                        let (mut rolayer, device_id) =
                            extract_block_device_info(&device_info, true).await?;
                        info!(
                            sl!(),
                            "erofs device attached - device_id: {} guest_path: {}",
                            device_id,
                            &rolayer.source
                        );

                        let mut options: Vec<String> = mount
                            .options
                            .iter()
                            .filter(|o| {
                                // Filter out options that are not valid erofs mount parameters:
                                // 1. "loop" - not needed in VM, device is already /dev/vdX
                                // 2. "device=" prefix - used for VMDK generation only, not for mount
                                // 3. "X-kata." prefix - metadata markers for kata internals
                                *o != "loop"
                                    && !o.starts_with("device=")
                                    && !o.starts_with("X-kata.")
                            })
                            .cloned()
                            .collect();

                        // Erofs layers are read-only lower layers (marked with X-kata.overlay-lower)
                        options.push("X-kata.overlay-lower".to_string());
                        options.push("X-kata.multi-layer=true".to_string());

                        info!(
                            sl!(),
                            "erofs storage options filtered: {:?} -> {:?}", mount.options, options
                        );

                        rolayer.fs_type = EROFS_ROOTFS_TYPE.to_string();
                        rolayer.mount_point = container_path.clone();
                        rolayer.options = options;

                        erofs_storages.push(rolayer);
                        device_ids.push(device_id);
                    }
                }
                fmt if fmt.eq_ignore_ascii_case("overlay")
                    || fmt.eq_ignore_ascii_case("format/overlay")
                    || fmt.eq_ignore_ascii_case("format/mkdir/overlay") =>
                {
                    // Mount[2]: overlay to combine rwlayer (upper) + erofs (lower)
                    // mkdir directives already extracted before the main loop
                    info!(
                        sl!(),
                        "multi-layer erofs: overlay mount (mkdir directives pre-extracted)"
                    );
                }
                _ => {
                    info!(
                        sl!(),
                        "multi-layer erofs: ignoring unknown mount type: {}", mount.fs_type
                    );
                }
            }
        }

        if device_ids.is_empty() {
            return Err(anyhow!("no devices attached for multi-layer erofs rootfs"));
        }

        // Forward overlay mkdir hints on the EROFS Storage only. The guest agent scans
        // every multi-layer storage for X-kata.mkdir.path; attaching here avoids splitting
        // the same metadata across rwlayer vs erofs when an ext4 upper exists.
        let mkdir_options = mkdir_dirs
            .iter()
            .map(|dir| format!("{}{}", X_KATA_MKDIR_PATH, dir))
            .collect::<Vec<_>>();
        if let Some(erofs) = erofs_storages.first_mut() {
            erofs.options.extend(mkdir_options);
        }

        Ok(Self {
            guest_path: container_path,
            device_ids,
            rwlayer_storage,
            erofs_storages,
            cleanup_paths,
            generated_artifacts_dir,
        })
    }
}

#[async_trait]
impl Rootfs for ErofsMultiLayerRootfs {
    async fn get_guest_rootfs_path(&self) -> Result<String> {
        Ok(self.guest_path.clone())
    }

    async fn get_rootfs_mount(&self) -> Result<Vec<oci::Mount>> {
        Ok(Vec::new()) // For multi-layer EROFS, the actual mount is handled by guest agent, so return empty here.
    }

    async fn get_storage(&self) -> Option<Vec<Storage>> {
        // Return all storages for multi-layer EROFS. The rw layer is optional;
        // when absent, the agent creates a /run-backed upper dir. In GPT mode,
        // each partition has its own EROFS storage entry.
        let mut storages = Vec::new();

        if let Some(rwlayer) = self.rwlayer_storage.clone() {
            storages.push(rwlayer);
        }

        // Add all EROFS layer storages (single storage in fsmerge mode, multiple in GPT mode)
        for erofs in &self.erofs_storages {
            storages.push(erofs.clone());
        }

        if storages.is_empty() {
            None
        } else {
            Some(storages)
        }
    }

    async fn get_device_ids(&self) -> Result<Vec<String>> {
        Ok(self.device_ids.clone())
    }

    async fn cleanup(&self, device_manager: &RwLock<DeviceManager>) -> Result<()> {
        // Helper function to safely remove a file if it exists and is within the specified directory.
        let safely_remove_file = |path: &Path, dir: &Path| -> Result<()> {
            if path.starts_with(dir) && path.exists() {
                fs::remove_file(path)
                    .context(format!("failed to remove file: {}", path.display()))?;
            }
            Ok(())
        };

        let mut dm = device_manager.write().await;
        for device_id in &self.device_ids {
            dm.try_remove_device(device_id).await?;
        }

        // Remove generated backing files only after all devices are detached.
        for file_path in &self.cleanup_paths {
            safely_remove_file(file_path, &self.generated_artifacts_dir)?;
        }

        Ok(())
    }
}

fn overlay_like(fs_type: &str) -> bool {
    matches!(
        fs_type.to_ascii_lowercase().as_str(),
        "overlay" | "format/overlay" | "format/mkdir/overlay"
    )
}

/// Check if mounts represent a multi-layer EROFS rootfs.
///
/// Matches what the containerd erofs snapshotter sends for an active snapshot:
/// an EROFS lower layer plus an overlay mount. With host rw backing enabled,
/// the mount list also includes an ext4 `rwlayer.img`; with `default_size="0"`
/// it does not, and the agent creates the writable upper under `/run`.
///
/// This is only the coarse dispatcher check; `ErofsMultiLayerRootfs::new`
/// parses the optional rwlayer and overlay metadata.
pub fn is_erofs_multi_layer(rootfs_mounts: &[Mount]) -> bool {
    if rootfs_mounts.len() < 2 {
        return false;
    }

    let has_erofs = rootfs_mounts
        .iter()
        .any(|m| m.fs_type.eq_ignore_ascii_case(EROFS_ROOTFS_TYPE));

    if !has_erofs {
        return false;
    }

    rootfs_mounts.iter().any(|m| overlay_like(&m.fs_type))
}

#[cfg(test)]
mod tests {
    use super::{
        is_erofs_multi_layer, prepare_pmem_erofs_image, validate_pmem_erofs_mounts,
        EROFS_ROOTFS_TYPE, RW_LAYER_ROOTFS_TYPE,
    };
    use kata_types::mount::Mount;
    use std::fs;
    use std::io::{Read, Seek, SeekFrom};
    use std::path::PathBuf;

    fn mount(fs_type: &str, options: &[&str]) -> Mount {
        Mount {
            fs_type: fs_type.to_string(),
            options: options.iter().map(|s| (*s).to_string()).collect(),
            destination: PathBuf::from("/"),
            ..Default::default()
        }
    }

    #[test]
    fn pmem_erofs_padding_preserves_source_and_data() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("layer.erofs");
        let contents = vec![0x5a; 4096];
        fs::write(&source, &contents).unwrap();
        let (path, image) = prepare_pmem_erofs_image(&source, dir.path()).unwrap();
        assert!(image.is_some());
        assert_ne!(path, source);
        assert_eq!(fs::read(&source).unwrap(), contents);
        assert_eq!(fs::metadata(&path).unwrap().len(), 2 * 1024 * 1024);
        let mut file = fs::File::open(&path).unwrap();
        let mut prefix = vec![0; contents.len()];
        file.read_exact(&mut prefix).unwrap();
        assert_eq!(prefix, contents);
        file.seek(SeekFrom::Start(contents.len() as u64)).unwrap();
        let mut padding = Vec::new();
        file.read_to_end(&mut padding).unwrap();
        assert!(padding.iter().all(|&b| b == 0));
        drop(image);
        assert!(!path.exists());
        assert!(source.exists());
    }

    #[test]
    fn pmem_erofs_reuses_aligned_images_and_rejects_empty_images() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("layer.erofs");
        let file = fs::File::create(&source).unwrap();
        assert!(prepare_pmem_erofs_image(&source, dir.path()).is_err());
        assert!(prepare_pmem_erofs_image(dir.path(), dir.path()).is_err());
        file.set_len(2 * 1024 * 1024).unwrap();
        let (path, image) = prepare_pmem_erofs_image(&source, dir.path()).unwrap();
        assert_eq!(path, source);
        assert!(image.is_none());
    }

    #[test]
    fn pmem_erofs_rejects_tmpfs_copies_and_aligned_sources() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("layer.erofs");
        fs::write(&source, [0x5a; 4096]).unwrap();
        let memory_dir = tempfile::tempdir_in("/dev/shm").unwrap();

        let error = prepare_pmem_erofs_image(&source, memory_dir.path()).unwrap_err();
        assert!(error.to_string().contains("tmpfs/ramfs"));
        assert_eq!(fs::read_dir(memory_dir.path()).unwrap().count(), 0);

        let aligned_source = memory_dir.path().join("aligned.erofs");
        fs::File::create(&aligned_source)
            .unwrap()
            .set_len(2 * 1024 * 1024)
            .unwrap();
        let error = prepare_pmem_erofs_image(&aligned_source, dir.path()).unwrap_err();
        assert!(error.to_string().contains("tmpfs/ramfs"));
        assert_eq!(fs::metadata(source).unwrap().len(), 4096);
    }

    #[test]
    fn pmem_erofs_rejects_verity_before_attaching_devices() {
        let mounts = vec![
            mount(EROFS_ROOTFS_TYPE, &["ro"]),
            mount(EROFS_ROOTFS_TYPE, &["X-containerd.dmverity=/metadata"]),
            mount("overlay", &[]),
        ];
        assert!(validate_pmem_erofs_mounts(&mounts)
            .unwrap_err()
            .to_string()
            .contains("dm-verity"));
        assert!(validate_pmem_erofs_mounts(&mounts[..1]).is_ok());
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[tokio::test]
    async fn pmem_erofs_attaches_independent_and_fsmerge_raw_devices() {
        use super::attach_pmem_erofs_mount;
        use hypervisor::{ch::CloudHypervisor, device::device_manager::DeviceManager};
        use kata_types::config::hypervisor::{Hypervisor, VIRTIO_PMEM};
        use std::sync::Arc;
        use tokio::sync::RwLock;

        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.erofs");
        let second = dir.path().join("second.erofs");
        let third = dir.path().join("third.erofs");
        for path in [&first, &second, &third] {
            fs::write(path, vec![0x5a; 4096]).unwrap();
        }
        let hypervisor = Arc::new(CloudHypervisor::new());
        let mut config = Hypervisor::default();
        config.blockdev_info.block_device_driver = VIRTIO_PMEM.to_string();
        hypervisor.set_hypervisor_config(config).await;
        let manager = RwLock::new(DeviceManager::new(hypervisor, None).await.unwrap());
        let mut ids = Vec::new();
        let mut paths = Vec::new();
        let mut layer = mount(
            EROFS_ROOTFS_TYPE,
            &["ro", "loop", &format!("device={}", second.display())],
        );
        layer.source = first.display().to_string();
        let storage = attach_pmem_erofs_mount(
            &manager,
            &layer,
            dir.path(),
            "/rootfs",
            &mut ids,
            &mut paths,
        )
        .await
        .unwrap();
        assert_eq!(storage.driver, "nvdimm");
        assert_eq!(storage.source, "/dev/pmem0");
        assert_eq!(storage.fs_type, "erofs");
        assert_eq!(storage.mount_point, "/rootfs");
        assert!(storage.options.contains(&"device=/dev/pmem1".to_string()));
        assert!(storage.options.contains(&"dax=always".to_string()));
        assert!(storage
            .options
            .contains(&"X-kata.overlay-lower".to_string()));
        assert!(!storage
            .options
            .iter()
            .any(|o| o == "loop" || o.contains("gpt")));
        layer.source = third.display().to_string();
        layer.options.clear();
        let storage = attach_pmem_erofs_mount(
            &manager,
            &layer,
            dir.path(),
            "/rootfs",
            &mut ids,
            &mut paths,
        )
        .await
        .unwrap();
        assert_eq!(storage.source, "/dev/pmem2");
        assert_eq!(ids.len(), 3);
        assert_eq!(paths.len(), 3);
        for path in paths {
            assert_eq!(path.extension().unwrap(), "raw");
            assert_eq!(fs::metadata(path).unwrap().len(), 2 * 1024 * 1024);
        }
    }

    #[test]
    fn is_erofs_multi_layer_rejects_short_list() {
        assert!(!is_erofs_multi_layer(&[]));
        assert!(!is_erofs_multi_layer(&[mount(EROFS_ROOTFS_TYPE, &[])]));
    }

    #[test]
    fn is_erofs_multi_layer_requires_erofs() {
        let mounts = vec![mount(RW_LAYER_ROOTFS_TYPE, &["rw"]), mount("overlay", &[])];
        assert!(!is_erofs_multi_layer(&mounts));
    }

    #[test]
    fn is_erofs_multi_layer_ext4_rw_erofs_and_overlay() {
        let mounts = vec![
            mount(RW_LAYER_ROOTFS_TYPE, &["rw"]),
            mount(EROFS_ROOTFS_TYPE, &[]),
            mount("overlay", &[]),
        ];
        assert!(is_erofs_multi_layer(&mounts));
    }

    #[test]
    fn is_erofs_multi_layer_implicit_upper_erofs_and_overlay_variants() {
        for overlay_type in ["overlay", "format/overlay", "format/mkdir/overlay"] {
            let mounts = vec![mount(EROFS_ROOTFS_TYPE, &[]), mount(overlay_type, &[])];
            assert!(
                is_erofs_multi_layer(&mounts),
                "expected multi-layer for overlay type {}",
                overlay_type
            );
        }
    }

    #[test]
    fn is_erofs_multi_layer_erofs_without_overlay_or_rw_is_false() {
        let mounts = vec![mount(EROFS_ROOTFS_TYPE, &[]), mount("btrfs", &[])];
        assert!(!is_erofs_multi_layer(&mounts));
    }

    #[test]
    fn is_erofs_multi_layer_does_not_validate_optional_rwlayer_options() {
        // The dispatcher only requires EROFS + overlay. Detailed rwlayer
        // interpretation is handled by ErofsMultiLayerRootfs::new.
        let mounts = vec![
            mount(RW_LAYER_ROOTFS_TYPE, &["ro"]),
            mount(EROFS_ROOTFS_TYPE, &[]),
            mount("overlay", &[]),
        ];
        assert!(is_erofs_multi_layer(&mounts));
    }
}
