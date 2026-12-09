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

use super::{dm_linear, Rootfs, RootfsSnapshotArtifacts, SnapshotDiskPath, ROOTFS};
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
    BlockConfigModern, BlockDeviceAio, BlockDeviceFormat,
};
use kata_sys_util::fs::reflink_copy_0600;
use kata_types::config::hypervisor::{VIRTIO_BLK_PCI, VIRTIO_PMEM};
use kata_types::gpt_disk::{
    extract_dmverity_annotation, extract_snapshot_id, generate_dmverity_options,
    generate_gpt_metadata, generate_padding_file, get_erofs_layer_size,
    parse_dmverity_metadata_file, ErofsLayer, GptDiskLayout, GptMetadataFiles,
};
use kata_types::mount::Mount;
use nix::sys::statfs::{statfs, FsType, TMPFS_MAGIC};
use oci_spec::runtime as oci;
use std::collections::HashMap;
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tempfile::NamedTempFile;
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
/// Maximum sectors per 2GB extent (2GB / 512 bytes per sector)
const MAX_2GB_EXTENT_SECTORS: u64 = 0x8000_0000 >> 9;
/// Sectors per track for VMDK geometry
const SECTORS_PER_TRACK: u64 = 63;
/// Number of heads for VMDK geometry
const NUMBER_HEADS: u64 = 16;
/// VMDK subformat type (twoGbMaxExtentFlat for large files)
const VMDK_SUBFORMAT: &str = "twoGbMaxExtentFlat";
/// VMDK adapter type
const VMDK_ADAPTER_TYPE: &str = "ide";
/// VMDK hardware version
const VMDK_HW_VERSION: &str = "4";
/// Default shared directory for guest rootfs VMDK files (for multi-layer EROFS)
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

/// Generate merged VMDK file from multiple EROFS devices
///
/// Creates a VMDK descriptor that combines multiple EROFS images into a single
/// virtual block device (flatten device). For a single device, the EROFS image
/// is used directly without a VMDK wrapper.
///
/// And `erofs_devices` are for host paths to EROFS image files (from `source` and `device=` options)
async fn generate_merged_erofs_vmdk(
    sid: &str,
    cid: &str,
    erofs_devices: &[String],
) -> Result<(String, BlockDeviceFormat)> {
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

    // For single device, use it directly with Raw format (no need for VMDK descriptor)
    if erofs_devices.len() == 1 {
        info!(
            sl!(),
            "single EROFS device, using directly with Raw format: {}", erofs_devices[0]
        );
        return Ok((erofs_devices[0].clone(), BlockDeviceFormat::Raw));
    }

    // For multiple devices, create VMDK descriptor
    let container_dir = ensure_container_dir(sid, cid)?;
    let vmdk_path = container_dir.join(EROFS_MERGED_VMDK);

    info!(
        sl!(),
        "creating VMDK descriptor for {} EROFS devices: {}",
        erofs_devices.len(),
        vmdk_path.display()
    );

    // create_vmdk_descriptor uses atomic write (temp + rename) internally,
    // so a failure will not leave a corrupt descriptor file.
    create_vmdk_descriptor(&vmdk_path, erofs_devices)
        .context("failed to create VMDK descriptor")?;

    Ok((vmdk_path.display().to_string(), BlockDeviceFormat::Vmdk))
}

/// Helper struct for writing VMDK descriptor files atomically.
///
/// Encapsulates the common VMDK descriptor format: header, extent descriptions,
/// DDB footer, and atomic write (temp file + rename). Used by both fsmerge mode
/// (`create_vmdk_descriptor`) and GPT mode (`create_gpt_vmdk_descriptor`).
struct VmdkDescriptorWriter {
    writer: BufWriter<NamedTempFile>,
    final_path: PathBuf,
}

impl VmdkDescriptorWriter {
    fn new(vmdk_path: &Path) -> Result<Self> {
        if vmdk_path.components().any(|c| c == Component::ParentDir) {
            return Err(anyhow!("Invalid input: {}", vmdk_path.display()));
        }
        let parent = vmdk_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file = NamedTempFile::new_in(parent).context(format!(
            "failed to create temp VMDK file: {}",
            vmdk_path.display()
        ))?;
        let mut writer = BufWriter::new(file);

        writeln!(writer, "# Disk DescriptorFile")?;
        writeln!(writer, "version=1")?;
        writeln!(writer, "CID=fffffffe")?;
        writeln!(writer, "parentCID=ffffffff")?;
        writeln!(writer, "createType=\"{}\"", VMDK_SUBFORMAT)?;
        writeln!(writer)?;
        writeln!(writer, "# Extent description")?;

        Ok(Self {
            writer,
            final_path: vmdk_path.to_path_buf(),
        })
    }

    // Write a single extent line (no 2GB chunking).
    fn write_extent(&mut self, path: &str, sectors: u64, file_offset: u64) -> Result<()> {
        writeln!(
            self.writer,
            "RW {} FLAT \"{}\" {}",
            sectors, path, file_offset
        )?;
        Ok(())
    }

    // Write extent lines with 2GB chunking for large files.
    fn write_extent_chunked(&mut self, path: &str, total_sectors: u64) -> Result<()> {
        let mut remaining = total_sectors;
        let mut file_offset: u64 = 0;
        while remaining > 0 {
            let chunk = remaining.min(MAX_2GB_EXTENT_SECTORS);
            self.write_extent(path, chunk, file_offset)?;
            file_offset += chunk;
            remaining -= chunk;
        }
        Ok(())
    }

    // Write DDB footer, flush, and atomically rename to final path.
    fn finalize(mut self, total_sectors: u64) -> Result<()> {
        writeln!(self.writer)?;

        let cylinders = total_sectors.div_ceil(SECTORS_PER_TRACK * NUMBER_HEADS);

        writeln!(self.writer, "# The Disk Data Base")?;
        writeln!(self.writer, "#DDB")?;
        writeln!(self.writer)?;
        writeln!(
            self.writer,
            "ddb.virtualHWVersion = \"{}\"",
            VMDK_HW_VERSION
        )?;
        writeln!(self.writer, "ddb.geometry.cylinders = \"{}\"", cylinders)?;
        writeln!(self.writer, "ddb.geometry.heads = \"{}\"", NUMBER_HEADS)?;
        writeln!(
            self.writer,
            "ddb.geometry.sectors = \"{}\"",
            SECTORS_PER_TRACK
        )?;
        writeln!(self.writer, "ddb.adapterType = \"{}\"", VMDK_ADAPTER_TYPE)?;

        self.writer
            .flush()
            .context("failed to flush VMDK descriptor")?;
        let final_path = self.final_path;
        self.writer
            .into_inner()?
            .persist(&final_path)
            .with_context(|| format!("failed to publish VMDK {}", final_path.display()))?;

        Ok(())
    }
}

pub(super) fn validate_pmem_backing_filesystem(path: &Path) -> Result<()> {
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

/// Create VMDK descriptor for multiple EROFS extents (flatten device).
fn create_vmdk_descriptor(vmdk_path: &Path, erofs_paths: &[String]) -> Result<()> {
    if erofs_paths.is_empty() {
        return Err(anyhow!(
            "empty EROFS path list, cannot create VMDK descriptor"
        ));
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
            "no valid EROFS files to create VMDK descriptor (all files are empty)"
        ));
    }

    let mut vmdk = VmdkDescriptorWriter::new(vmdk_path)?;
    for extent in &extents {
        vmdk.write_extent_chunked(&extent.path, extent.total_sectors)?;
        info!(
            sl!(),
            "VMDK extent: {} ({} sectors, {} extent chunk(s))",
            extent.path,
            extent.total_sectors,
            extent.total_sectors.div_ceil(MAX_2GB_EXTENT_SECTORS)
        );
    }

    vmdk.finalize(total_sectors)?;

    info!(
        sl!(),
        "VMDK descriptor created: {} (total {} sectors, {} extents)",
        vmdk_path.display(),
        total_sectors,
        extents.len()
    );

    Ok(())
}

/// Generate GPT-partitioned VMDK and return layout information for per-partition storage creation
///
/// Returns: (vmdk_path, BlockDeviceFormat::Vmdk, GptDiskLayout, GptMetadataFiles)
fn generate_gpt_vmdk_with_layout(
    sid: &str,
    cid: &str,
    erofs_layers: Vec<ErofsLayer>,
) -> Result<(String, BlockDeviceFormat, GptDiskLayout, GptMetadataFiles)> {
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
        "creating GPT-partitioned VMDK for {} EROFS layers: {}",
        erofs_layers.len(),
        vmdk_path.display()
    );

    // Generate GPT metadata files
    let (layout, mut gpt_files) = generate_gpt_metadata(sid, cid, erofs_layers, &container_dir)
        .context("failed to generate GPT metadata")?;

    // Create VMDK descriptor with GPT layout and collect generated padding paths
    let pad_paths = create_gpt_vmdk_descriptor(&vmdk_path, &layout, &gpt_files)
        .context("failed to create GPT VMDK descriptor")?;
    gpt_files.pad_paths = pad_paths;

    Ok((
        vmdk_path.display().to_string(),
        BlockDeviceFormat::Vmdk,
        layout,
        gpt_files,
    ))
}

/// Create VMDK descriptor for GPT-partitioned disk
///
/// Returns the list of generated padding file paths for cleanup tracking.
fn create_gpt_vmdk_descriptor(
    vmdk_path: &Path,
    layout: &GptDiskLayout,
    gpt_files: &GptMetadataFiles,
) -> Result<Vec<PathBuf>> {
    let mut vmdk = VmdkDescriptorWriter::new(vmdk_path)?;
    let mut pad_paths: Vec<PathBuf> = Vec::new();

    // 1. GPT head metadata
    vmdk.write_extent(
        &gpt_files.head_path.display().to_string(),
        gpt_files.head_sectors,
        0,
    )?;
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

            let padding = NamedTempFile::new_in(metadata_dir)?;
            generate_padding_file(padding.path(), gap_sectors).context(format!(
                "failed to generate padding file: {}",
                pad_path.display()
            ))?;
            padding.persist(&pad_path).with_context(|| {
                format!("failed to publish padding file: {}", pad_path.display())
            })?;

            vmdk.write_extent(&pad_path.display().to_string(), gap_sectors, 0)?;
            pad_paths.push(pad_path);
        }

        vmdk.write_extent_chunked(&part.layer.path, part.layer.size_sectors)?;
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

    vmdk.finalize(layout.total_sectors)?;

    info!(
        sl!(),
        "GPT VMDK descriptor created: {} (total {} sectors, {} partitions)",
        vmdk_path.display(),
        layout.total_sectors,
        layout.partitions.len()
    );

    Ok(pad_paths)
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
    pmem_sources: &mut Vec<PathBuf>,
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
        pmem_sources.push(path);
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
    // Keep the dm-linear disk around until cleanup.
    linear_disk: Option<dm_linear::LinearDisk>,
    cri_name: String,
    container_id: String,
    guest_path: String,
    device_ids: Vec<String>,
    // Writable layer storage (upper layer), typically ext4 and optional when
    // the agent creates a /run-backed upper.
    rwlayer_storage: Option<Storage>,
    // Read-only EROFS layer storages (lower layers), one per partition in GPT mode
    erofs_storages: Vec<Storage>,
    // Path to generated VMDK descriptor (only set when multiple EROFS devices are merged)
    vmdk_path: Option<PathBuf>,
    // Paths to generated GPT metadata files (head, padding) for cleanup
    gpt_metadata_paths: Vec<PathBuf>,
    // Padded PMEM copies, removed after device teardown.
    cleanup_paths: Vec<PathBuf>,
    // Container-scoped runtime directory that may only contain generated helper artifacts.
    generated_artifacts_dir: PathBuf,
    writable_source: Option<PathBuf>,
    readonly_sources: Vec<PathBuf>,
    readonly_disk_path: Option<PathBuf>,
    pmem_sources: Vec<PathBuf>,
    gpt_partitioned: bool,
    gpt_layout: Option<GptDiskLayout>,
    gpt_files: Option<GptMetadataFiles>,
}

impl ErofsMultiLayerRootfs {
    pub async fn new(
        device_manager: &RwLock<DeviceManager>,
        sid: &str,
        cid: &str,
        cri_name: &str,
        rootfs_mounts: &[Mount],
        _share_fs: &Option<Arc<dyn crate::share_fs::ShareFs>>,
        use_dm_linear: bool,
    ) -> Result<Self> {
        let container_path = do_get_guest_path(ROOTFS, cid, false, false);
        let host_path = do_get_host_path(ROOTFS, sid, cid, false, false);

        fs::create_dir_all(&host_path)
            .map_err(|e| anyhow!("failed to create rootfs dir {}: {:?}", host_path, e))?;

        let mut device_ids = Vec::new();
        let mut linear_disk = None;
        let mut rwlayer_storage: Option<Storage> = None;
        let mut erofs_storages: Vec<Storage> = Vec::new();
        let mut vmdk_path: Option<PathBuf> = None;
        let mut gpt_metadata_paths: Vec<PathBuf> = Vec::new();
        let mut cleanup_paths: Vec<PathBuf> = Vec::new();
        let mut writable_source: Option<PathBuf> = None;
        let mut readonly_sources: Vec<PathBuf> = Vec::new();
        let mut readonly_disk_path: Option<PathBuf> = None;
        let mut pmem_sources = Vec::new();
        let mut gpt_partitioned = false;
        let mut snapshot_gpt_layout: Option<GptDiskLayout> = None;
        let mut snapshot_gpt_files: Option<GptMetadataFiles> = None;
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
                        format: BlockDeviceFormat::Raw,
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
                    writable_source = Some(PathBuf::from(&mount.source));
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
                            &mut pmem_sources,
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

                    // GPT+VMDK mode: Independent erofs layer files
                    if total_erofs_mounts > 1 || has_dmverity(&erofs_mounts_indexed) {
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
                                "gptdisk: no valid EROFS layers found for GPT disk"
                            ));
                        }

                        // Generate a GPT-partitioned disk and get layout information
                        let (erofs_path, erofs_format, layout, gpt_files) = if use_dm_linear {
                            // dm_linear is a workaround because OpenVMM does not support VMDK yet.
                            let (disk, layout, metadata) =
                                dm_linear::generate_gpt_linear_with_layout(sid, cid, erofs_layers)
                                    .await
                                    .context("gptdisk: failed to generate GPT dm-linear disk")?;
                            let path = disk.path().display().to_string();
                            linear_disk = Some(disk);
                            (path, BlockDeviceFormat::Raw, layout, metadata)
                        } else {
                            generate_gpt_vmdk_with_layout(sid, cid, erofs_layers)
                                .context("gptdisk: failed to generate GPT VMDK")?
                        };

                        // Track VMDK path for cleanup
                        if erofs_format == BlockDeviceFormat::Vmdk {
                            vmdk_path = Some(PathBuf::from(&erofs_path));
                        }
                        readonly_disk_path = Some(PathBuf::from(&erofs_path));
                        readonly_sources = layout
                            .partitions
                            .iter()
                            .map(|partition| PathBuf::from(&partition.layer.path))
                            .collect();
                        gpt_partitioned = true;
                        snapshot_gpt_layout = Some(layout.clone());
                        snapshot_gpt_files = Some(gpt_files.clone());

                        // Track GPT metadata files (head + padding) for cleanup
                        gpt_metadata_paths.push(gpt_files.head_path.clone());
                        gpt_metadata_paths.extend(gpt_files.pad_paths.iter().cloned());
                        for idx in 0..layout.partitions.len() {
                            if idx > 0 {
                                // Check for padding files (only created when there are gaps)
                                let pad_path = gpt_files
                                    .head_path
                                    .parent()
                                    .unwrap()
                                    .join(format!("pad-{}.img", idx));
                                if pad_path.exists() {
                                    gpt_metadata_paths.push(pad_path);
                                }
                            }
                        }

                        info!(
                            sl!(),
                            "GPT VMDK created - path: {}, format: {:?}, {} partitions",
                            erofs_path,
                            erofs_format,
                            layout.partitions.len()
                        );

                        let device_config = &mut BlockConfigModern {
                            driver_option: block_driver.clone(),
                            format: erofs_format,
                            // Kata generates and owns this descriptor after validating each
                            // extent. Generated metadata lives under /run while EROFS layers
                            // live under /var/lib/containerd, making / their common anchor.
                            extent_anchor_path: Some(PathBuf::from("/")),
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
                            let original_mount = &rootfs_mounts[*original_mount_idx];

                            let mut rolayer = base_device.clone();
                            let mut options: Vec<String> = vec![
                                "X-kata.overlay-lower".to_string(),
                                "X-kata.multi-layer=true".to_string(),
                                "X-kata.gpt-partitioned=true".to_string(),
                                format!("X-kata.partition-number={}", part.partition_number),
                            ];

                            // Look up dm-verity annotation from the original mount
                            let options_map: HashMap<String, String> = original_mount
                                .options
                                .iter()
                                .filter_map(|opt| {
                                    opt.split_once('=')
                                        .map(|(k, v)| (k.to_string(), v.to_string()))
                                })
                                .collect();

                            if let Some(dmverity_path) = extract_dmverity_annotation(&options_map) {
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
                        if use_dm_linear {
                            return Err(anyhow!(
                                "OpenVMM's dm-linear workaround does not support fsmerge EROFS mounts; use independent EROFS layers"
                            ));
                        }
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

                        // Generate merged VMDK file from all EROFS devices
                        // Returns (path, format) - format is Vmdk for multiple devices, Raw for single device
                        let (erofs_path, erofs_format) =
                            generate_merged_erofs_vmdk(sid, cid, &erofs_devices)
                                .await
                                .context("failed to generate EROFS VMDK")?;

                        // Track VMDK path for cleanup (only when VMDK is actually created)
                        if erofs_format == BlockDeviceFormat::Vmdk {
                            vmdk_path = Some(PathBuf::from(&erofs_path));
                        }
                        readonly_disk_path = Some(PathBuf::from(&erofs_path));
                        readonly_sources = erofs_devices.iter().map(PathBuf::from).collect();
                        let extent_anchor_path =
                            (erofs_format == BlockDeviceFormat::Vmdk).then(|| PathBuf::from("/"));

                        info!(
                            sl!(),
                            "EROFS block device config - path: {}, format: {:?}",
                            erofs_path,
                            erofs_format
                        );

                        let device_config = &mut BlockConfigModern {
                            driver_option: block_driver.clone(),
                            format: erofs_format, // Vmdk for multiple devices, Raw for single device
                            extent_anchor_path,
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
            cri_name: cri_name.to_string(),
            linear_disk,
            container_id: cid.to_string(),
            guest_path: container_path,
            device_ids,
            rwlayer_storage,
            erofs_storages,
            vmdk_path,
            gpt_metadata_paths,
            cleanup_paths,
            generated_artifacts_dir,
            writable_source,
            readonly_sources,
            pmem_sources,
            readonly_disk_path: if use_pmem {
                None
            } else {
                Some(readonly_disk_path.context("missing EROFS readonly disk path")?)
            },
            gpt_partitioned,
            gpt_layout: snapshot_gpt_layout,
            gpt_files: snapshot_gpt_files,
        })
    }

    fn snapshot_directory(&self, destination: &Path) -> Result<PathBuf> {
        let mut components = Path::new(&self.container_id).components();
        if !matches!(components.next(), Some(Component::Normal(_))) || components.next().is_some() {
            return Err(anyhow!(
                "source container ID is not a clean path component: {}",
                self.container_id
            ));
        }
        let directory = destination.join("containers").join(&self.container_id);
        fs::create_dir_all(&directory)
            .with_context(|| format!("create rootfs snapshot directory {}", directory.display()))?;
        Ok(directory)
    }

    fn copy_snapshot_file(source: &Path, destination: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(source)
            .with_context(|| format!("stat snapshot source {}", source.display()))?;
        if !metadata.file_type().is_file() {
            return Err(anyhow!(
                "snapshot source is not a regular file: {}",
                source.display()
            ));
        }
        reflink_copy_0600(source, destination).with_context(|| {
            format!(
                "copy snapshot file {} to {}",
                source.display(),
                destination.display()
            )
        })?;
        Ok(())
    }

    /// Rewrite extent paths in a Kata-generated snapshot VMDK relative to `directory`,
    /// which contains the descriptor and its packaged extents. This keeps references
    /// valid when staging is renamed to the final snapshot directory or the bundle moves.
    ///
    /// For a snapshot published to `/var/lib/kata/snapshots/my-snapshot`, staging
    /// is its sibling `.my-snapshot.partial-<uuid>`. With `directory` set to
    /// `/var/lib/kata/snapshots/.my-snapshot.partial-<uuid>/containers/id`, these lines:
    ///
    /// ```text
    /// RW 2048 FLAT "/var/lib/kata/snapshots/.my-snapshot.partial-<uuid>/containers/id/gpt-head.img" 0
    /// RW 8 FLAT "/var/lib/kata/snapshots/.my-snapshot.partial-<uuid>/containers/id/lower-0000.erofs" 16
    /// ```
    ///
    /// become:
    ///
    /// ```text
    /// RW 2048 FLAT "gpt-head.img" 0
    /// RW 8 FLAT "lower-0000.erofs" 16
    /// ```
    /// With the VMDK file itself residing in the same `directory`.
    fn relativize_snapshot_descriptor(descriptor: &Path, directory: &Path) -> Result<()> {
        let contents = fs::read_to_string(descriptor)?;
        let mut extent_count = 0;
        let mut relative_descriptor = Vec::new();
        for line in contents.lines() {
            if !line.starts_with("RW ") {
                relative_descriptor.push(line.to_string());
                continue;
            }
            let parts = line.split('"').collect::<Vec<_>>();
            if parts.len() != 3 {
                return Err(anyhow!(
                    "VMDK extent must contain exactly one quoted path: {line}"
                ));
            }
            let source = Path::new(parts[1]);
            let relative = source.strip_prefix(directory).with_context(|| {
                format!(
                    "snapshot VMDK extent {} is outside descriptor directory {}",
                    source.display(),
                    directory.display()
                )
            })?;
            if relative
                .components()
                .any(|component| !matches!(component, Component::Normal(_)))
            {
                return Err(anyhow!(
                    "snapshot VMDK extent is not a clean relative path: {}",
                    relative.display()
                ));
            }
            relative_descriptor.push(format!(
                "{}\"{}\"{}",
                parts[0],
                relative.display(),
                parts[2]
            ));
            extent_count += 1;
        }
        if extent_count == 0 {
            return Err(anyhow!(
                "snapshot VMDK contains no extents: {}",
                descriptor.display()
            ));
        }
        fs::write(descriptor, format!("{}\n", relative_descriptor.join("\n")))?;
        Ok(())
    }

    fn package_snapshot_artifacts(
        &self,
        staging: &Path,
        final_destination: &Path,
    ) -> Result<RootfsSnapshotArtifacts> {
        let sources = if self.readonly_disk_path.is_some() {
            &self.readonly_sources
        } else {
            if self.pmem_sources.is_empty() {
                return Err(anyhow!("missing PMEM EROFS sources for snapshot"));
            }
            &self.pmem_sources
        };
        let directory = self.snapshot_directory(staging)?;
        let final_directory = final_destination
            .join("containers")
            .join(&self.container_id);
        let mut files = Vec::new();
        let mut copied_layers = Vec::with_capacity(sources.len());

        for (index, source) in sources.iter().enumerate() {
            let copied = directory.join(format!("lower-{index:04}.erofs"));
            Self::copy_snapshot_file(source, &copied)?;
            files.push(copied.clone());
            copied_layers.push(copied);
        }

        let readonly_disk = if let Some(readonly_disk_path) = &self.readonly_disk_path {
            let snapshot_readonly = if self.gpt_partitioned {
                let mut layout = self
                    .gpt_layout
                    .clone()
                    .ok_or_else(|| anyhow!("missing GPT layout for EROFS snapshot"))?;
                if layout.partitions.len() != copied_layers.len() {
                    return Err(anyhow!(
                        "GPT partition/layer count mismatch: {} != {}",
                        layout.partitions.len(),
                        copied_layers.len()
                    ));
                }
                for (partition, copied) in layout.partitions.iter_mut().zip(&copied_layers) {
                    partition.layer.path = copied.display().to_string();
                }

                let source_gpt = self
                    .gpt_files
                    .as_ref()
                    .ok_or_else(|| anyhow!("missing GPT metadata for EROFS snapshot"))?;
                let head_path = directory.join("gpt-head.img");
                Self::copy_snapshot_file(&source_gpt.head_path, &head_path)?;
                files.push(head_path.clone());

                let descriptor = directory.join("rootfs.vmdk");
                let pad_paths = create_gpt_vmdk_descriptor(
                    &descriptor,
                    &layout,
                    &GptMetadataFiles {
                        head_path,
                        head_sectors: source_gpt.head_sectors,
                        pad_paths: Vec::new(),
                    },
                )?;
                Self::relativize_snapshot_descriptor(&descriptor, &directory)?;
                files.extend(pad_paths);
                files.push(descriptor.clone());
                descriptor
            } else if copied_layers.len() > 1 {
                let descriptor = directory.join("rootfs.vmdk");
                let paths = copied_layers
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>();
                create_vmdk_descriptor(&descriptor, &paths)?;
                Self::relativize_snapshot_descriptor(&descriptor, &directory)?;
                files.push(descriptor.clone());
                descriptor
            } else {
                copied_layers
                    .first()
                    .cloned()
                    .ok_or_else(|| anyhow!("missing EROFS layer for snapshot"))?
            };
            Some(SnapshotDiskPath {
                live_path: readonly_disk_path.clone(),
                snapshot_path: final_directory.join(
                    snapshot_readonly
                        .file_name()
                        .context("snapshot readonly disk has no filename")?,
                ),
            })
        } else {
            None
        };
        let pmem_devices = if readonly_disk.is_none() {
            self.pmem_sources
                .iter()
                .zip(&copied_layers)
                .map(|(source, copied)| -> Result<SnapshotDiskPath> {
                    Ok(SnapshotDiskPath {
                        live_path: source.clone(),
                        snapshot_path: final_directory.join(
                            copied
                                .file_name()
                                .context("snapshot PMEM image has no filename")?,
                        ),
                    })
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            Vec::new()
        };

        let writable_disk = self
            .writable_source
            .as_ref()
            .map(|source| -> Result<SnapshotDiskPath> {
                let copied = directory.join("rwlayer.img");
                Self::copy_snapshot_file(source, &copied)?;
                files.push(copied.clone());
                Ok(SnapshotDiskPath {
                    live_path: source.clone(),
                    snapshot_path: final_directory.join("rwlayer.img"),
                })
            })
            .transpose()?;

        Ok(RootfsSnapshotArtifacts {
            cri_name: self.cri_name.clone(),
            source_host_id: self.container_id.clone(),
            snapshot_guest_id: self.container_id.clone(),
            readonly_disk,
            pmem_devices,
            writable_disk,
            files,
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

    async fn get_device_id(&self) -> Result<Option<String>> {
        Ok(self.device_ids.first().cloned())
    }

    async fn snapshot_host_id(&self) -> Option<String> {
        Some(self.container_id.clone())
    }

    async fn snapshot_artifacts(
        &self,
        staging: &Path,
        final_destination: &Path,
    ) -> Result<Option<RootfsSnapshotArtifacts>> {
        self.package_snapshot_artifacts(staging, final_destination)
            .map(Some)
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

        if let Some(disk) = &self.linear_disk {
            // Release our disk and loop handles after guest detach.
            // The kernel removes the mapping when its last opener closes.
            disk.release()?;
        }

        // Clean up generated VMDK descriptor file if it exists.
        if let Some(ref vmdk) = self.vmdk_path {
            safely_remove_file(vmdk, &self.generated_artifacts_dir)?;
        }

        // Clean up GPT metadata files (head, padding).
        for metadata_path in &self.gpt_metadata_paths {
            safely_remove_file(metadata_path, &self.generated_artifacts_dir)?;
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

fn has_dmverity(erofs_mounts: &[(usize, &Mount)]) -> bool {
    erofs_mounts.iter().any(|(_, mount)| {
        mount
            .options
            .iter()
            .any(|option| option.starts_with("X-containerd.dmverity="))
    })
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
    use super::*;
    use super::{is_erofs_multi_layer, EROFS_ROOTFS_TYPE, RW_LAYER_ROOTFS_TYPE};
    use kata_types::gpt_disk::PartitionLayout;
    use kata_types::mount::Mount;
    use std::fs;
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::fs::PermissionsExt;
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
        let mut sources = Vec::new();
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
            &mut sources,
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
            &mut sources,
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

    #[test]
    fn relativize_snapshot_descriptor_preserves_extent_fields_and_metadata() {
        let snapshot = tempfile::tempdir().unwrap();
        let descriptor = snapshot.path().join("rootfs.vmdk");
        let layer = snapshot.path().join("lower layer.erofs");
        fs::write(
            &descriptor,
            format!(
                "# Extent description\nRW 8 FLAT \"{}\" 16\nRW 4 FLAT \"{}\" 24\n\nddb.adapterType = \"ide\"\n",
                layer.display(),
                layer.display()
            ),
        )
        .unwrap();

        ErofsMultiLayerRootfs::relativize_snapshot_descriptor(&descriptor, snapshot.path())
            .unwrap();

        assert_eq!(
            fs::read_to_string(descriptor).unwrap(),
            "# Extent description\nRW 8 FLAT \"lower layer.erofs\" 16\nRW 4 FLAT \"lower layer.erofs\" 24\n\nddb.adapterType = \"ide\"\n"
        );
    }

    #[test]
    fn relativize_snapshot_descriptor_rejects_invalid_input_without_rewriting() {
        let snapshot = tempfile::tempdir().unwrap();
        let descriptor = snapshot.path().join("rootfs.vmdk");
        let layer = snapshot.path().join("lower.erofs");
        let valid_extent = format!("RW 8 FLAT \"{}\" 0\n", layer.display());
        let cases = [
            (
                "RW 8 FLAT lower.erofs 0\n".to_string(),
                "must contain exactly one quoted path",
            ),
            (
                "RW 8 FLAT \"lower.erofs 0\n".to_string(),
                "must contain exactly one quoted path",
            ),
            (
                format!("RW 8 FLAT \"{}\" 0 \"extra\"\n", layer.display()),
                "must contain exactly one quoted path",
            ),
            (
                format!(
                    "RW 8 FLAT \"{}/../lower.erofs\" 0\n",
                    snapshot.path().display()
                ),
                "not a clean relative path",
            ),
            (
                format!(
                    "RW 8 FLAT \"{}-outside/lower.erofs\" 0\n",
                    snapshot.path().display()
                ),
                "outside descriptor directory",
            ),
        ];

        for (invalid_extent, expected_error) in cases {
            let contents = format!("{valid_extent}{invalid_extent}");
            fs::write(&descriptor, &contents).unwrap();
            let error =
                ErofsMultiLayerRootfs::relativize_snapshot_descriptor(&descriptor, snapshot.path())
                    .unwrap_err();
            assert!(
                error.to_string().contains(expected_error),
                "unexpected error for {:?}: {:#}",
                invalid_extent,
                error
            );
            assert_eq!(fs::read_to_string(&descriptor).unwrap(), contents);
        }

        let contents = "# Disk DescriptorFile\nddb.adapterType = \"ide\"\n";
        fs::write(&descriptor, contents).unwrap();
        let error =
            ErofsMultiLayerRootfs::relativize_snapshot_descriptor(&descriptor, snapshot.path())
                .unwrap_err();
        assert!(error.to_string().contains("contains no extents"));
        assert_eq!(fs::read_to_string(descriptor).unwrap(), contents);
    }

    #[test]
    fn vmdk_descriptor_is_private_on_creation_and_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let descriptor = directory.path().join("rootfs.vmdk");
        for _ in 0..2 {
            let writer = VmdkDescriptorWriter::new(&descriptor).unwrap();
            assert_eq!(
                fs::metadata(writer.writer.get_ref().path())
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            writer.finalize(8).unwrap();
            assert_eq!(
                fs::metadata(&descriptor).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn vmdk_descriptor_retry_after_aborted_write() {
        let directory = tempfile::tempdir().unwrap();
        let descriptor = directory.path().join("rootfs.vmdk");
        fs::write(descriptor.with_extension("vmdk.tmp"), b"stale descriptor").unwrap();
        let writer = VmdkDescriptorWriter::new(&descriptor).unwrap();
        let temp_path = writer.writer.get_ref().path().to_path_buf();
        drop(writer);
        assert!(!temp_path.exists());
        VmdkDescriptorWriter::new(&descriptor)
            .unwrap()
            .finalize(8)
            .unwrap();
        assert!(fs::read_to_string(&descriptor)
            .unwrap()
            .starts_with("# Disk DescriptorFile\n"));
    }

    #[test]
    fn gpt_vmdk_retry_after_failed_publication() {
        let directory = tempfile::tempdir().unwrap();
        let descriptor = directory.path().join("rootfs.vmdk");
        let padding = directory.path().join("pad-0.img");
        fs::write(&padding, b"stale padding").unwrap();
        fs::create_dir(&descriptor).unwrap();
        let layout = GptDiskLayout {
            partitions: vec![PartitionLayout {
                layer: ErofsLayer {
                    path: "layer.erofs".to_string(),
                    size_sectors: 8,
                    snapshot_id: "0".to_string(),
                },
                partition_number: 1,
                start_lba: 4096,
                end_lba: 4103,
                name: "layer-0".to_string(),
            }],
            total_sectors: 6144,
            lb_size: 512,
        };
        let gpt_files = GptMetadataFiles {
            head_path: directory.path().join("gpt_meta_head.img"),
            head_sectors: 2048,
            pad_paths: Vec::new(),
        };
        assert!(create_gpt_vmdk_descriptor(&descriptor, &layout, &gpt_files).is_err());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
        fs::remove_dir(&descriptor).unwrap();
        for _ in 0..2 {
            assert_eq!(
                create_gpt_vmdk_descriptor(&descriptor, &layout, &gpt_files).unwrap(),
                vec![padding.clone()]
            );
            assert_eq!(fs::read(&padding).unwrap(), vec![0; 2048 * 512]);
            for path in [&descriptor, &padding] {
                assert_eq!(
                    fs::metadata(path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }
    }

    #[test]
    fn snapshot_gpt_vmdk_is_independent_of_live_sources() {
        let live = tempfile::tempdir().unwrap();
        let snapshot_parent = tempfile::tempdir().unwrap();
        let staging = snapshot_parent.path().join(".snapshot.partial");
        let published = snapshot_parent.path().join("snapshot");
        fs::create_dir(&staging).unwrap();
        let layer0 = live.path().join("layer-0.erofs");
        let layer1 = live.path().join("layer-1.erofs");
        let head = live.path().join("gpt_meta_head.img");
        let writable = live.path().join("rwlayer.img");
        let live_vmdk = live.path().join("merged_fs.vmdk");
        fs::write(&layer0, vec![0x10; 4096]).unwrap();
        fs::write(&layer1, vec![0x20; 8192]).unwrap();
        fs::write(&head, vec![0x30; 2048 * 512]).unwrap();
        fs::write(&live_vmdk, b"live descriptor").unwrap();
        let writable_file = fs::File::create(&writable).unwrap();
        writable_file.set_len(4 * 1024 * 1024).unwrap();

        let partitions = vec![
            PartitionLayout {
                layer: ErofsLayer {
                    path: layer0.display().to_string(),
                    size_sectors: 8,
                    snapshot_id: "0".to_string(),
                },
                partition_number: 1,
                start_lba: 2048,
                end_lba: 2055,
                name: "layer-0".to_string(),
            },
            PartitionLayout {
                layer: ErofsLayer {
                    path: layer1.display().to_string(),
                    size_sectors: 16,
                    snapshot_id: "1".to_string(),
                },
                partition_number: 2,
                start_lba: 4096,
                end_lba: 4111,
                name: "layer-1".to_string(),
            },
        ];
        let rootfs = ErofsMultiLayerRootfs {
            linear_disk: None,
            cri_name: "workload".to_string(),
            container_id: "host-workload-id".to_string(),
            guest_path: "/run/kata-containers/workload/rootfs".to_string(),
            device_ids: Vec::new(),
            rwlayer_storage: None,
            erofs_storages: Vec::new(),
            vmdk_path: Some(live_vmdk.clone()),
            gpt_metadata_paths: vec![head.clone()],
            cleanup_paths: Vec::new(),
            generated_artifacts_dir: live.path().to_path_buf(),
            writable_source: Some(writable.clone()),
            readonly_sources: vec![layer0.clone(), layer1.clone()],
            readonly_disk_path: Some(live_vmdk.clone()),
            pmem_sources: Vec::new(),
            gpt_partitioned: true,
            gpt_layout: Some(GptDiskLayout {
                partitions,
                total_sectors: 6144,
                lb_size: 512,
            }),
            gpt_files: Some(GptMetadataFiles {
                head_path: head,
                head_sectors: 2048,
                pad_paths: Vec::new(),
            }),
        };

        let artifacts = rootfs
            .package_snapshot_artifacts(&staging, &published)
            .unwrap();
        let staged_descriptor = staging
            .join("containers")
            .join("host-workload-id")
            .join("rootfs.vmdk");
        let descriptor = fs::read_to_string(&staged_descriptor).unwrap();
        assert!(!descriptor.contains(&live.path().display().to_string()));
        assert!(!descriptor.contains(&staging.display().to_string()));
        assert!(!descriptor.contains(&published.display().to_string()));
        assert!(descriptor.contains("FLAT \"lower-0000.erofs\""));
        assert!(descriptor.contains("FLAT \"lower-0001.erofs\""));
        assert!(descriptor.contains("FLAT \"gpt-head.img\""));
        assert!(descriptor.contains("FLAT \"pad-1.img\""));
        assert_eq!(artifacts.cri_name, "workload");
        assert_eq!(artifacts.source_host_id, "host-workload-id");
        assert_eq!(
            artifacts
                .readonly_disk
                .as_ref()
                .unwrap()
                .snapshot_path
                .parent()
                .unwrap()
                .file_name()
                .unwrap(),
            "host-workload-id"
        );
        assert_eq!(
            artifacts.readonly_disk.as_ref().unwrap().live_path,
            live_vmdk
        );
        assert_eq!(
            fs::metadata(staging.join("containers/host-workload-id/rwlayer.img"))
                .unwrap()
                .len(),
            4 * 1024 * 1024
        );

        live.close().unwrap();
        for path in artifacts.files {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(
                path.is_file(),
                "missing packaged artifact {}",
                path.display()
            );
        }
        fs::rename(&staging, &published).unwrap();
        assert!(artifacts
            .readonly_disk
            .as_ref()
            .unwrap()
            .snapshot_path
            .is_file());
        for extent in [
            "gpt-head.img",
            "lower-0000.erofs",
            "pad-1.img",
            "lower-0001.erofs",
        ] {
            assert!(artifacts
                .readonly_disk
                .as_ref()
                .unwrap()
                .snapshot_path
                .parent()
                .unwrap()
                .join(extent)
                .is_file());
        }
        assert!(artifacts
            .writable_disk
            .as_ref()
            .unwrap()
            .snapshot_path
            .is_file());
    }

    #[test]
    fn snapshot_fsmerge_vmdk_is_independent_of_live_sources() {
        let live = tempfile::tempdir().unwrap();
        let snapshot = tempfile::tempdir().unwrap();
        let layer0 = live.path().join("fsmeta.erofs");
        let layer1 = live.path().join("layer.erofs");
        let live_vmdk = live.path().join("merged_fs.vmdk");
        fs::write(&layer0, vec![0x10; 4096]).unwrap();
        fs::write(&layer1, vec![0x20; 8192]).unwrap();
        fs::write(&live_vmdk, b"live descriptor").unwrap();

        let rootfs = ErofsMultiLayerRootfs {
            cri_name: "workload".to_string(),
            linear_disk: None,
            container_id: "host-workload-id".to_string(),
            guest_path: "/run/kata-containers/workload/rootfs".to_string(),
            device_ids: Vec::new(),
            rwlayer_storage: None,
            erofs_storages: Vec::new(),
            vmdk_path: Some(live_vmdk.clone()),
            gpt_metadata_paths: Vec::new(),
            cleanup_paths: Vec::new(),
            generated_artifacts_dir: live.path().to_path_buf(),
            writable_source: None,
            readonly_sources: vec![layer0, layer1],
            readonly_disk_path: Some(live_vmdk),
            pmem_sources: Vec::new(),
            gpt_partitioned: false,
            gpt_layout: None,
            gpt_files: None,
        };

        let artifacts = rootfs
            .package_snapshot_artifacts(snapshot.path(), snapshot.path())
            .unwrap();
        let descriptor =
            fs::read_to_string(&artifacts.readonly_disk.as_ref().unwrap().snapshot_path).unwrap();
        assert!(!descriptor.contains(&live.path().display().to_string()));
        assert!(!descriptor.contains(&snapshot.path().display().to_string()));
        assert!(descriptor.contains("FLAT \"lower-0000.erofs\""));
        assert!(descriptor.contains("FLAT \"lower-0001.erofs\""));

        live.close().unwrap();
        for path in artifacts.files {
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert!(
                path.is_file(),
                "missing packaged artifact {}",
                path.display()
            );
        }
    }

    #[test]
    fn pmem_snapshot_packages_backing_images_without_vmdk() {
        let live = tempfile::tempdir().unwrap();
        let first = live.path().join("first.raw");
        let second = live.path().join("second.raw");
        for path in [&first, &second] {
            fs::File::create(path)
                .unwrap()
                .set_len(2 * 1024 * 1024)
                .unwrap();
        }
        let rootfs = ErofsMultiLayerRootfs {
            linear_disk: None,
            cri_name: "workload".to_string(),
            container_id: "host-workload-id".to_string(),
            guest_path: "/run/kata-containers/workload/rootfs".to_string(),
            device_ids: Vec::new(),
            rwlayer_storage: None,
            erofs_storages: Vec::new(),
            vmdk_path: None,
            gpt_metadata_paths: Vec::new(),
            cleanup_paths: Vec::new(),
            generated_artifacts_dir: PathBuf::new(),
            writable_source: None,
            readonly_sources: Vec::new(),
            readonly_disk_path: None,
            pmem_sources: vec![first.clone(), second.clone()],
            gpt_partitioned: false,
            gpt_layout: None,
            gpt_files: None,
        };
        let staging = tempfile::tempdir().unwrap();
        let published = live.path().join("published");
        let artifacts = rootfs
            .package_snapshot_artifacts(staging.path(), &published)
            .unwrap();
        assert!(artifacts.readonly_disk.is_none());
        assert_eq!(artifacts.pmem_devices.len(), 2);
        assert_eq!(artifacts.pmem_devices[0].live_path, first);
        assert_eq!(artifacts.pmem_devices[1].live_path, second);
        for (index, device) in artifacts.pmem_devices.iter().enumerate() {
            assert_eq!(
                device.snapshot_path,
                published
                    .join("containers/host-workload-id")
                    .join(format!("lower-{index:04}.erofs"))
            );
            assert_eq!(
                fs::metadata(&artifacts.files[index]).unwrap().len(),
                2 * 1024 * 1024
            );
        }
        live.close().unwrap();
        for file in &artifacts.files {
            assert!(file.is_file());
        }
    }
}
