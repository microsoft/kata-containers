// Copyright (c) 2019-2022 Alibaba Cloud
// Copyright (c) 2019-2022 Ant Group
// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use super::inner::CloudHypervisorInner;
use crate::ch::utils::get_rootless_symlink_sandbox_jailer_root;
use crate::device::pci_path::PciPath;
use crate::device::DeviceType;
use crate::utils::create_dir_all_with_inherit_owner;
use crate::utils::open_named_tuntap;
use crate::NetworkConfig;
use crate::NetworkDevice;
use crate::ProtectionDeviceConfig;
use crate::ShareFsConfig;
use crate::ShareFsDevice;
use crate::VfioDevice;
use crate::VmmState;
use crate::{BlockConfigModern, BlockDeviceFormat, BlockDeviceModern};
use crate::{HybridVsockDevice, KATA_NVDIMM_DEV_TYPE};
use anyhow::{anyhow, ensure, Context, Result};
use ch_config::ch_api::cloud_hypervisor_vm_device_add;
use ch_config::ch_api::{
    cloud_hypervisor_vm_blockdev_add, cloud_hypervisor_vm_device_remove,
    cloud_hypervisor_vm_fs_add, cloud_hypervisor_vm_netdev_add_with_fds,
    cloud_hypervisor_vm_pmem_add, cloud_hypervisor_vm_vsock_add, PciDeviceInfo, VmRemoveDeviceData,
};
use ch_config::convert::DEFAULT_NUM_PCI_SEGMENTS;
use ch_config::ImageType;
use ch_config::{
    net_util::MacAddr, DeviceConfig, FsConfig, NetConfig, ProtectionDevConfig, VsockConfig,
};
use ch_config::{DiskConfig, PmemConfig};
use kata_sys_util::netns::NetnsGuard;
use kata_types::config::hypervisor::RateLimiterConfig;
use kata_types::rootless::is_rootless;

use safe_path::scoped_join;
use std::convert::TryFrom;
use std::os::fd::AsRawFd;
use std::os::fd::IntoRawFd;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Mutex;

const VIRTIO_FS: &str = "virtio-fs";

impl CloudHypervisorInner {
    pub(crate) async fn add_device(&mut self, device: DeviceType) -> Result<DeviceType> {
        if self.state != VmmState::VmRunning {
            // If the VM is not running, add the device to the pending list to
            // be handled later.
            //
            // Block devices are normally added after boot, except for PMEM:
            //
            // - ShareFs (virtiofsd) is only needed in an non-DM and non-TDX scenario
            //   for the container rootfs.
            //
            // - For all other scenarios, the container rootfs is handled by a
            //   DeviceType::BlockModern and this method is called *after* the
            //   VM has started so the device does not need to be added to the
            //   pending list.
            //
            // - The VM rootfs is handled without waiting for calls to this
            //   method as the file in question (image= or initrd=) is available
            //   from HypervisorConfig.BootInfo.{image,initrd}
            //   (see 'convert.rs').
            //
            // - Network details need to be saved for later application.
            //
            match device {
                DeviceType::ShareFs(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::Network(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::Vfio(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::Protection(_) => self.pending_devices.insert(0, device.clone()),
                DeviceType::BlockModern(ref block)
                    if block.lock().await.config.driver_option == KATA_NVDIMM_DEV_TYPE =>
                {
                    self.pending_devices.insert(0, device.clone());
                }
                _ => {
                    debug!(
                        sl!(),
                        "ignoring early add device request for device: {:?}", device
                    );
                }
            }

            return Ok(device);
        }

        self.handle_add_device(device).await
    }

    async fn handle_add_device(&mut self, device: DeviceType) -> Result<DeviceType> {
        match device {
            DeviceType::ShareFs(sharefs) => self.handle_share_fs_device(sharefs).await,
            DeviceType::HybridVsock(hvsock) => self.handle_hvsock_device(hvsock).await,
            DeviceType::BlockModern(block) => self.handle_block_device(block).await,
            DeviceType::Vfio(vfiodev) => self.handle_vfio_device(vfiodev).await,
            DeviceType::Network(netdev) => self.handle_network_device(netdev).await,
            _ => Err(anyhow!("unhandled device: {:?}", device)),
        }
    }

    /// Add the device that were requested to be added before the VMM was
    /// started.
    #[allow(dead_code)]
    pub(crate) async fn handle_pending_devices_after_boot(&mut self) -> Result<()> {
        if self.state != VmmState::VmRunning {
            return Err(anyhow!(
                "cannot handle pending devices with VMM state {:?}",
                self.state
            ));
        }

        while let Some(dev) = self.pending_devices.pop() {
            self.add_device(dev).await.context("add_device")?;
        }

        Ok(())
    }

    pub(crate) async fn remove_device(&mut self, device: DeviceType) -> Result<()> {
        match device {
            DeviceType::Vfio(vfiodev) => self.inner_remove_device(vfiodev.device_id.as_str()).await,
            DeviceType::BlockModern(blockdev) => {
                let device_id = blockdev.lock().await.device_id.clone();
                self.inner_remove_device(device_id.as_str()).await
            }
            _ => Ok(()),
        }
    }

    pub(crate) async fn remove_restored_device(&mut self, device_id: &str) -> Result<()> {
        let rm_data = VmRemoveDeviceData {
            id: device_id.to_string(),
        };
        cloud_hypervisor_vm_device_remove(&self.api_socket, rm_data).await?;
        Ok(())
    }

    pub(crate) async fn update_device(&mut self, _device: DeviceType) -> Result<()> {
        Ok(())
    }

    async fn handle_share_fs_device(&mut self, sharefs: ShareFsDevice) -> Result<DeviceType> {
        let device: ShareFsDevice = sharefs.clone();
        if device.config.fs_type != VIRTIO_FS {
            return Err(anyhow!(
                "cannot handle share fs type: {:?}",
                device.config.fs_type
            ));
        }

        let num_queues = device.config.queue_num as usize;
        let queue_size = u16::try_from(device.config.queue_size)?;

        let socket_path = if device.config.sock_path.starts_with('/') {
            PathBuf::from(device.config.sock_path)
        } else {
            scoped_join(&self.vm_path, device.config.sock_path)?
        };

        let fs_config = FsConfig {
            tag: device.config.mount_tag,
            socket: socket_path,
            num_queues,
            queue_size,
            pci_segment: DEFAULT_NUM_PCI_SEGMENTS,

            ..Default::default()
        };

        let response = cloud_hypervisor_vm_fs_add(&self.api_socket, fs_config).await?;

        if let Some(detail) = response {
            debug!(sl!(), "fs add response: {:?}", detail);
        }

        Ok(DeviceType::ShareFs(sharefs))
    }

    async fn handle_vfio_device(&mut self, device: VfioDevice) -> Result<DeviceType> {
        let mut vfio_device: VfioDevice = device.clone();

        // A device with multi-funtions, or a IOMMU group with one more
        // devices, the Primary device is selected to be passed to VM.
        // And the the first one is Primary device.
        // safe here, devices is not empty.
        let primary_device = device.devices.first().ok_or(anyhow!(
            "Primary device list empty for vfio device {:?}",
            device
        ))?;

        let primary_device = primary_device.clone();

        let sysfsdev = primary_device.sysfs_path.clone();

        let device_config = DeviceConfig {
            path: PathBuf::from(sysfsdev),
            iommu: false,
            ..Default::default()
        };

        let response = cloud_hypervisor_vm_device_add(&self.api_socket, device_config).await?;

        if let Some(detail) = response {
            debug!(sl!(), "VFIO add response: {:?}", detail);

            // Store the cloud-hypervisor device id to be used later for remving the device
            let dev_info: PciDeviceInfo =
                serde_json::from_str(detail.as_str()).map_err(|e| anyhow!(e))?;
            self.device_ids
                .insert(device.device_id.clone(), dev_info.id);

            // Update PCI path for the vfio host device. It is safe to directly access the slice element
            // here as we have already checked if it exists.
            // Todo: Handle vfio-ap mediated devices - return error for them.
            vfio_device.devices[0].guest_pci_path =
                Some(Self::clh_pci_info_to_path(&dev_info.bdf)?);
        }

        Ok(DeviceType::Vfio(vfio_device))
    }

    async fn inner_remove_device(&mut self, device_id: &str) -> Result<()> {
        let clh_device_id = self.device_ids.get(device_id);

        if clh_device_id.is_none() {
            return Err(anyhow!(
                "Device id for cloud-hypervisor not found while removing device"
            ));
        }

        let clh_device_id = clh_device_id.unwrap();
        let rm_data = VmRemoveDeviceData {
            id: clh_device_id.clone(),
        };

        let response = cloud_hypervisor_vm_device_remove(&self.api_socket, rm_data).await?;

        if let Some(detail) = response {
            debug!(sl!(), "device remove response: {:?}", detail);
        }

        Ok(())
    }

    // Various cloud-hypervisor APIs report a PCI address in "BB:DD.F"
    // form within the PciDeviceInfo struct.
    // eg "0000:00:DD.F"
    fn clh_pci_info_to_path(bdf: &str) -> Result<PciPath> {
        let tokens: Vec<&str> = bdf.split(':').collect();
        if tokens.len() != 3 || tokens[0] != "0000" || tokens[1] != "00" {
            return Err(anyhow!(
                "Unexpected PCI address {:?} for clh device add",
                bdf
            ));
        }

        let toks: Vec<&str> = tokens[2].split('.').collect();
        if toks.len() != 2 || toks[1] != "0" || toks[0].len() != 2 {
            return Err(anyhow!(
                "Unexpected PCI address {:?} for clh device add",
                bdf
            ));
        }

        PciPath::try_from(toks[0])
    }

    async fn handle_hvsock_device(&mut self, device: HybridVsockDevice) -> Result<DeviceType> {
        let hvsock_config = device.config.clone();

        let vsock_config = VsockConfig {
            cid: hvsock_config.guest_cid,
            socket: hvsock_config.uds_path.into(),
            ..Default::default()
        };

        let response = cloud_hypervisor_vm_vsock_add(&self.api_socket, vsock_config).await?;

        if let Some(detail) = response {
            debug!(sl!(), "hvsock add response: {:?}", detail);
        }

        Ok(DeviceType::HybridVsock(device))
    }

    fn make_disk_config(&self, config: &BlockConfigModern) -> Result<DiskConfig> {
        let mut disk_config = DiskConfig::try_from(config.clone())?;
        disk_config.direct = config
            .is_direct
            .unwrap_or(self.config.blockdev_info.block_device_cache_direct);

        let block_rate_limit = RateLimiterConfig::new(
            self.config.blockdev_info.disk_rate_limiter_bw_max_rate,
            self.config.blockdev_info.disk_rate_limiter_ops_max_rate,
            self.config
                .blockdev_info
                .disk_rate_limiter_bw_one_time_burst,
            self.config
                .blockdev_info
                .disk_rate_limiter_ops_one_time_burst,
        );
        disk_config.rate_limiter_config = block_rate_limit;

        Ok(disk_config)
    }

    async fn handle_block_device(
        &mut self,
        device: Arc<Mutex<BlockDeviceModern>>,
    ) -> Result<DeviceType> {
        // Build the cloud-hypervisor DiskConfig from a snapshot of the device config.
        let (device_id, config) = {
            let dev = device.lock().await;
            (dev.device_id.clone(), dev.config.clone())
        };

        let response = if config.driver_option == KATA_NVDIMM_DEV_TYPE {
            cloud_hypervisor_vm_pmem_add(&self.api_socket, PmemConfig::try_from(&config)?).await?
        } else {
            cloud_hypervisor_vm_blockdev_add(&self.api_socket, self.make_disk_config(&config)?)
                .await?
        };

        let detail = response.context("missing Cloud Hypervisor block device add response")?;
        let dev_info: PciDeviceInfo =
            serde_json::from_str(&detail).context("parse block device add response")?;
        self.device_ids.insert(device_id, dev_info.id);
        device.lock().await.config.pci_path = Some(Self::clh_pci_info_to_path(&dev_info.bdf)?);

        Ok(DeviceType::BlockModern(device))
    }

    async fn handle_network_device(&mut self, device: NetworkDevice) -> Result<DeviceType> {
        let netdev = device.clone();

        let mut clh_net_config = NetConfig::try_from(device.config)?;
        // When using fds to pass the tap device to cloud-hypervisor, tap and id fields should be None
        clh_net_config.tap = None;
        clh_net_config.id = None;
        // The `config.num_queues` is a queue *pair* count (1 RX + 1 TX per pair).
        // Convert pairs into the actual queue count.
        clh_net_config.num_queues = netdev.config.queue_num.max(1) * 2;

        let files = open_named_tuntap(
            &netdev.config.host_dev_name,
            netdev.config.queue_num.max(1) as u32,
        )
        .context("open named tuntap")?;

        let fds = files.iter().map(|f| f.as_raw_fd()).collect();

        let response =
            cloud_hypervisor_vm_netdev_add_with_fds(&self.api_socket, clh_net_config, fds).await?;

        if let Some(detail) = response {
            debug!(sl!(), "netdev add response: {:?}", detail);
        }

        Ok(DeviceType::Network(netdev))
    }

    pub(crate) async fn get_shared_devices(
        &mut self,
    ) -> Result<(
        Option<Vec<FsConfig>>,
        Option<Vec<NetConfig>>,
        Option<Vec<DeviceConfig>>,
        Option<ProtectionDevConfig>,
        Option<Vec<PmemConfig>>,
    )> {
        let mut shared_fs_devices = Vec::<FsConfig>::new();
        let mut network_devices = Vec::<NetConfig>::new();
        let mut host_devices = Vec::<DeviceConfig>::new();
        let mut protection_device = ProtectionDevConfig::default();
        let mut boot_pmem = Vec::<PmemConfig>::new();

        while let Some(dev) = self.pending_devices.pop() {
            match dev {
                DeviceType::ShareFs(dev) => {
                    let settings = ShareFsSettings::new(dev.config, self.vm_path.clone());

                    let fs_cfg = if is_rootless() {
                        // TODO: Replace this symlink workaround if a better approach for rootless socket paths appears.
                        // In rootless mode the virtiofsd.sock lives under the rootless directory,
                        // and its full path can exceed the 108-byte Unix domain socket limit.
                        // To ensure the cloud-hypervisor VMM can connect to virtiofsd, create a
                        // short symlink inside the rootless directory and point the VMM at it.
                        let mut fs_cfg = FsConfig::try_from(settings)?;
                        let rootless_symlink_sanbox_jailer_root =
                            get_rootless_symlink_sandbox_jailer_root(self.id.as_str());

                        create_dir_all_with_inherit_owner(
                            rootless_symlink_sanbox_jailer_root.as_str(),
                            0x750,
                        )
                        .map_err(|e| {
                            anyhow!(
                                "failed to create rootless sharefs symlink jailer root dir: {}",
                                e
                            )
                        })?;
                        let virtiofsd_name = fs_cfg.socket.file_name().ok_or_else(|| {
                            anyhow!(
                                "failed to get virtiofsd socket file name from path: {:?}",
                                fs_cfg.socket
                            )
                        })?;
                        let virtiofsd_symlink_path =
                            PathBuf::from(rootless_symlink_sanbox_jailer_root.as_str())
                                .join(virtiofsd_name);

                        symlink(&fs_cfg.socket, &virtiofsd_symlink_path).map_err(|e| {
                            anyhow!(
                                "failed to create symlink for rootless sharefs socket: {}",
                                e
                            )
                        })?;

                        fs_cfg.socket = virtiofsd_symlink_path;

                        fs_cfg
                    } else {
                        FsConfig::try_from(settings)?
                    };

                    shared_fs_devices.push(fs_cfg);
                }
                DeviceType::Network(net_device) => {
                    let network_queues_pairs =
                        self.hypervisor_config().network_info.network_queues as usize;

                    let mut net_config = NetConfig::try_from(net_device.config.clone())?;
                    // When using fds to pass the tap device to cloud-hypervisor, tap and id fields should be None
                    net_config.tap = None;
                    net_config.id = None;

                    net_config.num_queues = network_queues_pairs * 2;
                    info!(
                        sl!(),
                        "network device queue pairs {:?}", network_queues_pairs
                    );

                    // we need ensure opening network device happens in netns.
                    let netns = self.netns.clone().unwrap_or_default();
                    let _netns_guard = NetnsGuard::new(&netns).context("new netns guard")?;
                    let fds = open_named_tuntap(
                        &net_device.config.host_dev_name,
                        network_queues_pairs as u32,
                    )
                    .context("open named tuntap")?
                    .into_iter()
                    .map(|f| f.into_raw_fd())
                    .collect();
                    net_config.fds = Some(fds);
                    network_devices.push(net_config);
                }
                DeviceType::Vfio(vfio_device) => {
                    // A device with multi-funtions, or a IOMMU group with one more
                    // devices, the Primary device is selected to be passed to VM.
                    // And the the first one is Primary device.
                    // safe here, devices is not empty.
                    let primary_device = vfio_device.devices.first().ok_or(anyhow!(
                        "Primary device list empty for vfio device {:?}",
                        vfio_device
                    ))?;

                    let primary_device = primary_device.clone();
                    let sysfsdev = primary_device.sysfs_path.clone();
                    let device_config = DeviceConfig {
                        path: PathBuf::from(sysfsdev),
                        iommu: false,
                        ..Default::default()
                    };
                    info!(
                        sl!(),
                        "get host_devices primary device {:?}", primary_device
                    );
                    host_devices.push(device_config);
                }
                DeviceType::Protection(pdev) => {
                    let config = pdev.config;
                    match config {
                        ProtectionDeviceConfig::SevSnp(sevsnp_cfg) => {
                            if sevsnp_cfg.is_snp {
                                protection_device.host_data = sevsnp_cfg.host_data;
                            }
                        }
                        ProtectionDeviceConfig::Tdx(tdx_config) => {
                            protection_device.mrconfigid = tdx_config.mrconfigid;
                        }
                        _ => info!(sl!(), "CH: unsupported protection device type"),
                    }
                }
                DeviceType::BlockModern(block_device) => {
                    let config = block_device.lock().await.config.clone();

                    if config.driver_option == KATA_NVDIMM_DEV_TYPE {
                        let mut pmem = PmemConfig::try_from(&config)?;
                        let device_id = block_device.lock().await.device_id.clone();
                        pmem.id = Some(device_id.clone());
                        self.device_ids.insert(device_id.clone(), device_id);
                        boot_pmem.push(pmem);
                    }
                }
                _ => continue,
            }
        }

        Ok((
            Some(shared_fs_devices),
            Some(network_devices),
            Some(host_devices),
            Some(protection_device),
            Some(boot_pmem),
        ))
    }
}

impl TryFrom<&BlockConfigModern> for PmemConfig {
    type Error = anyhow::Error;

    fn try_from(config: &BlockConfigModern) -> Result<Self> {
        ensure!(
            config.format == BlockDeviceFormat::Raw,
            "Cloud Hypervisor PMEM requires a raw image, not VMDK"
        );
        ensure!(
            config.is_readonly,
            "Cloud Hypervisor PMEM currently supports only read-only images"
        );
        let metadata = std::fs::metadata(&config.path_on_host)
            .with_context(|| format!("stat PMEM image {}", config.path_on_host))?;
        ensure!(
            metadata.is_file(),
            "PMEM backing image must be a regular file"
        );
        ensure!(
            metadata.len() > 0 && metadata.len().is_multiple_of(2 * 1024 * 1024),
            "Cloud Hypervisor PMEM image size must be a nonzero multiple of 2 MiB"
        );

        Ok(PmemConfig {
            file: PathBuf::from(&config.path_on_host),
            size: Some(metadata.len()),
            // EROFS layers are immutable. Never allow guest writes into the host image.
            discard_writes: true,
            ..Default::default()
        })
    }
}

impl TryFrom<NetworkConfig> for NetConfig {
    type Error = anyhow::Error;

    fn try_from(cfg: NetworkConfig) -> Result<Self, Self::Error> {
        if let Some(mac) = cfg.guest_mac {
            let net_config = NetConfig {
                tap: Some(cfg.host_dev_name.clone()),
                id: Some(cfg.virt_iface_name.clone()),
                num_queues: cfg.queue_num,
                queue_size: cfg.queue_size as u16,
                mac: MacAddr { bytes: mac.0 },
                ..Default::default()
            };

            return Ok(net_config);
        }

        Err(anyhow!("Missing mac address for network device"))
    }
}

impl TryFrom<BlockConfigModern> for DiskConfig {
    type Error = anyhow::Error;

    fn try_from(blkcfg: BlockConfigModern) -> Result<Self, Self::Error> {
        let image_type = match blkcfg.format {
            BlockDeviceFormat::Raw => ImageType::Raw,
            BlockDeviceFormat::Vmdk => ImageType::FlatVmdk,
        };
        let disk_config: DiskConfig = DiskConfig {
            path: Some(blkcfg.path_on_host.as_str().into()),
            readonly: blkcfg.is_readonly,
            num_queues: blkcfg.num_queues,
            queue_size: blkcfg.queue_size as u16,
            // CLH fallocates writable disks to their full logical size when sparse is false.
            sparse: true,
            image_type,
            extent_anchor_path: blkcfg.extent_anchor_path,
            ..Default::default()
        };

        Ok(disk_config)
    }
}

#[derive(Debug)]
pub struct ShareFsSettings {
    cfg: ShareFsConfig,
    vm_path: String,
}

impl ShareFsSettings {
    pub fn new(cfg: ShareFsConfig, vm_path: String) -> Self {
        ShareFsSettings { cfg, vm_path }
    }
}

impl TryFrom<ShareFsSettings> for FsConfig {
    type Error = anyhow::Error;

    fn try_from(settings: ShareFsSettings) -> Result<Self, Self::Error> {
        let cfg = settings.cfg;
        let vm_path = settings.vm_path;

        let num_queues = cfg.queue_num as usize;
        let queue_size = u16::try_from(cfg.queue_size)?;

        let socket_path = if cfg.sock_path.starts_with('/') {
            PathBuf::from(cfg.sock_path)
        } else {
            PathBuf::from(vm_path).join(cfg.sock_path)
        };

        let fs_cfg = FsConfig {
            tag: cfg.mount_tag,
            socket: socket_path,
            num_queues,
            queue_size,
            ..Default::default()
        };

        Ok(fs_cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::driver::BlockDeviceFormat;
    use crate::Address;
    #[test]
    fn test_pmem_config_requires_aligned_readonly_raw_image() {
        let image = tempfile::NamedTempFile::new().unwrap();
        let mut config = BlockConfigModern {
            path_on_host: image.path().display().to_string(),
            is_readonly: true,
            ..Default::default()
        };
        for size in [0, 4096, 2 * 1024 * 1024] {
            image.as_file().set_len(size).unwrap();
            let result = PmemConfig::try_from(&config);
            assert_eq!(result.is_ok(), size == 2 * 1024 * 1024);
        }
        let pmem = PmemConfig::try_from(&config).unwrap();
        assert!(pmem.discard_writes);
        assert_eq!(pmem.size, Some(2 * 1024 * 1024));
        config.is_readonly = false;
        assert!(PmemConfig::try_from(&config).is_err());
        config.is_readonly = true;
        config.format = BlockDeviceFormat::Vmdk;
        assert!(PmemConfig::try_from(&config).is_err());
    }

    #[tokio::test]
    async fn test_pmem_hotplug_and_remove_api() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let (client, server) = UnixStream::pair().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let server = std::thread::spawn(move || {
            let mut reader = BufReader::new(server);
            for endpoint in ["vm.add-pmem", "vm.remove-device"] {
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                assert!(
                    request.starts_with(&format!("PUT /api/v1/{endpoint} ")),
                    "{}",
                    request
                );
                let mut content_length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap();
                        }
                    }
                }
                let mut body = vec![0; content_length];
                reader.read_exact(&mut body).unwrap();
                let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let response = if endpoint == "vm.add-pmem" {
                    assert_eq!(body["discard_writes"], true);
                    assert_eq!(body["size"], 2 * 1024 * 1024);
                    r#"{"id":"pmem-test","bdf":"0000:00:06.0"}"#
                } else {
                    assert_eq!(body["id"], "pmem-test");
                    ""
                };
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 200\r\nContent-Length: {}\r\n\r\n{}",
                    response.len(),
                    response
                )
                .unwrap();
            }
        });
        let image = tempfile::NamedTempFile::new().unwrap();
        image.as_file().set_len(2 * 1024 * 1024).unwrap();
        let device = Arc::new(Mutex::new(BlockDeviceModern {
            device_id: "runtime-pmem".to_string(),
            config: BlockConfigModern {
                path_on_host: image.path().display().to_string(),
                is_readonly: true,
                driver_option: KATA_NVDIMM_DEV_TYPE.to_string(),
                ..Default::default()
            },
            ..Default::default()
        }));
        let mut ch = CloudHypervisorInner::default();
        *ch.api_socket.lock().await = Some(client);
        ch.state = VmmState::VmRunning;
        ch.add_device(DeviceType::BlockModern(device.clone()))
            .await
            .unwrap();
        assert_eq!(
            device
                .lock()
                .await
                .config
                .pci_path
                .as_ref()
                .unwrap()
                .to_string(),
            "06"
        );
        ch.remove_device(DeviceType::BlockModern(device))
            .await
            .unwrap();
        server.join().unwrap();
    }

    #[tokio::test]
    async fn test_pmem_coldplug_is_not_a_virtio_block_disk() {
        let image = tempfile::NamedTempFile::new().unwrap();
        image.as_file().set_len(2 * 1024 * 1024).unwrap();
        let mut ch = CloudHypervisorInner::default();
        let device = BlockDeviceModern {
            device_id: "cold-pmem".to_string(),
            config: BlockConfigModern {
                path_on_host: image.path().display().to_string(),
                is_readonly: true,
                driver_option: KATA_NVDIMM_DEV_TYPE.to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        ch.add_device(DeviceType::BlockModern(Arc::new(Mutex::new(device))))
            .await
            .unwrap();
        let (_, _, _, _, pmem) = ch.get_shared_devices().await.unwrap();
        let pmem = pmem.unwrap();
        assert_eq!(pmem.len(), 1);
        assert_eq!(pmem[0].id.as_deref(), Some("cold-pmem"));
        assert_eq!(ch.device_ids.get("cold-pmem").unwrap(), "cold-pmem");
    }

    #[test]
    fn test_networkconfig_to_netconfig() {
        let mut cfg = NetworkConfig {
            host_dev_name: String::from("tap0"),
            virt_iface_name: String::from("eth0"),
            queue_size: 256,
            queue_num: 2,
            guest_mac: None,
            index: 1,
            allow_duplicate_mac: false,
            use_generic_irq: None,
            use_shared_irq: None,
            pci_path: None,
        };

        let net = NetConfig::try_from(cfg.clone());
        assert_eq!(
            net.unwrap_err().to_string(),
            "Missing mac address for network device"
        );

        let v: [u8; 6] = [10, 11, 128, 3, 4, 5];
        let mac_address = Address(v);
        cfg.guest_mac = Some(mac_address.clone());

        let expected = NetConfig {
            tap: Some(cfg.host_dev_name.clone()),
            id: Some(cfg.virt_iface_name.clone()),
            num_queues: cfg.queue_num,
            queue_size: cfg.queue_size as u16,
            mac: MacAddr { bytes: v },
            ..Default::default()
        };

        let net = NetConfig::try_from(cfg);
        assert!(net.is_ok());
        assert_eq!(net.unwrap(), expected);
    }

    #[test]
    fn test_vmdk_extent_anchor_to_diskconfig() {
        let disk = DiskConfig::try_from(BlockConfigModern {
            path_on_host: "/run/kata/merged_fs.vmdk".to_string(),
            format: BlockDeviceFormat::Vmdk,
            extent_anchor_path: Some("/".into()),
            ..Default::default()
        })
        .unwrap();

        assert_eq!(disk.image_type, ImageType::FlatVmdk);
        assert_eq!(disk.extent_anchor_path, Some("/".into()));
        let disk_json = serde_json::to_value(disk).unwrap();
        assert_eq!(disk_json["image_type"], "FlatVmdk");
        assert_eq!(disk_json["extent_anchor_path"], "/");

        let raw = DiskConfig::try_from(BlockConfigModern::default()).unwrap();
        assert!(raw.extent_anchor_path.is_none());
    }
}
