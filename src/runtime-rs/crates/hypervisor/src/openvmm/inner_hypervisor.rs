// Copyright (c) Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! OpenVMM hypervisor lifecycle management over the standalone VM service.

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use kata_types::config::hypervisor::snp_igvm_enabled;
use kata_types::config::KATA_PATH;
use protobuf::MessageField;
use std::collections::{BTreeMap, HashMap};
use std::convert::TryInto;
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::sync::Arc;
use tokio::sync::Mutex;

use super::inner::OpenVmmInner;
use super::vmm_instance::OPENVMM_READY_TIMEOUT;
use super::vmservice;
use super::{
    OPENVMM_CONSOLE_PCI_FUNCTION, OPENVMM_HOTPLUG_FIRST_DEVICE, OPENVMM_HOTPLUG_PORT_COUNT,
    OPENVMM_HOTPLUG_PORT_PREFIX, OPENVMM_NET_PCI_FIRST_DEVICE, OPENVMM_NET_PCI_MAX_COUNT,
    OPENVMM_ROOTFS_PCI_DEVICE, OPENVMM_SHAREFS_PCI_DEVICE, OPENVMM_VFIO_COLDPLUG_DEVICE_COUNT,
    OPENVMM_VFIO_COLDPLUG_FIRST_DEVICE, OPENVMM_VFIO_COLDPLUG_FUNCTION,
    OPENVMM_VFIO_COLDPLUG_PORT_COUNT, OPENVMM_VFIO_COLDPLUG_PORT_COUNT_WITH_COHERENT_GPU,
    OPENVMM_VFIO_COLDPLUG_PORT_PREFIX, OPENVMM_VSOCK_PCI_DEVICE,
};
use crate::device::driver::vfio_device::{DeviceAddress, VfioDeviceModern};
use crate::device::pci_path::{PciPath, PciSlot};
use crate::kernel_param::KernelParams;
use crate::numa::{self, GuestNumaTopology};
use crate::utils::{get_jailer_root, get_sandbox_path};
use crate::{
    DeviceType, MemoryConfig, ProtectionDeviceConfig, VcpuThreadIds, VmmState, KATA_BLK_DEV_TYPE,
    VM_ROOTFS_DRIVER_BLK,
};

const OPENVMM_STANDALONE_VIRTIO_FS: &str = "virtio-fs";
const OPENVMM_INLINE_VIRTIO_FS: &str = "inline-virtio-fs";
// Size-only windows let OpenVMM route them around the arch-specific chipset
// ranges; the low one covers the MMIO32 BARs and bridge windows of 8 GPUs and
// 6 NVSwitches, the high one their 64-bit BARs.
const OPENVMM_RC0_LOW_MMIO_SIZE: u64 = 640 << 20;
const OPENVMM_RC0_HIGH_MMIO_SIZE: u64 = 4 << 40;
// Every ACS control but egress control; without ACS on the upstream port the
// NVIDIA driver disables peer-to-peer DMA (and with it NVLink).
const OPENVMM_PCIE_PORT_ACS: u32 = 0x5f;
const OPENVMM_COHERENT_BAR_MIN_SIZE: u64 = 1 << 30;
const OPENVMM_GPU_RC_FIRST_BUS: u8 = 128;
const OPENVMM_GPU_RC_BUS_SPAN: u8 = 16;
const OPENVMM_GPU_HIGH_MMIO_SIZE: u64 = 2 << 40;
const OPENVMM_GPU_LOW_MMIO_SIZE: u64 = 64 << 20;
// The root complexes of guest NUMA nodes other than node 0 take the top of
// rc0's bus range, each with its root bus plus one bus per root port, rounded
// up. rc0 keeps enough buses for its fixed, hotplug and VFIO ports.
const OPENVMM_NUMA_RC_BUS_ALIGN: u8 = 8;
const OPENVMM_RC0_MIN_BUSES: u8 = 72;
// Per root port of those root complexes: room for the 32-bit BAR of a GPU
// (16 MiB) or an NVSwitch (32 MiB), aligned, inside its bridge window.
const OPENVMM_NUMA_RC_LOW_MMIO_PER_PORT: u64 = 64 << 20;
const OPENVMM_NUMA_RC_HIGH_MMIO_SIZE: u64 = 2 << 40;
// Memoryless NUMA nodes per coherent GPU, bound to it through SRAT Generic
// Initiator affinity; the NVIDIA driver onlines its coherent memory into them.
// Three per GPU keeps four GPUs within the guest MAX_NUMNODES of 16.
const OPENVMM_GPU_GI_NODES: u32 = 3;
// All coherent GPUs share one iommufd context, and so one DMA address space.
const OPENVMM_GPU_IOMMUFD_ID: &str = "iommu";
// Under GICv2m every PCIe MSI consumes an SPI; the platform default is too small
// for the hotplug ports plus the MSI-X vectors of several GB200 GPUs.
const OPENVMM_GIC_V2M_SPI_COUNT: u32 = 512;

#[derive(Clone, Debug, Eq, PartialEq)]
struct CoherentBar {
    index: u32,
    hpa: u64,
    size: u64,
}

#[derive(Clone, Debug)]
enum VfioPcieLocation {
    Rc0 {
        index: u8,
    },
    Dedicated {
        index: u8,
        start_bus: u8,
        node: u32,
        coherent_bar: CoherentBar,
    },
    /// On the root complex of a guest NUMA node other than node 0.
    NumaNode {
        node: u32,
        start_bus: u8,
        end_bus: u8,
    },
}

/// Where VFIO devices go when the guest has several NUMA nodes.
#[derive(Debug)]
struct VfioNumaPlacement {
    /// The guest NUMA node of each host BDF that is not on guest node 0.
    guest_nodes: HashMap<String, u32>,
    /// The first NUMA node of the coherent GPUs' Generic Initiators, right
    /// after the memory nodes.
    first_gi_node: u32,
}

impl Default for VfioNumaPlacement {
    fn default() -> Self {
        Self {
            guest_nodes: HashMap::new(),
            first_gi_node: 1,
        }
    }
}

impl VfioNumaPlacement {
    /// Places each device on the guest NUMA node of its host NUMA node.
    fn new(topology: Option<&GuestNumaTopology>, host_nodes: &HashMap<String, u32>) -> Self {
        let Some(topology) = topology else {
            return Self::default();
        };
        let mut guest_nodes = HashMap::new();
        if topology.nodes.len() > 1 {
            for (host_bdf, host_node) in host_nodes {
                match topology.guest_node(*host_node) {
                    Some(0) => {}
                    Some(node) => {
                        guest_nodes.insert(host_bdf.clone(), node);
                    }
                    None => warn!(
                        sl!(),
                        "openvmm: VFIO device {} is on host NUMA node {}, outside the guest \
                         NUMA topology",
                        host_bdf,
                        host_node
                    ),
                }
            }
        }
        Self {
            guest_nodes,
            first_gi_node: topology.nodes.len().max(1) as u32,
        }
    }
}

#[derive(Clone, Debug)]
struct VfioPcieAssignment {
    host_bdf: String,
    port_name: String,
    slot: PciSlot,
    pci_path: PciPath,
    location: VfioPcieLocation,
}

type VfioHandle = Arc<Mutex<VfioDeviceModern>>;

#[derive(Clone, Debug)]
struct PendingVfioDevice {
    handle: VfioHandle,
    host_path: String,
    primary_bdf: String,
    host_bdfs: Vec<String>,
}

impl PendingVfioDevice {
    fn new(
        handle: VfioHandle,
        host_path: String,
        primary_bdf: String,
        mut host_bdfs: Vec<String>,
    ) -> Result<Self> {
        host_bdfs.retain(|bdf| !bdf.is_empty());
        host_bdfs.sort();
        host_bdfs.dedup();

        if host_bdfs.is_empty() {
            return Err(anyhow!("openvmm: VFIO group contains no PCI devices"));
        }
        if !host_bdfs.iter().any(|bdf| bdf == &primary_bdf) {
            return Err(anyhow!(
                "openvmm: VFIO primary BDF {} is absent from its device group",
                primary_bdf
            ));
        }

        Ok(Self {
            handle,
            host_path,
            primary_bdf,
            host_bdfs,
        })
    }
}

#[derive(Debug)]
struct PlannedVfioDevice {
    handle: VfioHandle,
    host_path: String,
    primary_bdf: String,
    primary_pci_path: PciPath,
    device_options: Vec<String>,
}

#[derive(Debug, Default)]
struct VfioPciePlan {
    assignments: Vec<VfioPcieAssignment>,
    devices: Vec<PlannedVfioDevice>,
    rc0_port_count: u8,
    rc0_end_bus: u8,
}

fn build_kernel_cmdline(
    debug: bool,
    kernel_params: &str,
    kernel_verity_params: &str,
    rootfs_type: &str,
) -> Result<String> {
    let mut params = KernelParams::new(debug);

    let mut rootfs_params = KernelParams::new_rootfs_kernel_params(
        kernel_verity_params,
        VM_ROOTFS_DRIVER_BLK,
        rootfs_type,
        false,
    )?;
    params.append(&mut rootfs_params);
    params.append(&mut KernelParams::from_string(kernel_params));

    params.to_string()
}

/// VMBus and the Hyper-V enlightenments need a synthetic interrupt controller,
/// which MSHV always provides and KVM only provides on x86_64.
fn host_has_synic() -> bool {
    Path::new("/dev/mshv").exists() || cfg!(target_arch = "x86_64")
}

fn processor_config(processor_count: u32) -> vmservice::ProcessorConfig {
    let arch_config = cfg!(target_arch = "aarch64").then(|| {
        vmservice::processor_config::Arch_config::Aarch64(vmservice::ProcessorAarch64Config {
            gic_msi_config: Some(vmservice::processor_aarch64config::Gic_msi_config::MsiV2m(
                vmservice::GicMsiV2mConfig {
                    spi_count: Some(OPENVMM_GIC_V2M_SPI_COUNT),
                    ..Default::default()
                },
            )),
            ..Default::default()
        })
    });
    vmservice::ProcessorConfig {
        processor_count,
        arch_config,
        ..Default::default()
    }
}

/// Wrap a virtio device function as a `PcieDeviceKind` (the endpoint behind a
/// PCIe root port).
fn virtio_pcie_device(kind: vmservice::virtio_device::Kind) -> vmservice::PcieDeviceKind {
    vmservice::PcieDeviceKind {
        kind: Some(vmservice::pcie_device_kind::Kind::Virtio(
            vmservice::VirtioDevice {
                kind: Some(kind),
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

/// Build a virtio-blk-pci endpoint backed by a host file or block device node.
/// Host block devices bypass the host page cache; regular files use it.
pub(super) fn blk_device_kind(path: String, read_only: bool) -> vmservice::PcieDeviceKind {
    let direct = fs::metadata(&path)
        .map(|metadata| metadata.file_type().is_block_device())
        .unwrap_or(false);
    virtio_pcie_device(vmservice::virtio_device::Kind::Blk(vmservice::VirtioBlk {
        backend: MessageField::some(vmservice::DiskBackend {
            kind: Some(vmservice::disk_backend::Kind::File(vmservice::FileDisk {
                path,
                direct,
                ..Default::default()
            })),
            ..Default::default()
        }),
        read_only,
        ..Default::default()
    }))
}

/// Build a virtio-net-pci endpoint backed by a host TAP, opened by name inside
/// the OpenVMM process (which runs in the sandbox network namespace).
pub(super) fn net_device_kind(mac_address: String, tap_name: String) -> vmservice::PcieDeviceKind {
    virtio_pcie_device(vmservice::virtio_device::Kind::Net(vmservice::VirtioNet {
        backend: MessageField::some(vmservice::NicBackend {
            kind: Some(vmservice::nic_backend::Kind::Tap(vmservice::TapBackend {
                source: Some(vmservice::tap_backend::Source::Name(tap_name)),
                ..Default::default()
            })),
            ..Default::default()
        }),
        mac_address,
        ..Default::default()
    }))
}

/// Build a virtio-vsock-pci endpoint relayed over a host Unix socket.
fn vsock_device_kind(socket_path: String) -> vmservice::PcieDeviceKind {
    virtio_pcie_device(vmservice::virtio_device::Kind::Vsock(
        vmservice::VirtioVsock {
            socket_path,
            ..Default::default()
        },
    ))
}

fn agent_vsock_pcie_port(socket_path: &str) -> vmservice::PciePort {
    make_pcie_port(
        "vsock",
        PciSlot::new(OPENVMM_VSOCK_PCI_DEVICE, 0).expect("the vsock PCI device number is valid"),
        false,
        Some(vsock_device_kind(socket_path.to_string())),
    )
}

/// Build a virtio-console-pci endpoint (guest hvc0) relayed over a Unix socket
/// that OpenVMM listens on.
fn console_device_kind(socket_path: String) -> vmservice::PcieDeviceKind {
    virtio_pcie_device(vmservice::virtio_device::Kind::Console(
        vmservice::VirtioConsole {
            backend: MessageField::some(vmservice::SerialBackend {
                kind: Some(vmservice::serial_backend::Kind::Relay(
                    vmservice::SerialRelay {
                        socket_path,
                        connect: false,
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            ..Default::default()
        },
    ))
}

fn console_pcie_port(socket_path: &str) -> Result<vmservice::PciePort> {
    Ok(make_pcie_port(
        "console",
        PciSlot::new(OPENVMM_VSOCK_PCI_DEVICE, OPENVMM_CONSOLE_PCI_FUNCTION)?,
        false,
        Some(console_device_kind(socket_path.to_string())),
    ))
}

/// Build a virtio-fs endpoint served by OpenVMM itself from a host directory.
fn inline_fs_device_kind(root_path: String, tag: String) -> vmservice::PcieDeviceKind {
    virtio_pcie_device(vmservice::virtio_device::Kind::Fs(vmservice::VirtioFs {
        tag,
        root_path,
        ..Default::default()
    }))
}

fn snp_host_data(config: &ProtectionDeviceConfig) -> Result<Option<[u8; 32]>> {
    let ProtectionDeviceConfig::SevSnp(config) = config else {
        return Err(anyhow!(
            "Kata's OpenVMM backend only supports SEV-SNP protection"
        ));
    };
    if !config.is_snp {
        return Err(anyhow!(
            "OpenVMM received a SEV/SNP protection device, but SNP is not enabled (is_snp=false)"
        ));
    }

    let Some(encoded) = config.host_data.as_ref() else {
        return Ok(None);
    };
    let decoded = STANDARD
        .decode(encoded)
        .context("decode OpenVMM SNP host data")?;
    let host_data = decoded.try_into().map_err(|decoded: Vec<u8>| {
        anyhow!(
            "openvmm SNP host data is {} bytes, expected 32",
            decoded.len()
        )
    })?;
    Ok(Some(host_data))
}

/// Build a vhost-user-fs endpoint (virtiofsd backend reached over a Unix socket).
fn vhost_user_fs_device_kind(socket_path: String, tag: String) -> vmservice::PcieDeviceKind {
    virtio_pcie_device(vmservice::virtio_device::Kind::VhostUser(
        vmservice::VhostUser {
            socket_path,
            device: MessageField::some(vmservice::VhostUserDevice {
                kind: Some(vmservice::vhost_user_device::Kind::Fs(
                    vmservice::VhostUserFs {
                        tag,
                        ..Default::default()
                    },
                )),
                ..Default::default()
            }),
            ..Default::default()
        },
    ))
}

/// Build a VFIO endpoint. Devices behind an SMMU are assigned through their
/// VFIO cdev bound to the shared iommufd context; the others use the legacy
/// group/container path.
fn vfio_device_kind(
    host_pci_address: String,
    iommufd_id: Option<&str>,
) -> vmservice::PcieDeviceKind {
    vmservice::PcieDeviceKind {
        kind: Some(vmservice::pcie_device_kind::Kind::Vfio(
            vmservice::VfioDevice {
                host_pci_address,
                iommufd_id: iommufd_id.map(str::to_string),
                ..Default::default()
            },
        )),
        ..Default::default()
    }
}

/// Build a PCIe root port at `slot`, optionally carrying a
/// cold-plug endpoint. Empty `hotplug` ports are populated later via
/// AddPcieDevice.
fn make_pcie_port(
    name: &str,
    slot: PciSlot,
    hotplug: bool,
    device_kind: Option<vmservice::PcieDeviceKind>,
) -> vmservice::PciePort {
    let attached = match device_kind {
        Some(dev) => MessageField::some(vmservice::PcieAttachment {
            kind: Some(vmservice::pcie_attachment::Kind::Device(dev)),
            ..Default::default()
        }),
        None => MessageField::none(),
    };
    vmservice::PciePort {
        name: name.to_string(),
        hotplug,
        attached,
        devfn: Some(u32::from(slot.device()) << 3 | u32::from(slot.function())),
        acs_capabilities_supported: Some(OPENVMM_PCIE_PORT_ACS),
        ..Default::default()
    }
}

/// The guest slot of the `index`th rc0 VFIO cold-plug port: functions 1 and
/// up of the hotplug port devices, whose function 0 is always present.
fn vfio_coldplug_slot(index: u8) -> Result<PciSlot> {
    PciSlot::new(
        OPENVMM_VFIO_COLDPLUG_FIRST_DEVICE + index % OPENVMM_VFIO_COLDPLUG_DEVICE_COUNT,
        OPENVMM_VFIO_COLDPLUG_FUNCTION + index / OPENVMM_VFIO_COLDPLUG_DEVICE_COUNT,
    )
}

fn is_nvgrace_gpu(host_bdf: &str) -> bool {
    let driver = format!("/sys/bus/pci/devices/{host_bdf}/driver");
    fs::read_link(driver)
        .ok()
        .and_then(|path| path.file_name().map(|name| name == "nvgrace_gpu_vfio_pci"))
        .unwrap_or(false)
}

fn parse_coherent_bar(resource: &str) -> Result<Option<CoherentBar>> {
    let bars = resource
        .lines()
        .take(6)
        .enumerate()
        .filter_map(|(index, line)| {
            let mut fields = line.split_whitespace();
            let start = fields.next()?;
            let end = fields.next()?;
            let flags = fields.next()?;
            Some((index, start, end, flags))
        })
        .map(|(index, start, end, flags)| {
            let parse = |value: &str| {
                u64::from_str_radix(value.trim_start_matches("0x"), 16)
                    .with_context(|| format!("invalid PCI resource value {value:?}"))
            };
            let hpa = parse(start)?;
            let end = parse(end)?;
            let flags = parse(flags)?;
            let size = if hpa == 0 && end == 0 {
                0
            } else {
                end.checked_sub(hpa)
                    .and_then(|size| size.checked_add(1))
                    .context("invalid PCI resource range")?
            };
            Ok((index, hpa, size, flags))
        })
        .filter_map(|result: Result<_>| match result {
            Ok((index, hpa, size, flags))
                if flags & 0x200 != 0 && size > OPENVMM_COHERENT_BAR_MIN_SIZE =>
            {
                Some(Ok(CoherentBar {
                    index: index as u32,
                    hpa,
                    size,
                }))
            }
            Ok(_) => None,
            Err(err) => Some(Err(err)),
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(bars.into_iter().max_by_key(|bar| bar.size))
}

fn discover_coherent_bar(host_bdf: &str) -> Result<CoherentBar> {
    let resource_path = format!("/sys/bus/pci/devices/{host_bdf}/resource");
    let resource = fs::read_to_string(&resource_path)
        .with_context(|| format!("failed to read {resource_path}"))?;
    parse_coherent_bar(&resource)?.ok_or_else(|| {
        anyhow!("openvmm: selected coherent GPU {host_bdf} has no memory BAR larger than 1 GiB")
    })
}

fn selected_coherent_bar(host_bdf: &str) -> Result<Option<CoherentBar>> {
    if is_nvgrace_gpu(host_bdf) {
        discover_coherent_bar(host_bdf).map(Some)
    } else {
        Ok(None)
    }
}

fn plan_vfio_devices(
    pending_devices: Vec<PendingVfioDevice>,
    placement: &VfioNumaPlacement,
) -> Result<VfioPciePlan> {
    plan_vfio_devices_with(pending_devices, placement, selected_coherent_bar)
}

/// The bus ranges of the guest NUMA node root complexes, given how many
/// devices each holds, and the last bus left to rc0.
/// The (first, last) bus of each guest NUMA node root complex.
type NumaRootBuses = HashMap<u32, (u8, u8)>;

fn plan_numa_root_buses(ports_per_node: &BTreeMap<u32, u8>) -> Result<(NumaRootBuses, u8)> {
    let spans = ports_per_node
        .iter()
        .map(|(node, ports)| {
            let span = u16::from(*ports + 1).next_multiple_of(u16::from(OPENVMM_NUMA_RC_BUS_ALIGN));
            (*node, span)
        })
        .collect::<Vec<_>>();
    let total: u16 = spans.iter().map(|(_, span)| span).sum();
    let first_bus = u16::from(OPENVMM_GPU_RC_FIRST_BUS)
        .checked_sub(total)
        .filter(|first_bus| *first_bus >= u16::from(OPENVMM_RC0_MIN_BUSES))
        .ok_or_else(|| {
            anyhow!(
                "openvmm: the root complexes of {} guest NUMA nodes need {} PCI buses, more than \
                 rc0 can spare",
                spans.len(),
                total
            )
        })?;
    let mut buses = HashMap::new();
    let mut start = first_bus;
    for (node, span) in spans {
        buses.insert(node, (start as u8, (start + span - 1) as u8));
        start += span;
    }
    Ok((buses, (first_bus - 1) as u8))
}

fn plan_vfio_devices_with<F>(
    pending_devices: Vec<PendingVfioDevice>,
    placement: &VfioNumaPlacement,
    mut coherent_bar: F,
) -> Result<VfioPciePlan>
where
    F: FnMut(&str) -> Result<Option<CoherentBar>>,
{
    let mut all_bdfs = Vec::new();
    for device in &pending_devices {
        all_bdfs.extend(device.host_bdfs.iter().cloned());
    }

    all_bdfs.sort();
    all_bdfs.dedup();
    let all_bdfs = all_bdfs
        .into_iter()
        .map(|host_bdf| {
            let bar = coherent_bar(&host_bdf)?;
            Ok((host_bdf, bar))
        })
        .collect::<Result<Vec<_>>>()?;
    // Coherent GPUs get their own root complexes, so rc0 only needs a few
    // ports for NVSwitches and NICs; empty ports still cost MMIO32 and SPIs.
    let rc0_port_count = if all_bdfs.iter().any(|(_, bar)| bar.is_some()) {
        OPENVMM_VFIO_COLDPLUG_PORT_COUNT_WITH_COHERENT_GPU
    } else {
        OPENVMM_VFIO_COLDPLUG_PORT_COUNT
    };
    // Ordinary devices of guest NUMA nodes other than node 0 get one root
    // complex per node, so that the guest sees their NUMA proximity (_PXM).
    let mut ports_per_node = BTreeMap::new();
    for (host_bdf, bar) in &all_bdfs {
        if let (None, Some(node)) = (bar, placement.guest_nodes.get(host_bdf)) {
            *ports_per_node.entry(*node).or_insert(0u8) += 1;
        }
    }
    let (numa_buses, rc0_end_bus) = plan_numa_root_buses(&ports_per_node)?;

    let mut assignments = Vec::with_capacity(all_bdfs.len());
    let mut rc0_index = 0u8;
    let mut gpu_index = 0u8;
    let mut numa_indexes: HashMap<u32, u8> = HashMap::new();
    for (host_bdf, coherent_bar) in all_bdfs {
        let numa_node = placement
            .guest_nodes
            .get(&host_bdf)
            .copied()
            .filter(|_| coherent_bar.is_none());
        let (port_name, slot, pci_path, location) = if let Some(coherent_bar) = coherent_bar {
            let max_gpu_rcs = (u16::from(u8::MAX) + 1 - u16::from(OPENVMM_GPU_RC_FIRST_BUS))
                / u16::from(OPENVMM_GPU_RC_BUS_SPAN);
            if u16::from(gpu_index) >= max_gpu_rcs {
                return Err(anyhow!(
                    "openvmm: too many coherent GPUs (limit {max_gpu_rcs})"
                ));
            }
            let index = gpu_index;
            gpu_index += 1;
            let start_bus = OPENVMM_GPU_RC_FIRST_BUS + index * OPENVMM_GPU_RC_BUS_SPAN;
            let slot = PciSlot::new(0, 0)?;
            let pci_path =
                PciPath::new_with_root_bus(Some(start_bus), vec![slot, PciSlot::new(0, 0)?])
                    .context("openvmm: failed to build coherent GPU guest PCI path")?;
            (
                format!("gpu{index}"),
                slot,
                pci_path,
                VfioPcieLocation::Dedicated {
                    index,
                    start_bus,
                    node: placement.first_gi_node + u32::from(index) * OPENVMM_GPU_GI_NODES,
                    coherent_bar,
                },
            )
        } else if let Some(node) = numa_node {
            let (start_bus, end_bus) = numa_buses[&node];
            let index = numa_indexes.entry(node).or_insert(0);
            let slot = PciSlot::new(*index, 0)?;
            *index += 1;
            let pci_path =
                PciPath::new_with_root_bus(Some(start_bus), vec![slot, PciSlot::new(0, 0)?])
                    .context("openvmm: failed to build NUMA node VFIO guest PCI path")?;
            (
                format!("numa{node}vfio{}", slot.device()),
                slot,
                pci_path,
                VfioPcieLocation::NumaNode {
                    node,
                    start_bus,
                    end_bus,
                },
            )
        } else {
            if rc0_index >= rc0_port_count {
                return Err(anyhow!(
                    "openvmm: too many ordinary VFIO devices (limit {})",
                    rc0_port_count
                ));
            }
            let index = rc0_index;
            rc0_index += 1;
            let slot = vfio_coldplug_slot(index)?;
            let pci_path = PciPath::new(vec![slot, PciSlot::new(0, 0)?])
                .context("openvmm: failed to build VFIO guest PCI path")?;
            (
                format!("{}{}", OPENVMM_VFIO_COLDPLUG_PORT_PREFIX, index),
                slot,
                pci_path,
                VfioPcieLocation::Rc0 { index },
            )
        };
        assignments.push(VfioPcieAssignment {
            host_bdf,
            port_name,
            slot,
            pci_path,
            location,
        });
    }

    let devices = pending_devices
        .into_iter()
        .map(|device| {
            let primary_pci_path = assignments
                .iter()
                .find(|assignment| assignment.host_bdf == device.primary_bdf)
                .map(|assignment| assignment.pci_path.clone())
                .context("openvmm: failed to map the primary VFIO device")?;
            let device_options = device
                .host_bdfs
                .iter()
                .map(|host_bdf| {
                    let assignment = assignments
                        .iter()
                        .find(|assignment| assignment.host_bdf == *host_bdf)
                        .context("openvmm: failed to map a VFIO device")?;
                    Ok(format!("{}={}", host_bdf, assignment.pci_path))
                })
                .collect::<Result<Vec<_>>>()?;

            Ok(PlannedVfioDevice {
                handle: device.handle,
                host_path: device.host_path,
                primary_bdf: device.primary_bdf,
                primary_pci_path,
                device_options,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(VfioPciePlan {
        assignments,
        devices,
        rc0_port_count,
        rc0_end_bus,
    })
}

fn make_pcie_root_complex(
    root_ports: Vec<vmservice::PciePort>,
    end_bus: u8,
    node: Option<u32>,
) -> vmservice::PcieRootComplex {
    vmservice::PcieRootComplex {
        name: "rc0".to_string(),
        segment: 0,
        start_bus: 0,
        end_bus: u32::from(end_bus),
        low_mmio: OPENVMM_RC0_LOW_MMIO_SIZE,
        high_mmio: OPENVMM_RC0_HIGH_MMIO_SIZE,
        preserve_bars: false,
        node,
        root_ports,
        ..Default::default()
    }
}

/// One root complex per guest NUMA node other than node 0, holding that
/// node's ordinary VFIO devices.
fn make_numa_root_complexes(assignments: &[VfioPcieAssignment]) -> Vec<vmservice::PcieRootComplex> {
    let mut root_complexes: BTreeMap<u32, vmservice::PcieRootComplex> = BTreeMap::new();
    for assignment in assignments {
        let VfioPcieLocation::NumaNode {
            node,
            start_bus,
            end_bus,
        } = assignment.location
        else {
            continue;
        };
        let root_complex = root_complexes
            .entry(node)
            .or_insert_with(|| vmservice::PcieRootComplex {
                name: format!("numarc{node}"),
                segment: 0,
                start_bus: u32::from(start_bus),
                end_bus: u32::from(end_bus),
                high_mmio: OPENVMM_NUMA_RC_HIGH_MMIO_SIZE,
                preserve_bars: false,
                node: Some(node),
                ..Default::default()
            });
        root_complex.low_mmio += OPENVMM_NUMA_RC_LOW_MMIO_PER_PORT;
        root_complex.root_ports.push(make_pcie_port(
            &assignment.port_name,
            assignment.slot,
            false,
            Some(vfio_device_kind(assignment.host_bdf.clone(), None)),
        ));
    }
    root_complexes.into_values().collect()
}

fn make_coherent_gpu_root_complex(
    assignment: &VfioPcieAssignment,
) -> Result<vmservice::PcieRootComplex> {
    let VfioPcieLocation::Dedicated {
        index,
        start_bus,
        node,
        coherent_bar,
    } = &assignment.location
    else {
        return Err(anyhow!(
            "VFIO assignment is not on a dedicated root complex"
        ));
    };
    let high_mmio_base = coherent_bar.hpa;
    let high_mmio_end = high_mmio_base
        .checked_add(OPENVMM_GPU_HIGH_MMIO_SIZE)
        .context("coherent GPU high-MMIO range overflow")?;
    let bar_end = coherent_bar
        .hpa
        .checked_add(coherent_bar.size)
        .context("coherent BAR range overflow")?;
    if bar_end > high_mmio_end {
        return Err(anyhow!(
            "coherent BAR{} range {:#x}..{:#x} does not fit dedicated high-MMIO range {:#x}..{:#x}",
            coherent_bar.index,
            coherent_bar.hpa,
            bar_end,
            high_mmio_base,
            high_mmio_end
        ));
    }
    let end_bus = start_bus
        .checked_add(OPENVMM_GPU_RC_BUS_SPAN - 1)
        .context("coherent GPU root-complex bus range overflow")?;
    let mut port = make_pcie_port(
        &assignment.port_name,
        assignment.slot,
        false,
        Some(vfio_device_kind(
            assignment.host_bdf.clone(),
            Some(OPENVMM_GPU_IOMMUFD_ID),
        )),
    );
    // CUDA coherent initialization needs multi-PASID SVA through the SMMU.
    port.pasid = true;

    // preserve_bars with high MMIO pinned at the coherent BAR HPA maps that
    // BAR at GPA == HPA; the root complex node is its first GI node (_PXM).
    Ok(vmservice::PcieRootComplex {
        name: format!("gpurc{index}"),
        segment: 0,
        start_bus: u32::from(*start_bus),
        end_bus: u32::from(end_bus),
        low_mmio: OPENVMM_GPU_LOW_MMIO_SIZE,
        high_mmio: OPENVMM_GPU_HIGH_MMIO_SIZE,
        high_mmio_base: Some(high_mmio_base),
        preserve_bars: true,
        node: Some(*node),
        root_ports: vec![port],
        iommu: MessageField::some(vmservice::PcieIommuConfig {
            kind: Some(vmservice::pcie_iommu_config::Kind::Smmu(
                vmservice::SmmuConfig {
                    accel: true,
                    ..Default::default()
                },
            )),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// The guest NUMA nodes: the memory nodes (one, or those of the guest NUMA
/// topology), then the memoryless Generic Initiator nodes of the coherent GPUs.
fn make_numa_config(
    memory_mb: u64,
    gi_node_count: u32,
    topology: Option<&GuestNumaTopology>,
) -> vmservice::NumaConfig {
    // transparent_hugepages stays unset, so OpenVMM backs guest RAM with
    // transparent hugepages as it does for memory_config.
    let (mut nodes, distances) = match topology {
        Some(topology) => (
            topology
                .nodes
                .iter()
                .map(|node| vmservice::NumaNode {
                    memory: MessageField::some(vmservice::NodeMemoryConfig {
                        memory_mb: node.memory_mb,
                        host_numa_node: node.memory_host_node,
                        ..Default::default()
                    }),
                    vps: MessageField::some(vmservice::VpAssignment {
                        vp_index: node.vcpus.clone(),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .collect::<Vec<_>>(),
            topology
                .distances
                .iter()
                .map(|(src, dst, distance)| vmservice::NumaDistance {
                    src: *src,
                    dst: *dst,
                    distance: *distance,
                    ..Default::default()
                })
                .collect(),
        ),
        None => (
            vec![vmservice::NumaNode {
                memory: MessageField::some(vmservice::NodeMemoryConfig {
                    memory_mb,
                    ..Default::default()
                }),
                vps: MessageField::none(),
                ..Default::default()
            }],
            Vec::new(),
        ),
    };
    nodes.extend((0..gi_node_count).map(|_| vmservice::NumaNode {
        memory: MessageField::none(),
        vps: MessageField::some(vmservice::VpAssignment::default()),
        ..Default::default()
    }));
    vmservice::NumaConfig {
        nodes,
        distances,
        ..Default::default()
    }
}

/// Returns the topology and the number of Generic Initiator NUMA nodes it
/// references.
fn make_pcie_topology(
    root_ports: Vec<vmservice::PciePort>,
    plan: &VfioPciePlan,
    rc0_node: Option<u32>,
) -> Result<(vmservice::PcieTopologyConfig, u32)> {
    let mut root_complexes = vec![make_pcie_root_complex(
        root_ports,
        plan.rc0_end_bus,
        rc0_node,
    )];
    root_complexes.extend(make_numa_root_complexes(&plan.assignments));
    let mut generic_initiators = Vec::new();
    for assignment in &plan.assignments {
        if let VfioPcieLocation::Dedicated { node, .. } = assignment.location {
            root_complexes.push(make_coherent_gpu_root_complex(assignment)?);
            generic_initiators.extend((node..node + OPENVMM_GPU_GI_NODES).map(|node| {
                vmservice::PcieGenericInitiator {
                    port_name: assignment.port_name.clone(),
                    node,
                    ..Default::default()
                }
            }));
        }
    }
    let gi_node_count = generic_initiators.len() as u32;
    Ok((
        vmservice::PcieTopologyConfig {
            root_complexes,
            generic_initiators,
            ..Default::default()
        },
        gi_node_count,
    ))
}

pub(super) fn mac_address(device: &crate::NetworkDevice, index: usize) -> String {
    device
        .config
        .guest_mac
        .as_ref()
        .map(|mac| {
            format!(
                "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
                mac.0[0], mac.0[1], mac.0[2], mac.0[3], mac.0[4], mac.0[5]
            )
        })
        .unwrap_or_else(|| format!("02-00-00-00-00-{:02X}", index + 1))
}

impl OpenVmmInner {
    /// Plans the guest NUMA topology (`enable_numa`) from the host topology
    /// and the host NUMA nodes of the VFIO devices.
    fn plan_guest_numa(
        &self,
        vfio_host_numa_nodes: &HashMap<String, u32>,
    ) -> Result<Option<GuestNumaTopology>> {
        if !self.config.numa_info.enable_numa {
            return Ok(None);
        }
        let mut device_host_nodes: Vec<u32> = vfio_host_numa_nodes.values().copied().collect();
        device_host_nodes.sort_unstable();
        device_host_nodes.dedup();
        let request = numa::NumaRequest {
            mapping: self.config.numa_info.numa_mapping.clone(),
            vcpus: self.config.cpu_info.default_vcpus.ceil() as u32,
            memory_mb: u64::from(self.config.memory_info.default_memory),
            device_host_nodes,
        };
        let topology = numa::plan_guest_numa(&request, &numa::SysfsHostNuma::default())
            .context("openvmm: failed to plan the guest NUMA topology")?;
        match &topology {
            Some(topology) => {
                for (index, node) in topology.nodes.iter().enumerate() {
                    info!(
                        sl!(),
                        "openvmm: guest NUMA node {}: host nodes {:?}, {} MiB (bound to host node \
                         {:?}), vCPUs {:?}",
                        index,
                        node.host_nodes,
                        node.memory_mb,
                        node.memory_host_node,
                        node.vcpus
                    );
                }
            }
            None => info!(sl!(), "openvmm: no guest NUMA topology to build"),
        }
        Ok(topology)
    }

    pub(crate) async fn prepare_vm(&mut self, id: &str, netns: Option<String>) -> Result<()> {
        info!(sl!(), "openvmm: prepare_vm id={}", id);
        self.id = id.to_string();
        self.state = VmmState::NotReady;
        self.pending_devices.clear();
        self.numa_topology = None;
        self.reset_hotplug_ports();
        self.vm_path = get_sandbox_path(id);
        self.jailer_root = get_jailer_root(id);
        self.netns = netns;

        self.run_dir = format!("{}/{}", KATA_PATH, id);
        fs::create_dir_all(&self.jailer_root).context(format!(
            "failed to create jailer root: {}",
            self.jailer_root
        ))?;
        fs::create_dir_all(&self.run_dir)
            .context(format!("failed to create run dir: {}", self.run_dir))?;

        Ok(())
    }

    pub(crate) async fn start_vm(&mut self, _timeout: i32) -> Result<()> {
        info!(sl!(), "openvmm: start_vm via external ttrpc process");

        let use_snp_igvm = snp_igvm_enabled(&self.config)?;

        let cmdline = if use_snp_igvm {
            String::new()
        } else {
            build_kernel_cmdline(
                self.config.debug_info.enable_debug,
                &self.config.boot_info.kernel_params,
                &self.config.boot_info.kernel_verity_params,
                &self.config.boot_info.rootfs_type,
            )?
        };

        info!(sl!(), "openvmm: kernel={}", self.config.boot_info.kernel);
        info!(sl!(), "openvmm: igvm={}", self.config.boot_info.igvm);
        info!(sl!(), "openvmm: image={}", self.config.boot_info.image);
        info!(sl!(), "openvmm: cmdline={}", cmdline);

        // Build the PCIe topology: every Kata device is a virtio (or
        // vhost-user) function at function 0 of its own root port on a single
        // root complex. Rootfs and queued devices, including initdata, block
        // volumes and NICs that exist before start_vm, are cold-plugged here.
        // Unused ports remain available for block volumes and NICs hot-added
        // after resume.
        let mut root_ports: Vec<vmservice::PciePort> = Vec::new();

        // rootfs as virtio-blk-pci. The guest mounts it via the kernel cmdline
        // (root=/dev/vda), so no guest pci_path needs to be reported.
        let rootfs_disk_path = if !self.config.boot_info.image.is_empty() {
            let disk_path = self.config.boot_info.image.clone();
            info!(
                sl!(),
                "openvmm: rootfs as virtio-blk-pci at device {}: {}",
                OPENVMM_ROOTFS_PCI_DEVICE,
                disk_path
            );
            root_ports.push(make_pcie_port(
                "rootfs",
                PciSlot::new(OPENVMM_ROOTFS_PCI_DEVICE, 0)?,
                false,
                Some(blk_device_kind(disk_path.clone(), true)),
            ));
            Some(disk_path)
        } else {
            None
        };

        let vsock_socket_path = format!("{}/vsock.sock", self.run_dir);
        let console_socket_path = format!("{}/console.sock", self.run_dir);
        let pending = self.pending_devices.clone();
        let mut coldplug_disks = HashMap::new();
        let mut network_index = 0u8;
        let mut agent_vsock_port = None;
        let mut snp_launch_host_data: Option<[u8; 32]> = None;
        let mut pending_vfio_devices = Vec::new();
        let mut vfio_host_numa_nodes = HashMap::new();

        for dev in &pending {
            match dev {
                DeviceType::HybridVsock(hvsock_dev) => {
                    info!(
                        sl!(),
                        "openvmm: HybridVsock requested, guest_cid={}, uds_path={}",
                        hvsock_dev.config.guest_cid,
                        hvsock_dev.config.uds_path
                    );
                    // OpenVMM always backs virtio-vsock with its fixed UDS
                    // relay, so normalize Kata's hybrid-vsock request to it.
                    agent_vsock_port = Some(agent_vsock_pcie_port(&vsock_socket_path));
                }
                DeviceType::Vsock(vsock_dev) => {
                    info!(
                        sl!(),
                        "openvmm: Vsock requested, guest_cid={}", vsock_dev.config.guest_cid
                    );
                    // OpenVMM supports the guest virtio-vsock device through
                    // the same fixed UDS relay; its VM service fixes CID to 3.
                    agent_vsock_port = Some(agent_vsock_pcie_port(&vsock_socket_path));
                }
                DeviceType::Network(net_dev) => {
                    if network_index >= OPENVMM_NET_PCI_MAX_COUNT {
                        return Err(anyhow!(
                            "openvmm supports at most {} virtio-net-pci devices",
                            OPENVMM_NET_PCI_MAX_COUNT
                        ));
                    }
                    let device = OPENVMM_NET_PCI_FIRST_DEVICE + network_index;
                    info!(
                        sl!(),
                        "openvmm: virtio-net-pci at device {} over host TAP {}",
                        device,
                        net_dev.config.host_dev_name
                    );
                    root_ports.push(make_pcie_port(
                        &format!("net{}", network_index),
                        PciSlot::new(device, 0)?,
                        false,
                        Some(net_device_kind(
                            mac_address(net_dev, network_index as usize),
                            net_dev.config.host_dev_name.clone(),
                        )),
                    ));
                    network_index += 1;
                }
                DeviceType::ShareFs(fs_dev) => {
                    let tag = fs_dev.config.mount_tag.clone();
                    let device_kind = match fs_dev.config.fs_type.as_str() {
                        // virtiofsd is started by the shared-fs resource layer,
                        // which populates sock_path.
                        OPENVMM_STANDALONE_VIRTIO_FS => {
                            if fs_dev.config.sock_path.is_empty() {
                                return Err(anyhow!(
                                    "openvmm vhost-user-fs for tag '{}' has no virtiofsd socket path",
                                    tag
                                ));
                            }
                            info!(
                                sl!(),
                                "openvmm: vhost-user-fs at device {} tag={} sock={}",
                                OPENVMM_SHAREFS_PCI_DEVICE,
                                tag,
                                fs_dev.config.sock_path
                            );
                            vhost_user_fs_device_kind(fs_dev.config.sock_path.clone(), tag)
                        }
                        OPENVMM_INLINE_VIRTIO_FS => {
                            info!(
                                sl!(),
                                "openvmm: inline virtio-fs at device {} tag={} root={}",
                                OPENVMM_SHAREFS_PCI_DEVICE,
                                tag,
                                fs_dev.config.host_shared_path
                            );
                            inline_fs_device_kind(fs_dev.config.host_shared_path.clone(), tag)
                        }
                        other => {
                            return Err(anyhow!(
                                "openvmm supports the '{}' and '{}' shared filesystems, got '{}'",
                                OPENVMM_STANDALONE_VIRTIO_FS,
                                OPENVMM_INLINE_VIRTIO_FS,
                                other
                            ));
                        }
                    };
                    root_ports.push(make_pcie_port(
                        "sharefs",
                        PciSlot::new(OPENVMM_SHAREFS_PCI_DEVICE, 0)?,
                        false,
                        Some(device_kind),
                    ));
                }
                DeviceType::BlockModern(block_device) => {
                    let (device_id, config) = {
                        let block = block_device.lock().await;
                        (block.device_id.clone(), block.config.clone())
                    };
                    if Some(config.path_on_host.as_str()) == rootfs_disk_path.as_deref() {
                        info!(
                            sl!(),
                            "openvmm: skipping duplicate BlockModern device already used as rootfs: {}",
                            config.path_on_host
                        );
                    } else {
                        if config.driver_option != KATA_BLK_DEV_TYPE {
                            return Err(anyhow!(
                                "Kata's OpenVMM backend only supports '{}' for cold-plugged block devices, got '{}'",
                                KATA_BLK_DEV_TYPE,
                                config.driver_option
                            ));
                        }
                        if config.path_on_host.is_empty() {
                            return Err(anyhow!("openvmm cold-plug block device has no host path"));
                        }

                        let port = self.reserve_hotplug_port(&device_id)?;
                        let disk_path = config.path_on_host.clone();
                        info!(
                            sl!(),
                            "openvmm: cold-plugging block device {} at port {} (pci_path {})",
                            disk_path,
                            port.name,
                            port.pci_path
                        );
                        coldplug_disks
                            .insert(port.name, blk_device_kind(disk_path, config.is_readonly));
                        let mut block = block_device.lock().await;
                        block.config.pci_path = Some(port.pci_path);
                        block.config.scsi_addr = None;
                    }
                }
                DeviceType::Protection(protection_device) => {
                    if let Some(host_data) = snp_host_data(&protection_device.config)? {
                        snp_launch_host_data = Some(host_data);
                    }
                }
                DeviceType::VfioModern(vfio_handle) => {
                    let vfio_device = vfio_handle.lock().await;
                    let primary_bdf = match &vfio_device.device.primary.addr {
                        DeviceAddress::Pci(bdf) => bdf.to_string(),
                        other => {
                            return Err(anyhow!(
                                "openvmm only supports PCI VFIO devices, got primary {}",
                                other
                            ));
                        }
                    };
                    let group_devices = if vfio_device.device.devices.is_empty() {
                        vec![vfio_device.device.primary.clone()]
                    } else {
                        vfio_device.device.devices.clone()
                    };
                    for device in &group_devices {
                        if let (DeviceAddress::Pci(bdf), Some(node)) = (&device.addr, device.numa_node)
                        {
                            vfio_host_numa_nodes.insert(bdf.to_string(), node as u32);
                        }
                    }
                    let host_bdfs = group_devices
                        .iter()
                        .map(|device| match &device.addr {
                            DeviceAddress::Pci(bdf) => Ok(bdf.to_string()),
                            other => Err(anyhow!(
                                "openvmm only supports PCI VFIO devices, got {}",
                                other
                            )),
                        })
                        .collect::<Result<Vec<_>>>()?;
                    pending_vfio_devices.push(PendingVfioDevice::new(
                        vfio_handle.clone(),
                        vfio_device.config.host_path.clone(),
                        primary_bdf,
                        host_bdfs,
                    )?);
                }
                DeviceType::Vfio(_) => {
                    return Err(anyhow!(
                        "openvmm does not support the legacy VFIO device model; use VfioModern"
                    ));
                }
                other => {
                    warn!(sl!(), "openvmm: unsupported pending device type: {}", other);
                }
            }
        }

        // OpenVMM's SNP guests are described by their IGVM file, with a plain
        // memory configuration.
        let numa_topology = if use_snp_igvm {
            if self.config.numa_info.enable_numa {
                warn!(sl!(), "openvmm: enable_numa is ignored for SNP guests");
            }
            None
        } else {
            self.plan_guest_numa(&vfio_host_numa_nodes)?
        };
        let vfio_placement = VfioNumaPlacement::new(numa_topology.as_ref(), &vfio_host_numa_nodes);
        let vfio_plan = plan_vfio_devices(pending_vfio_devices, &vfio_placement)?;
        for device in &vfio_plan.devices {
            info!(
                sl!(),
                "openvmm: cold-plug VFIO group {} with {} PCI function(s), primary {} at {}",
                device.host_path,
                device.device_options.len(),
                device.primary_bdf,
                device.primary_pci_path
            );
        }

        let ttrpc_socket_path = format!("{}/openvmm.sock", self.run_dir);
        let _ = std::fs::remove_file(&vsock_socket_path);
        let _ = std::fs::remove_file(&console_socket_path);
        let _ = std::fs::remove_file(&ttrpc_socket_path);

        // virtio-vsock-pci carries the Kata agent channel (replacing the
        // Hyper-V socket). OpenVMM binds a listener at this UDS and relays it to
        // the guest's virtio-vsock; the runtime connects over the same UDS using
        // the hybrid-vsock "hvsock://" scheme (see get_agent_socket).
        root_ports
            .push(agent_vsock_port.unwrap_or_else(|| agent_vsock_pcie_port(&vsock_socket_path)));
        // SNP guests only get a console when hypervisor debugging is enabled.
        if !use_snp_igvm || self.config.debug_info.enable_debug {
            root_ports.push(console_pcie_port(&console_socket_path)?);
        }

        // Pre-declare hotplug-capable ports (hp0..), populated for cold-plugged
        // disks and otherwise empty for block volumes and NICs hot-added after
        // resume (nerdctl, for example, creates the container network in a
        // createRuntime hook that runs after start_vm). Their device numbers
        // match the OpenVmmHotplugPort pool so the guest pci_path can be
        // computed without an OpenVMM round-trip.
        for index in 0..OPENVMM_HOTPLUG_PORT_COUNT {
            let device = OPENVMM_HOTPLUG_FIRST_DEVICE + index;
            let name = format!("{}{}", OPENVMM_HOTPLUG_PORT_PREFIX, index);
            root_ports.push(make_pcie_port(
                &name,
                PciSlot::new(device, 0)?,
                true,
                coldplug_disks.remove(&name),
            ));
        }

        for index in 0..vfio_plan.rc0_port_count {
            let slot = vfio_coldplug_slot(index)?;
            let device_kind = vfio_plan
                .assignments
                .iter()
                .find(|assignment| {
                    matches!(assignment.location, VfioPcieLocation::Rc0 { index: i } if i == index)
                })
                .map(|assignment| {
                    debug!(
                        sl!(),
                        "openvmm: assigning VFIO BDF {} to port {} (guest pci_path={})",
                        assignment.host_bdf,
                        assignment.port_name,
                        assignment.pci_path
                    );
                    debug_assert_eq!(assignment.slot, slot);
                    vfio_device_kind(assignment.host_bdf.clone(), None)
                });
            root_ports.push(make_pcie_port(
                &format!("{}{}", OPENVMM_VFIO_COLDPLUG_PORT_PREFIX, index),
                slot,
                false,
                device_kind,
            ));
        }

        for assignment in &vfio_plan.assignments {
            match assignment.location {
                VfioPcieLocation::Dedicated { node, .. } => info!(
                    sl!(),
                    "openvmm: coherent GPU {} on {} at guest path {} (NUMA node {})",
                    assignment.host_bdf,
                    assignment.port_name,
                    assignment.pci_path,
                    node
                ),
                VfioPcieLocation::NumaNode { node, .. } => info!(
                    sl!(),
                    "openvmm: VFIO device {} on {} at guest path {} (NUMA node {})",
                    assignment.host_bdf,
                    assignment.port_name,
                    assignment.pci_path,
                    node
                ),
                VfioPcieLocation::Rc0 { .. } => {}
            }
        }
        let rc0_node = numa_topology
            .as_ref()
            .filter(|topology| topology.nodes.len() > 1)
            .map(|_| 0);
        let (pcie, gi_node_count) = make_pcie_topology(root_ports, &vfio_plan, rc0_node)?;

        // Guest RAM is described through numa_config, even for a single-node
        // guest, so that coherent GPUs can add their memoryless Generic
        // Initiator nodes next to it. SNP guests keep a plain memory_config.
        let memory_mb = self.config.memory_info.default_memory as u64;
        let (memory_config, numa_config) = if use_snp_igvm {
            (
                MessageField::some(vmservice::MemoryConfig {
                    memory_mb,
                    ..Default::default()
                }),
                MessageField::none(),
            )
        } else {
            (
                MessageField::none(),
                MessageField::some(make_numa_config(
                    memory_mb,
                    gi_node_count,
                    numa_topology.as_ref(),
                )),
            )
        };
        self.numa_topology = numa_topology;
        let iommufds = if gi_node_count > 0 {
            vec![vmservice::IommufdConfig {
                id: OPENVMM_GPU_IOMMUFD_ID.to_string(),
                ..Default::default()
            }]
        } else {
            Vec::new()
        };

        let (boot_config, isolation_config) = if use_snp_igvm {
            // convert Option<[u8; 32]> host data to Vec<u8> for protobuf
            let host_data = match snp_launch_host_data {
                Some(digest) => digest.to_vec(),
                None => Vec::new(),
            };
            (
                vmservice::vmconfig::BootConfig::Igvm(vmservice::IgvmBoot {
                    igvm_path: self.config.boot_info.igvm.clone(),
                    personality: vmservice::igvm_boot::Personality::PERSONALITY_LINUX_DIRECT.into(),
                    ..Default::default()
                }),
                MessageField::some(vmservice::IsolationConfig {
                    isolation_type: Some(vmservice::isolation_config::Isolation_type::Snp(
                        vmservice::SnpIsolationConfig {
                            host_data,
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                }),
            )
        } else {
            (
                vmservice::vmconfig::BootConfig::DirectBoot(vmservice::DirectBoot {
                    kernel_path: self.config.boot_info.kernel.clone(),
                    initrd_path: self.config.boot_info.initrd.clone(),
                    kernel_cmdline: cmdline,
                    ..Default::default()
                }),
                MessageField::none(),
            )
        };

        let with_synic = host_has_synic();
        let request = vmservice::CreateVMRequest {
            config: MessageField::some(vmservice::VMConfig {
                memory_config,
                numa_config,
                processor_config: MessageField::some(processor_config(
                    self.config.cpu_info.default_vcpus.ceil() as u32,
                )),
                disable_vmbus: use_snp_igvm || !with_synic,
                disable_hv: !with_synic,
                iommufds,
                pcie: MessageField::some(pcie),
                BootConfig: Some(boot_config),
                isolation_config,
                ..Default::default()
            }),
            log_id: self.id.clone(),
            ..Default::default()
        };

        let startup_result: Result<()> = async {
            info!(sl!(), "openvmm: launching standalone OpenVMM process");
            self.vmm_instance
                .launch_with_timeout(
                    &self.config.path,
                    ttrpc_socket_path,
                    request,
                    self.netns.clone(),
                    Some(self.run_dir.clone()),
                    OPENVMM_READY_TIMEOUT,
                )
                .await
                .context("failed to launch standalone OpenVMM")?;

            // Attach while the VM is still paused so no boot output is lost.
            if self.config.debug_info.enable_debug {
                self.vmm_instance
                    .start_console_logger(&console_socket_path)
                    .await
                    .context("failed to attach to the OpenVMM console")?;
            }

            info!(sl!(), "openvmm: resuming VM");
            self.vmm_instance
                .resume()
                .await
                .context("failed to resume VM")?;

            self.state = VmmState::VmRunning;
            self.vmm_instance
                .start_wait_task()
                .context("failed to start OpenVMM process monitor")?;
            Ok(())
        }
        .await;

        if let Err(err) = startup_result {
            self.state = VmmState::NotReady;
            if let Err(cleanup_err) = self.vmm_instance.stop().await {
                warn!(
                    sl!(),
                    "openvmm: failed cleaning up unsuccessful startup: {:?}", cleanup_err
                );
            }
            self.reset_hotplug_ports();
            return Err(err);
        }

        for planned_device in vfio_plan.devices {
            let mut vfio_device = planned_device.handle.lock().await;
            vfio_device.config.guest_pci_path = Some(planned_device.primary_pci_path);
            vfio_device.device_options = planned_device.device_options;
        }

        self.pending_devices.clear();
        info!(sl!(), "openvmm: VM is running");

        Ok(())
    }

    pub(crate) async fn stop_vm(&mut self) -> Result<()> {
        info!(sl!(), "openvmm: stop_vm");
        self.vmm_instance.stop().await?;
        self.state = VmmState::NotReady;
        Ok(())
    }

    pub(crate) async fn pause_vm(&self) -> Result<()> {
        self.vmm_instance.pause().await
    }

    pub(crate) async fn resume_vm(&self) -> Result<()> {
        self.vmm_instance.resume().await
    }

    pub(crate) async fn save_vm(&self) -> Result<()> {
        Err(anyhow!("openvmm save_vm not yet implemented"))
    }

    pub(crate) async fn resize_vcpu(&self, old_vcpus: u32, _new_vcpus: u32) -> Result<(u32, u32)> {
        Ok((old_vcpus, old_vcpus))
    }

    pub(crate) async fn resize_memory(&mut self, new_mem_mb: u32) -> Result<(u32, MemoryConfig)> {
        Ok((new_mem_mb, MemoryConfig::default()))
    }

    pub(crate) async fn get_agent_socket(&self) -> Result<String> {
        Ok(format!("hvsock://{}/vsock.sock", self.run_dir))
    }

    pub(crate) async fn disconnect(&mut self) {
        info!(sl!(), "openvmm: disconnect");
    }

    pub(crate) async fn get_thread_ids(&self) -> Result<VcpuThreadIds> {
        let pid = self.get_vmm_master_tid().await?;
        let proc_path = format!("/proc/{pid}");
        let vcpus = crate::utils::get_vcpu_tids(&proc_path, "vp-")?;
        Ok(VcpuThreadIds { vcpus })
    }

    pub(crate) async fn cleanup(&self) -> Result<()> {
        Ok(())
    }

    pub(crate) async fn get_pids(&self) -> Result<Vec<u32>> {
        Ok(self.vmm_instance.pid().into_iter().collect())
    }

    pub(crate) async fn get_vmm_master_tid(&self) -> Result<u32> {
        self.vmm_instance
            .pid()
            .ok_or_else(|| anyhow!("could not get openvmm process id"))
    }

    pub(crate) async fn get_ns_path(&self) -> Result<String> {
        let pid = self.get_vmm_master_tid().await?;
        Ok(format!("/proc/{pid}/ns"))
    }

    pub(crate) async fn check(&self) -> Result<()> {
        Ok(())
    }

    pub(crate) async fn get_jailer_root(&self) -> Result<String> {
        fs::create_dir_all(&self.jailer_root).context(format!(
            "failed to create openvmm jailer root {}",
            self.jailer_root
        ))?;
        Ok(self.jailer_root.clone())
    }

    pub(crate) async fn get_hypervisor_metrics(&self) -> Result<String> {
        Err(anyhow!("openvmm hypervisor metrics not implemented"))
    }

    pub(crate) async fn get_passfd_listener_addr(&self) -> Result<(String, u32)> {
        Err(anyhow!("openvmm passfd IO is not supported"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SevSnpConfig;

    fn plan_single_node(pending_devices: Vec<PendingVfioDevice>) -> Result<VfioPciePlan> {
        plan_vfio_devices(pending_devices, &VfioNumaPlacement::default())
    }

    fn plan_single_node_with<F>(
        pending_devices: Vec<PendingVfioDevice>,
        coherent_bar: F,
    ) -> Result<VfioPciePlan>
    where
        F: FnMut(&str) -> Result<Option<CoherentBar>>,
    {
        plan_vfio_devices_with(pending_devices, &VfioNumaPlacement::default(), coherent_bar)
    }

    fn pending_vfio_device(primary_bdf: &str, host_bdfs: &[&str]) -> Result<PendingVfioDevice> {
        PendingVfioDevice::new(
            Arc::new(Mutex::new(VfioDeviceModern::default())),
            "/dev/vfio/test".to_string(),
            primary_bdf.to_string(),
            host_bdfs.iter().map(|bdf| bdf.to_string()).collect(),
        )
    }

    #[test]
    fn vfio_assignments_are_deterministic_and_track_the_actual_primary() {
        let plan = plan_single_node(vec![pending_vfio_device(
            "0000:02:00.0",
            &["0000:02:00.0", "0000:01:00.0"],
        )
        .unwrap()])
        .unwrap();

        assert_eq!(plan.assignments[0].host_bdf, "0000:01:00.0");
        assert_eq!(plan.assignments[0].port_name, "vfio0");
        assert_eq!(plan.assignments[0].pci_path.to_string(), "08.1/00");
        assert_eq!(plan.assignments[1].host_bdf, "0000:02:00.0");
        assert_eq!(plan.assignments[1].port_name, "vfio1");
        assert_eq!(plan.devices[0].primary_pci_path.to_string(), "09.1/00");
    }

    #[test]
    fn coherent_bar_discovery_returns_index_hpa_and_size() {
        let resource = concat!(
            "0x0000000010000000 0x0000000010ffffff 0x0000000000040200\n",
            "0x0000400000000000 0x000040007fffffff 0x000000000014220c\n",
            "0x0000440000000000 0x0000442e41efffff 0x000000000014220c\n",
            "0x0000000020000000 0x00000000200000ff 0x0000000000040101\n",
            "0x0000000000000000 0x0000000000000000 0x0000000000000000\n",
            "0x0000000000000000 0x0000000000000000 0x0000000000000000\n",
        );

        assert_eq!(
            parse_coherent_bar(resource).unwrap(),
            Some(CoherentBar {
                index: 2,
                hpa: 0x4400_0000_0000,
                size: 0x2e_41f0_0000,
            })
        );
    }

    #[test]
    fn coherent_gpu_uses_dedicated_rooted_path() {
        let plan = plan_single_node_with(
            vec![pending_vfio_device("0000:02:00.0", &["0000:02:00.0", "0000:01:00.0"]).unwrap()],
            |bdf| {
                Ok(if bdf == "0000:02:00.0" {
                    Some(CoherentBar {
                        index: 2,
                        hpa: 0x4400_0000_0000,
                        size: 0x2e_41f0_0000,
                    })
                } else {
                    None
                })
            },
        )
        .unwrap();

        assert_eq!(plan.assignments[0].port_name, "vfio0");
        assert_eq!(plan.assignments[0].pci_path.to_string(), "08.1/00");
        assert_eq!(plan.assignments[1].port_name, "gpu0");
        assert_eq!(plan.assignments[1].pci_path.to_string(), "80/00/00");
        assert_eq!(
            plan.devices[0].device_options,
            [
                "0000:01:00.0=08.1/00".to_string(),
                "0000:02:00.0=80/00/00".to_string(),
            ]
        );

        let root = make_coherent_gpu_root_complex(&plan.assignments[1]).unwrap();
        assert_eq!(root.name, "gpurc0");
        assert_eq!(root.start_bus, 128);
        assert_eq!(root.end_bus, 143);
        assert_eq!(root.high_mmio_base, Some(0x4400_0000_0000));
        assert_eq!(root.node, Some(1));
        assert!(root.preserve_bars);

        let attachment = root.root_ports[0].attached.as_ref().unwrap();
        let vmservice::pcie_attachment::Kind::Device(device) = attachment.kind.as_ref().unwrap()
        else {
            panic!("GPU root port must contain a device");
        };
        let vmservice::pcie_device_kind::Kind::Vfio(vfio) = device.kind.as_ref().unwrap() else {
            panic!("GPU root port must contain a VFIO device");
        };
        assert!(vfio.bar_addresses.is_empty());
        assert_eq!(vfio.iommufd_id.as_deref(), Some(OPENVMM_GPU_IOMMUFD_ID));
        assert!(root.root_ports[0].pasid);
        assert_eq!(root.root_ports[0].acs_capabilities_supported, Some(0x5f));
        let Some(vmservice::pcie_iommu_config::Kind::Smmu(smmu)) =
            root.iommu.as_ref().unwrap().kind.as_ref()
        else {
            panic!("GPU root complex must carry an SMMU");
        };
        assert!(smmu.accel);
        assert_eq!(smmu.oas_bits, None);

        let (topology, gi_node_count) = make_pcie_topology(Vec::new(), &plan, None).unwrap();
        assert_eq!(gi_node_count, OPENVMM_GPU_GI_NODES);
        assert_eq!(topology.root_complexes.len(), 2);
        assert_eq!(
            topology
                .generic_initiators
                .iter()
                .map(|gi| (gi.port_name.as_str(), gi.node))
                .collect::<Vec<_>>(),
            [("gpu0", 1), ("gpu0", 2), ("gpu0", 3)]
        );
    }

    #[test]
    fn coherent_gpus_get_disjoint_gi_node_ranges() {
        let plan = plan_single_node_with(
            vec![
                pending_vfio_device("0000:01:00.0", &["0000:01:00.0"]).unwrap(),
                pending_vfio_device("0000:02:00.0", &["0000:02:00.0"]).unwrap(),
            ],
            |_| {
                Ok(Some(CoherentBar {
                    index: 2,
                    hpa: 0x4400_0000_0000,
                    size: 0x2e_41f0_0000,
                }))
            },
        )
        .unwrap();
        let (topology, gi_node_count) = make_pcie_topology(Vec::new(), &plan, None).unwrap();
        assert_eq!(gi_node_count, 2 * OPENVMM_GPU_GI_NODES);
        assert_eq!(topology.root_complexes[1].node, Some(1));
        assert_eq!(topology.root_complexes[2].node, Some(4));
        assert_eq!(
            topology
                .generic_initiators
                .iter()
                .map(|gi| gi.node)
                .collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6]
        );
    }

    #[test]
    fn coherent_gpu_numa_nodes_are_memoryless() {
        let numa = make_numa_config(4096, 2, None);
        assert_eq!(numa.nodes.len(), 3);
        assert_eq!(numa.nodes[0].memory.as_ref().unwrap().memory_mb, 4096);
        // Unset: OpenVMM backs guest RAM with transparent hugepages.
        assert_eq!(
            numa.nodes[0].memory.as_ref().unwrap().transparent_hugepages,
            None
        );
        assert!(numa.nodes[0].vps.is_none());
        for node in &numa.nodes[1..] {
            assert!(node.memory.is_none());
            assert!(node.vps.as_ref().unwrap().vp_index.is_empty());
        }
    }

    #[test]
    fn vfio_assignments_enforce_capacity_and_primary_membership() {
        let full = (0..OPENVMM_VFIO_COLDPLUG_PORT_COUNT)
            .map(|index| format!("0000:{index:02x}:00.0"))
            .collect::<Vec<_>>();
        let full_device = PendingVfioDevice::new(
            Arc::new(Mutex::new(VfioDeviceModern::default())),
            "/dev/vfio/16".to_string(),
            full[0].clone(),
            full.clone(),
        )
        .unwrap();
        let plan = plan_single_node(vec![full_device]).unwrap();
        assert_eq!(plan.rc0_port_count, OPENVMM_VFIO_COLDPLUG_PORT_COUNT);
        assert_eq!(
            plan.assignments.last().unwrap().pci_path.to_string(),
            "17.2/00"
        );

        let mut overfull = full;
        overfull.push("0000:ff:00.0".to_string());
        let overfull_device = PendingVfioDevice::new(
            Arc::new(Mutex::new(VfioDeviceModern::default())),
            "/dev/vfio/17".to_string(),
            overfull[0].clone(),
            overfull,
        )
        .unwrap();
        assert!(plan_single_node(vec![overfull_device]).is_err());
        assert!(pending_vfio_device("0000:02:00.0", &["0000:01:00.0"]).is_err());
    }

    #[test]
    fn vfio_assignments_deduplicate_across_handles() {
        let plan = plan_single_node(vec![
            pending_vfio_device(
                "0000:03:00.0",
                &["", "0000:03:00.0", "0000:02:00.0", "0000:03:00.0"],
            )
            .unwrap(),
            pending_vfio_device("0000:03:00.0", &["0000:02:00.0", "0000:03:00.0"]).unwrap(),
        ])
        .unwrap();

        assert_eq!(plan.assignments.len(), 2);
        assert_eq!(plan.assignments[0].port_name, "vfio0");
        assert_eq!(plan.assignments[0].pci_path.to_string(), "08.1/00");
        assert_eq!(plan.assignments[1].port_name, "vfio1");
        assert_eq!(plan.assignments[1].pci_path.to_string(), "09.1/00");
        assert_eq!(
            plan.devices[0].primary_pci_path,
            plan.devices[1].primary_pci_path
        );
        assert_eq!(plan.devices[0].primary_pci_path.to_string(), "09.1/00");
        assert!(pending_vfio_device("", &[]).is_err());
    }

    #[test]
    fn duplicate_handles_do_not_exhaust_vfio_capacity() {
        let full = (0..OPENVMM_VFIO_COLDPLUG_PORT_COUNT)
            .map(|index| format!("0000:{index:02x}:00.0"))
            .collect::<Vec<_>>();
        let device = PendingVfioDevice::new(
            Arc::new(Mutex::new(VfioDeviceModern::default())),
            "/dev/vfio/16".to_string(),
            full[0].clone(),
            full,
        )
        .unwrap();
        let plan = plan_single_node(vec![device.clone(), device]).unwrap();

        assert_eq!(
            plan.assignments.len(),
            usize::from(OPENVMM_VFIO_COLDPLUG_PORT_COUNT)
        );
        assert_eq!(plan.devices.len(), 2);
        assert_eq!(
            plan.devices[0].primary_pci_path,
            plan.devices[1].primary_pci_path
        );
    }

    #[test]
    fn vfio_group_options_include_every_assigned_bdf() {
        let plan = plan_single_node(vec![pending_vfio_device(
            "0000:03:00.0",
            &["0000:03:00.0", "0000:02:00.0"],
        )
        .unwrap()])
        .unwrap();

        assert_eq!(
            plan.devices[0].device_options,
            [
                "0000:02:00.0=08.1/00".to_string(),
                "0000:03:00.0=09.1/00".to_string(),
            ]
        );
    }

    #[test]
    fn empty_vfio_plan_is_valid() {
        let plan = plan_single_node(Vec::new()).unwrap();
        assert!(plan.assignments.is_empty());
        assert!(plan.devices.is_empty());
    }

    #[test]
    fn regular_file_disks_keep_the_host_page_cache() {
        let image = tempfile::NamedTempFile::new().unwrap();
        let kind = blk_device_kind(image.path().to_string_lossy().into_owned(), true);
        let Some(vmservice::pcie_device_kind::Kind::Virtio(virtio)) = kind.kind else {
            panic!("expected a virtio device");
        };
        let Some(vmservice::virtio_device::Kind::Blk(blk)) = virtio.kind else {
            panic!("expected a virtio-blk device");
        };
        assert!(blk.read_only);
        let Some(vmservice::disk_backend::Kind::File(file)) = blk.backend.unwrap().kind else {
            panic!("expected a file disk backend");
        };
        assert!(!file.direct);
    }

    #[test]
    fn processor_config_pins_the_gicv2m_spi_pool_on_aarch64() {
        let config = processor_config(4);
        assert_eq!(config.processor_count, 4);
        if !cfg!(target_arch = "aarch64") {
            assert!(config.arch_config.is_none());
            return;
        }
        let Some(vmservice::processor_config::Arch_config::Aarch64(aarch64)) = config.arch_config
        else {
            panic!("aarch64 guests must carry an aarch64 topology override");
        };
        let Some(vmservice::processor_aarch64config::Gic_msi_config::MsiV2m(v2m)) =
            aarch64.gic_msi_config
        else {
            panic!("aarch64 guests must use GICv2m");
        };
        assert_eq!(v2m.spi_count, Some(OPENVMM_GIC_V2M_SPI_COUNT));
    }

    #[test]
    fn console_shares_the_vsock_device_at_function_one() {
        let port = console_pcie_port("/run/kata/test/console.sock").unwrap();
        assert_eq!(port.name, "console");
        assert!(!port.hotplug);
        assert_eq!(
            port.devfn,
            Some(
                u32::from(OPENVMM_VSOCK_PCI_DEVICE) << 3 | u32::from(OPENVMM_CONSOLE_PCI_FUNCTION)
            )
        );
        let attachment = port.attached.as_ref().unwrap();
        let vmservice::pcie_attachment::Kind::Device(device) = attachment.kind.as_ref().unwrap()
        else {
            panic!("console port must contain a device");
        };
        let Some(vmservice::pcie_device_kind::Kind::Virtio(virtio)) = device.kind.as_ref() else {
            panic!("console port must contain a virtio device");
        };
        let Some(vmservice::virtio_device::Kind::Console(console)) = virtio.kind.as_ref() else {
            panic!("console port must contain a virtio-console");
        };
        let Some(vmservice::serial_backend::Kind::Relay(relay)) =
            console.backend.as_ref().unwrap().kind.as_ref()
        else {
            panic!("virtio-console must use a socket relay");
        };
        assert_eq!(relay.socket_path, "/run/kata/test/console.sock");
        assert!(!relay.connect);
    }

    #[test]
    fn pcie_root_complex_uses_size_only_mmio_windows() {
        let root = make_pcie_root_complex(Vec::new(), 127, None);
        assert_eq!(root.low_mmio_base, None);
        assert_eq!(root.low_mmio, 640 * 1024 * 1024);
        assert_eq!(root.high_mmio_base, None);
        assert_eq!(root.high_mmio, 4 << 40);
        assert!(!root.preserve_bars);
    }

    fn two_node_topology() -> GuestNumaTopology {
        let node = |host_node: u32, vcpus: std::ops::Range<u32>| numa::GuestNumaNode {
            host_nodes: vec![host_node],
            host_cpus: Vec::new(),
            memory_host_node: Some(host_node),
            vcpus: vcpus.collect(),
            memory_mb: 2048,
        };
        GuestNumaTopology {
            nodes: vec![node(0, 0..2), node(1, 2..4)],
            distances: vec![(0, 1, 21), (1, 0, 21)],
        }
    }

    fn two_node_placement() -> VfioNumaPlacement {
        let host_nodes = HashMap::from([
            ("0000:01:00.0".to_string(), 0),
            ("0000:81:00.0".to_string(), 1),
            ("0000:82:00.0".to_string(), 1),
        ]);
        VfioNumaPlacement::new(Some(&two_node_topology()), &host_nodes)
    }

    #[test]
    fn vfio_devices_of_other_numa_nodes_get_their_own_root_complex() {
        let plan = plan_vfio_devices(
            vec![
                pending_vfio_device("0000:01:00.0", &["0000:01:00.0"]).unwrap(),
                pending_vfio_device("0000:81:00.0", &["0000:81:00.0"]).unwrap(),
                pending_vfio_device("0000:82:00.0", &["0000:82:00.0"]).unwrap(),
            ],
            &two_node_placement(),
        )
        .unwrap();

        // Node 0 stays on rc0; node 1's two devices take buses 120..=127.
        assert!(matches!(
            plan.assignments[0].location,
            VfioPcieLocation::Rc0 { index: 0 }
        ));
        assert_eq!(plan.assignments[1].pci_path.to_string(), "78/00/00");
        assert_eq!(plan.assignments[2].pci_path.to_string(), "78/01/00");
        assert_eq!(plan.assignments[2].port_name, "numa1vfio1");
        assert_eq!(plan.rc0_end_bus, 119);

        let (topology, gi_node_count) = make_pcie_topology(Vec::new(), &plan, Some(0)).unwrap();
        assert_eq!(gi_node_count, 0);
        let [rc0, rc1] = topology.root_complexes.as_slice() else {
            panic!("expected two root complexes");
        };
        assert_eq!(rc0.end_bus, 119);
        assert_eq!(rc0.node, Some(0));
        assert_eq!(rc0.root_ports.len(), 0);
        assert_eq!(rc1.name, "numarc1");
        assert_eq!((rc1.start_bus, rc1.end_bus), (120, 127));
        assert_eq!(rc1.node, Some(1));
        assert_eq!(rc1.low_mmio, 2 * OPENVMM_NUMA_RC_LOW_MMIO_PER_PORT);
        assert_eq!(rc1.root_ports.len(), 2);
        assert_eq!(rc1.root_ports[1].devfn, Some(1 << 3));
    }

    #[test]
    fn single_node_topologies_keep_the_rc0_layout() {
        let mut topology = two_node_topology();
        topology.nodes.truncate(1);
        let host_nodes = HashMap::from([("0000:81:00.0".to_string(), 1)]);
        let placement = VfioNumaPlacement::new(Some(&topology), &host_nodes);
        assert!(placement.guest_nodes.is_empty());

        let plan = plan_vfio_devices(
            vec![pending_vfio_device("0000:81:00.0", &["0000:81:00.0"]).unwrap()],
            &placement,
        )
        .unwrap();
        assert_eq!(plan.rc0_end_bus, 127);
        assert!(matches!(
            plan.assignments[0].location,
            VfioPcieLocation::Rc0 { .. }
        ));
    }

    #[test]
    fn numa_root_complexes_must_leave_buses_to_rc0() {
        let mut ports = BTreeMap::new();
        ports.insert(1, 40);
        assert_eq!(plan_numa_root_buses(&ports).unwrap().1, 79);
        ports.insert(2, 15);
        assert!(plan_numa_root_buses(&ports).is_err());
    }

    #[test]
    fn numa_config_binds_memory_and_vcpus_of_each_node() {
        let numa = make_numa_config(4096, 3, Some(&two_node_topology()));

        assert_eq!(numa.nodes.len(), 5);
        let memory = numa.nodes[1].memory.as_ref().unwrap();
        assert_eq!(memory.memory_mb, 2048);
        assert_eq!(memory.host_numa_node, Some(1));
        assert_eq!(numa.nodes[1].vps.as_ref().unwrap().vp_index, [2, 3]);
        // The Generic Initiator nodes follow the memory nodes.
        assert!(numa.nodes[2].memory.is_none());
        assert!(numa.nodes[2].vps.as_ref().unwrap().vp_index.is_empty());
        assert_eq!(numa.distances.len(), 2);
        assert_eq!(
            (
                numa.distances[0].src,
                numa.distances[0].dst,
                numa.distances[0].distance
            ),
            (0, 1, 21)
        );
    }

    #[test]
    fn coherent_gpu_gi_nodes_follow_the_memory_nodes() {
        let placement = VfioNumaPlacement::new(Some(&two_node_topology()), &HashMap::new());
        let plan = plan_vfio_devices_with(
            vec![pending_vfio_device("0000:01:00.0", &["0000:01:00.0"]).unwrap()],
            &placement,
            |_| {
                Ok(Some(CoherentBar {
                    index: 2,
                    hpa: 0x4400_0000_0000,
                    size: 0x2e_41f0_0000,
                }))
            },
        )
        .unwrap();
        assert!(matches!(
            plan.assignments[0].location,
            VfioPcieLocation::Dedicated { node: 2, .. }
        ));
    }

    #[test]
    fn root_ports_advertise_acs() {
        let port = make_pcie_port("hp0", PciSlot::new(8, 0).unwrap(), true, None);
        assert_eq!(port.acs_capabilities_supported, Some(0x5f));
    }

    #[test]
    fn coherent_gpus_shrink_the_rc0_vfio_pool() {
        let plan = plan_single_node_with(
            vec![pending_vfio_device("0000:02:00.0", &["0000:02:00.0"]).unwrap()],
            |_| {
                Ok(Some(CoherentBar {
                    index: 2,
                    hpa: 0x4400_0000_0000,
                    size: 0x2e_41f0_0000,
                }))
            },
        )
        .unwrap();
        assert_eq!(
            plan.rc0_port_count,
            OPENVMM_VFIO_COLDPLUG_PORT_COUNT_WITH_COHERENT_GPU
        );
        assert_eq!(
            plan_single_node(Vec::new()).unwrap().rc0_port_count,
            OPENVMM_VFIO_COLDPLUG_PORT_COUNT
        );
    }

    #[test]
    fn decodes_snp_host_data() {
        let config = ProtectionDeviceConfig::SevSnp(SevSnpConfig {
            is_snp: true,
            cbitpos: 0,
            phys_addr_reduction: 0,
            firmware: String::new(),
            host_data: Some(STANDARD.encode([0xab; 32])),
        });
        assert_eq!(snp_host_data(&config).unwrap(), Some([0xab; 32]));
    }

    #[test]
    fn rejects_invalid_snp_host_data_length() {
        for length in [0, 31, 33] {
            let config = ProtectionDeviceConfig::SevSnp(SevSnpConfig {
                is_snp: true,
                cbitpos: 0,
                phys_addr_reduction: 0,
                firmware: String::new(),
                host_data: Some(STANDARD.encode(vec![0xab; length])),
            });
            assert!(snp_host_data(&config).is_err());
        }
    }

    #[test]
    fn accepts_missing_snp_host_data() {
        let config = ProtectionDeviceConfig::SevSnp(SevSnpConfig {
            is_snp: true,
            cbitpos: 0,
            phys_addr_reduction: 0,
            firmware: String::new(),
            host_data: None,
        });
        assert_eq!(snp_host_data(&config).unwrap(), None);
    }
}
