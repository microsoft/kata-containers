// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! Guest NUMA topology (`enable_numa`, `numa_mapping`).
//!
//! The rules follow the Go runtime: each guest NUMA node maps to a set of host
//! NUMA nodes, either from `numa_mapping` or one per host node. A topology
//! derived from the host is trimmed to the nodes that hold the sandbox's VFIO
//! devices when they have room for it. vCPUs are spread across the guest nodes
//! in proportion to their host CPUs, and memory in proportion to the vCPUs.
//!
//! Hypervisors that support it build their guest topology from
//! [`plan_guest_numa`] and report it through
//! `Hypervisor::guest_numa_topology`, so that vCPU placement and the containers'
//! `cpuset.mems` follow the same layout.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use kata_types::cpu::NumaNodeSet;

const SYSFS_NODE_DIR: &str = "/sys/devices/system/node";

/// The host NUMA topology.
pub trait HostNuma {
    /// The online host NUMA nodes.
    fn nodes(&self) -> Result<Vec<u32>>;
    /// The CPUs of a host NUMA node.
    fn cpus(&self, node: u32) -> Result<Vec<u32>>;
    /// The memory of a host NUMA node, in MiB.
    fn memory_mb(&self, node: u32) -> Result<u64>;
    /// The distances from a host NUMA node, indexed by host NUMA node.
    fn distances(&self, node: u32) -> Result<Vec<u32>>;
}

/// The host NUMA topology, as reported by sysfs.
pub struct SysfsHostNuma {
    root: PathBuf,
}

impl Default for SysfsHostNuma {
    fn default() -> Self {
        Self {
            root: PathBuf::from(SYSFS_NODE_DIR),
        }
    }
}

impl SysfsHostNuma {
    fn read(&self, path: impl AsRef<std::path::Path>) -> Result<String> {
        let path = self.root.join(path);
        fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))
    }

    fn read_list(&self, path: &str) -> Result<Vec<u32>> {
        let value = self.read(path)?;
        let set = NumaNodeSet::from_str(value.trim())
            .map_err(|e| anyhow!("invalid list {:?} in {}: {}", value.trim(), path, e))?;
        Ok(set.to_vec())
    }
}

impl HostNuma for SysfsHostNuma {
    fn nodes(&self) -> Result<Vec<u32>> {
        if !self.root.join("online").exists() {
            return Ok(Vec::new());
        }
        self.read_list("online")
    }

    fn cpus(&self, node: u32) -> Result<Vec<u32>> {
        self.read_list(&format!("node{node}/cpulist"))
    }

    fn memory_mb(&self, node: u32) -> Result<u64> {
        let meminfo = self.read(format!("node{node}/meminfo"))?;
        meminfo
            .lines()
            .find_map(|line| {
                let (_, value) = line.split_once("MemTotal:")?;
                value.split_whitespace().next()?.parse::<u64>().ok()
            })
            .map(|kib| kib / 1024)
            .with_context(|| format!("no MemTotal in node{node}/meminfo"))
    }

    fn distances(&self, node: u32) -> Result<Vec<u32>> {
        self.read(format!("node{node}/distance"))?
            .split_whitespace()
            .map(|value| {
                value
                    .parse::<u32>()
                    .with_context(|| format!("invalid distance {value:?} for node {node}"))
            })
            .collect()
    }
}

/// What the guest NUMA topology is built for.
#[derive(Clone, Debug, Default)]
pub struct NumaRequest {
    /// `numa_mapping`: the host NUMA nodes of each guest NUMA node. When
    /// empty, each host NUMA node becomes a guest NUMA node.
    pub mapping: Vec<String>,
    /// The number of vCPUs.
    pub vcpus: u32,
    /// The guest memory, in MiB.
    pub memory_mb: u64,
    /// The host NUMA nodes of the devices assigned to the sandbox.
    pub device_host_nodes: Vec<u32>,
}

/// A guest NUMA node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestNumaNode {
    /// The host NUMA nodes backing this node.
    pub host_nodes: Vec<u32>,
    /// The CPUs of those host NUMA nodes.
    pub host_cpus: Vec<u32>,
    /// The host NUMA node this node's memory is bound to. Set when the node
    /// maps to exactly one host NUMA node and that node has memory.
    pub memory_host_node: Option<u32>,
    /// The vCPUs of this node.
    pub vcpus: Vec<u32>,
    /// The memory of this node, in MiB.
    pub memory_mb: u64,
}

/// The guest NUMA topology of a sandbox.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GuestNumaTopology {
    /// The guest NUMA nodes, in guest node order.
    pub nodes: Vec<GuestNumaNode>,
    /// The distances between guest NUMA nodes, as (source, destination,
    /// distance), copied from the host. The diagonal is left out.
    pub distances: Vec<(u32, u32, u32)>,
}

impl GuestNumaTopology {
    /// The guest NUMA node backed by a host NUMA node.
    pub fn guest_node(&self, host_node: u32) -> Option<u32> {
        self.nodes
            .iter()
            .position(|node| node.host_nodes.contains(&host_node))
            .map(|index| index as u32)
    }

    /// Translates a host `cpuset.mems` list into the guest NUMA nodes backed
    /// by those host nodes. Returns `None` when none of them is in the guest,
    /// so that the container is not restricted to a node it cannot use.
    pub fn guest_mems(&self, host_mems: &str) -> Option<String> {
        let host_mems = NumaNodeSet::from_str(host_mems).ok()?;
        let guest_nodes: BTreeSet<u32> = host_mems
            .iter()
            .filter_map(|host_node| self.guest_node(*host_node))
            .collect();
        if guest_nodes.is_empty() {
            return None;
        }
        Some(
            guest_nodes
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
    }
}

#[derive(Clone, Debug)]
struct Candidate {
    host_nodes: Vec<u32>,
    host_cpus: Vec<u32>,
}

impl Candidate {
    fn new(host_nodes: Vec<u32>, host: &dyn HostNuma) -> Result<Self> {
        let mut host_cpus = BTreeSet::new();
        for node in &host_nodes {
            host_cpus.extend(host.cpus(*node)?);
        }
        Ok(Self {
            host_nodes,
            host_cpus: host_cpus.into_iter().collect(),
        })
    }

    fn covers_any(&self, host_nodes: &BTreeSet<u32>) -> bool {
        self.host_nodes.iter().any(|node| host_nodes.contains(node))
    }
}

/// The CPUs and memory (MiB) of the distinct host NUMA nodes behind the
/// candidates. Host nodes that cannot be read are left out.
fn capacity(candidates: &[Candidate], host: &dyn HostNuma) -> (u64, u64) {
    let host_nodes: BTreeSet<u32> = candidates
        .iter()
        .flat_map(|candidate| candidate.host_nodes.iter().copied())
        .collect();
    host_nodes.iter().fold((0, 0), |(cpus, memory_mb), node| {
        match (host.cpus(*node), host.memory_mb(*node)) {
            (Ok(node_cpus), Ok(node_memory_mb)) => {
                (cpus + node_cpus.len() as u64, memory_mb + node_memory_mb)
            }
            _ => (cpus, memory_mb),
        }
    })
}

/// Trims a topology derived from the host to what the sandbox needs:
/// - with devices, the guest nodes holding them, when they have enough CPUs
///   and memory for the sandbox;
/// - without devices, the CPU-bearing guest nodes, collapsed to the first one
///   when the smallest of them could hold the sandbox.
fn right_size(
    candidates: Vec<Candidate>,
    request: &NumaRequest,
    host: &dyn HostNuma,
) -> Vec<Candidate> {
    if candidates.len() <= 1 {
        return candidates;
    }
    let fits = |(cpus, memory_mb): (u64, u64)| {
        cpus > 0 && cpus >= u64::from(request.vcpus) && memory_mb >= request.memory_mb
    };

    let device_nodes: BTreeSet<u32> = request.device_host_nodes.iter().copied().collect();
    if device_nodes.is_empty() {
        // CPU-less host nodes (GPU or CXL memory) cannot run vCPUs.
        let candidates: Vec<Candidate> = candidates
            .into_iter()
            .filter(|candidate| !candidate.host_cpus.is_empty())
            .collect();
        if candidates.len() <= 1 {
            return candidates;
        }
        let smallest = candidates
            .iter()
            .map(|candidate| capacity(std::slice::from_ref(candidate), host))
            .fold((u64::MAX, u64::MAX), |(cpus, memory_mb), (c, m)| {
                (cpus.min(c), memory_mb.min(m))
            });
        if fits(smallest) {
            return candidates.into_iter().take(1).collect();
        }
        return candidates;
    }

    let covered: Vec<Candidate> = candidates
        .iter()
        .filter(|candidate| candidate.covers_any(&device_nodes))
        .cloned()
        .collect();
    if covered.is_empty() {
        warn!(
            sl!(),
            "no guest NUMA node covers the device host NUMA nodes {:?}; keeping all of them",
            device_nodes
        );
        return candidates;
    }
    if fits(capacity(&covered, host)) {
        return covered;
    }
    info!(
        sl!(),
        "the NUMA nodes of the devices ({:?}) are too small for the sandbox; keeping all of them",
        device_nodes
    );
    candidates
}

/// Spreads `vcpus` across the candidates in proportion to their host CPUs.
/// Every node gets at least one vCPU, and the remainder goes to the nodes with
/// the most host CPUs.
fn distribute_vcpus(candidates: &[Candidate], vcpus: u32) -> Result<Vec<u32>> {
    let count = candidates.len();
    if vcpus < count as u32 {
        return Err(anyhow!(
            "{vcpus} vCPUs cannot cover {count} guest NUMA nodes"
        ));
    }
    let weights: Vec<u64> = candidates
        .iter()
        .map(|candidate| candidate.host_cpus.len() as u64)
        .collect();
    if let Some(index) = weights.iter().position(|weight| *weight == 0) {
        return Err(anyhow!(
            "guest NUMA node {index} has no host CPUs for its vCPUs"
        ));
    }
    let total: u64 = weights.iter().sum();

    let mut per_node: Vec<u32> = weights
        .iter()
        .map(|weight| ((u64::from(vcpus) * weight / total) as u32).max(1))
        .collect();
    let mut remaining = weights.clone();
    while per_node.iter().sum::<u32>() < vcpus {
        let index = (0..count).max_by_key(|i| (remaining[*i], usize::MAX - i)).unwrap_or(0);
        per_node[index] += 1;
        remaining[index] = remaining[index].saturating_sub(1);
    }
    while per_node.iter().sum::<u32>() > vcpus {
        let index = (0..count)
            .max_by_key(|i| (per_node[*i], usize::MAX - i))
            .unwrap_or(0);
        if per_node[index] <= 1 {
            break;
        }
        per_node[index] -= 1;
    }
    Ok(per_node)
}

/// Splits `memory_mb` across the nodes: evenly, or in proportion to their
/// vCPUs. The remainder goes to the last node.
fn distribute_memory(memory_mb: u64, vcpus_per_node: &[u32], even: bool) -> Result<Vec<u64>> {
    let count = vcpus_per_node.len() as u64;
    let vcpus: u64 = vcpus_per_node.iter().map(|v| u64::from(*v)).sum();
    let mut per_node: Vec<u64> = vcpus_per_node
        .iter()
        .map(|node_vcpus| {
            if even || vcpus == 0 {
                memory_mb / count
            } else {
                memory_mb * u64::from(*node_vcpus) / vcpus
            }
        })
        .map(|node_memory_mb| node_memory_mb.max(1))
        .collect();
    let assigned: u64 = per_node.iter().sum();
    if assigned > memory_mb {
        return Err(anyhow!(
            "{memory_mb} MiB of memory cannot cover {count} guest NUMA nodes"
        ));
    }
    if let Some(last) = per_node.last_mut() {
        *last += memory_mb - assigned;
    }
    Ok(per_node)
}

/// Builds the guest NUMA topology of a sandbox. Returns `None` when there is
/// none to build: the host reports no NUMA nodes, or there are fewer vCPUs
/// than guest NUMA nodes and no devices to spread across them.
pub fn plan_guest_numa(
    request: &NumaRequest,
    host: &dyn HostNuma,
) -> Result<Option<GuestNumaTopology>> {
    let host_node_sets: Vec<Vec<u32>> = if request.mapping.is_empty() {
        host.nodes()?.into_iter().map(|node| vec![node]).collect()
    } else {
        request
            .mapping
            .iter()
            .map(|entry| {
                let nodes = NumaNodeSet::from_str(entry)
                    .map_err(|e| anyhow!("invalid numa_mapping entry {entry:?}: {e}"))?;
                if nodes.is_empty() {
                    return Err(anyhow!("empty numa_mapping entry"));
                }
                Ok(nodes.to_vec())
            })
            .collect::<Result<_>>()?
    };
    let mut candidates = host_node_sets
        .into_iter()
        .map(|host_nodes| Candidate::new(host_nodes, host))
        .collect::<Result<Vec<_>>>()?;
    if request.mapping.is_empty() {
        candidates = right_size(candidates, request, host);
    }
    if candidates.is_empty() {
        return Ok(None);
    }

    let device_nodes: BTreeSet<u32> = request.device_host_nodes.iter().copied().collect();
    let device_guest_nodes = candidates
        .iter()
        .filter(|candidate| candidate.covers_any(&device_nodes))
        .count();
    let count = candidates.len() as u32;
    // With fewer vCPUs than nodes, the nodes still exist when devices sit on
    // several of them, so that each device keeps its NUMA proximity; all vCPUs
    // then go to the first node.
    let memory_only = count > 1 && request.vcpus < count && device_guest_nodes > 1;
    if request.vcpus < count && !memory_only {
        warn!(
            sl!(),
            "{} vCPUs cannot cover {} guest NUMA nodes; not building a NUMA topology",
            request.vcpus,
            count
        );
        return Ok(None);
    }

    let vcpus_per_node = if memory_only {
        let mut per_node = vec![0; candidates.len()];
        per_node[0] = request.vcpus;
        per_node
    } else {
        distribute_vcpus(&candidates, request.vcpus)?
    };
    let memory_per_node = distribute_memory(request.memory_mb, &vcpus_per_node, memory_only)?;

    let mut next_vcpu = 0;
    let nodes = candidates
        .iter()
        .zip(vcpus_per_node.iter().zip(&memory_per_node))
        .map(|(candidate, (node_vcpus, memory_mb))| {
            let vcpus = (next_vcpu..next_vcpu + node_vcpus).collect();
            next_vcpu += node_vcpus;
            let memory_host_node = match candidate.host_nodes.as_slice() {
                [node] if host.memory_mb(*node).unwrap_or(0) > 0 => Some(*node),
                _ => None,
            };
            GuestNumaNode {
                host_nodes: candidate.host_nodes.clone(),
                host_cpus: candidate.host_cpus.clone(),
                memory_host_node,
                vcpus,
                memory_mb: *memory_mb,
            }
        })
        .collect::<Vec<_>>();

    let mut distances = Vec::new();
    if nodes.len() > 1 {
        for (src, src_node) in nodes.iter().enumerate() {
            let Ok(row) = host.distances(src_node.host_nodes[0]) else {
                continue;
            };
            for (dst, dst_node) in nodes.iter().enumerate() {
                if src == dst {
                    continue;
                }
                if let Some(distance) = row.get(dst_node.host_nodes[0] as usize) {
                    distances.push((src as u32, dst as u32, *distance));
                }
            }
        }
    }

    Ok(Some(GuestNumaTopology { nodes, distances }))
}

/// The host CPUs each vCPU may run on: the CPUs of its guest node's host NUMA
/// nodes that are in `cpuset` (all of `cpuset` if there are none). With
/// `pin`, each vCPU gets a single CPU, round-robin within its node. An empty
/// `cpuset` stands for the CPUs of all guest nodes.
pub fn vcpu_affinities(
    topology: &GuestNumaTopology,
    cpuset: &[u32],
    pin: bool,
) -> Vec<(u32, Vec<u32>)> {
    let cpuset: BTreeSet<u32> = if cpuset.is_empty() {
        topology
            .nodes
            .iter()
            .flat_map(|node| node.host_cpus.iter().copied())
            .collect()
    } else {
        cpuset.iter().copied().collect()
    };
    if cpuset.is_empty() {
        return Vec::new();
    }

    let mut affinities = Vec::new();
    for node in &topology.nodes {
        let mut allowed: Vec<u32> = node
            .host_cpus
            .iter()
            .copied()
            .filter(|cpu| cpuset.contains(cpu))
            .collect();
        if allowed.is_empty() {
            allowed = cpuset.iter().copied().collect();
        }
        for (position, vcpu) in node.vcpus.iter().enumerate() {
            let cpus = if pin {
                vec![allowed[position % allowed.len()]]
            } else {
                allowed.clone()
            };
            affinities.push((*vcpu, cpus));
        }
    }
    affinities
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// Host nodes as (CPUs, memory in MiB), with a 10/21 distance matrix.
    struct FakeHost(HashMap<u32, (Vec<u32>, u64)>);

    impl FakeHost {
        fn new(nodes: &[(u32, std::ops::Range<u32>, u64)]) -> Self {
            Self(
                nodes
                    .iter()
                    .map(|(node, cpus, memory_mb)| (*node, (cpus.clone().collect(), *memory_mb)))
                    .collect(),
            )
        }

        /// Two sockets with 48 CPUs and 900 GiB each.
        fn two_sockets() -> Self {
            Self::new(&[(0, 0..48, 900 << 10), (1, 48..96, 900 << 10)])
        }

        fn node(&self, node: u32) -> Result<&(Vec<u32>, u64)> {
            self.0.get(&node).with_context(|| format!("no node {node}"))
        }
    }

    impl HostNuma for FakeHost {
        fn nodes(&self) -> Result<Vec<u32>> {
            let mut nodes: Vec<u32> = self.0.keys().copied().collect();
            nodes.sort();
            Ok(nodes)
        }

        fn cpus(&self, node: u32) -> Result<Vec<u32>> {
            Ok(self.node(node)?.0.clone())
        }

        fn memory_mb(&self, node: u32) -> Result<u64> {
            Ok(self.node(node)?.1)
        }

        fn distances(&self, node: u32) -> Result<Vec<u32>> {
            let count = self.0.keys().max().map_or(0, |max| max + 1);
            Ok((0..count).map(|n| if n == node { 10 } else { 21 }).collect())
        }
    }

    fn request(vcpus: u32, memory_mb: u64, device_host_nodes: &[u32]) -> NumaRequest {
        NumaRequest {
            vcpus,
            memory_mb,
            device_host_nodes: device_host_nodes.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn devices_on_both_sockets_give_two_guest_nodes() {
        let host = FakeHost::two_sockets();
        let topology = plan_guest_numa(&request(17, 65537, &[0, 1]), &host)
            .unwrap()
            .unwrap();

        assert_eq!(topology.nodes.len(), 2);
        assert_eq!(topology.nodes[0].host_nodes, [0]);
        assert_eq!(topology.nodes[1].host_nodes, [1]);
        assert_eq!(topology.nodes[0].memory_host_node, Some(0));
        assert_eq!(topology.nodes[1].memory_host_node, Some(1));
        // 17 vCPUs over two equal nodes: the remainder goes to the first.
        assert_eq!(topology.nodes[0].vcpus, (0..9).collect::<Vec<_>>());
        assert_eq!(topology.nodes[1].vcpus, (9..17).collect::<Vec<_>>());
        assert_eq!(topology.nodes[0].memory_mb, 65537 * 9 / 17);
        assert_eq!(
            topology.nodes[0].memory_mb + topology.nodes[1].memory_mb,
            65537
        );
        assert_eq!(topology.distances, [(0, 1, 21), (1, 0, 21)]);
    }

    #[test]
    fn devices_on_one_socket_keep_only_that_node() {
        let host = FakeHost::two_sockets();
        let topology = plan_guest_numa(&request(8, 4096, &[1]), &host)
            .unwrap()
            .unwrap();

        assert_eq!(topology.nodes.len(), 1);
        assert_eq!(topology.nodes[0].host_nodes, [1]);
        assert_eq!(topology.nodes[0].host_cpus, (48..96).collect::<Vec<_>>());
        assert_eq!(topology.nodes[0].vcpus, (0..8).collect::<Vec<_>>());
        assert_eq!(topology.nodes[0].memory_mb, 4096);
        assert!(topology.distances.is_empty());
    }

    #[test]
    fn devices_on_a_node_too_small_for_the_sandbox_keep_every_node() {
        let host = FakeHost::two_sockets();
        let topology = plan_guest_numa(&request(64, 4096, &[1]), &host)
            .unwrap()
            .unwrap();
        assert_eq!(topology.nodes.len(), 2);
    }

    #[test]
    fn without_devices_a_sandbox_that_fits_collapses_to_one_cpu_node() {
        // Node 2 is a CPU-less memory node (e.g. GPU memory on Grace).
        let host = FakeHost::new(&[(0, 0..4, 8192), (1, 4..8, 8192), (2, 0..0, 8192)]);
        let topology = plan_guest_numa(&request(2, 2048, &[]), &host)
            .unwrap()
            .unwrap();
        assert_eq!(topology.nodes.len(), 1);
        assert_eq!(topology.nodes[0].host_nodes, [0]);

        let topology = plan_guest_numa(&request(6, 2048, &[]), &host)
            .unwrap()
            .unwrap();
        assert_eq!(topology.nodes.len(), 2);
        assert_eq!(topology.nodes[1].host_nodes, [1]);
    }

    #[test]
    fn fewer_vcpus_than_device_nodes_give_memory_only_nodes() {
        let host = FakeHost::two_sockets();
        let topology = plan_guest_numa(&request(1, 4096, &[0, 1]), &host)
            .unwrap()
            .unwrap();
        assert_eq!(topology.nodes[0].vcpus, [0]);
        assert!(topology.nodes[1].vcpus.is_empty());
        assert_eq!(topology.nodes[0].memory_mb, 2048);
        assert_eq!(topology.nodes[1].memory_mb, 2048);
    }

    #[test]
    fn fewer_vcpus_than_nodes_without_devices_builds_nothing() {
        let host = FakeHost::two_sockets();
        let mut request = request(1, 4096, &[]);
        request.mapping = vec!["0".to_string(), "1".to_string()];
        assert_eq!(plan_guest_numa(&request, &host).unwrap(), None);
    }

    #[test]
    fn numa_mapping_is_used_as_is() {
        let host = FakeHost::new(&[
            (0, 0..2, 1024),
            (1, 2..4, 1024),
            (2, 4..6, 1024),
            (3, 6..8, 1024),
        ]);
        let mut request = request(4, 4096, &[0]);
        request.mapping = vec!["0-1".to_string(), "2,3".to_string()];
        let topology = plan_guest_numa(&request, &host).unwrap().unwrap();

        assert_eq!(topology.nodes.len(), 2);
        assert_eq!(topology.nodes[0].host_nodes, [0, 1]);
        assert_eq!(topology.nodes[1].host_cpus, (4..8).collect::<Vec<_>>());
        // A node spanning several host nodes is not bound to one of them.
        assert_eq!(topology.nodes[0].memory_host_node, None);
        assert_eq!(topology.nodes[0].vcpus, [0, 1]);

        request.mapping = vec!["x".to_string()];
        assert!(plan_guest_numa(&request, &host).is_err());
    }

    #[test]
    fn hosts_without_numa_build_nothing() {
        let host = FakeHost::new(&[]);
        assert_eq!(
            plan_guest_numa(&request(4, 4096, &[]), &host).unwrap(),
            None
        );
    }

    #[test]
    fn vcpus_follow_the_host_cpus_of_each_node() {
        let host = FakeHost::new(&[(0, 0..8, 1024), (1, 8..12, 1024)]);
        let mut request = request(6, 4096, &[0, 1]);
        request.mapping = vec!["0".to_string(), "1".to_string()];
        let topology = plan_guest_numa(&request, &host).unwrap().unwrap();
        assert_eq!(topology.nodes[0].vcpus, [0, 1, 2, 3]);
        assert_eq!(topology.nodes[1].vcpus, [4, 5]);
    }

    #[test]
    fn host_mems_are_translated_to_guest_nodes() {
        let host = FakeHost::two_sockets();
        let topology = plan_guest_numa(&request(8, 4096, &[1]), &host)
            .unwrap()
            .unwrap();
        assert_eq!(topology.guest_node(1), Some(0));
        assert_eq!(topology.guest_mems("1"), Some("0".to_string()));
        assert_eq!(topology.guest_mems("0-1"), Some("0".to_string()));
        assert_eq!(topology.guest_mems("0"), None);
    }

    fn two_node_topology() -> GuestNumaTopology {
        let host = FakeHost::new(&[(0, 0..4, 1024), (1, 4..8, 1024)]);
        plan_guest_numa(&request(4, 2048, &[0, 1]), &host)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn vcpus_get_the_cpuset_cpus_of_their_node() {
        let topology = two_node_topology();
        let affinities = vcpu_affinities(&topology, &[1, 2, 5, 6], false);
        assert_eq!(
            affinities,
            [
                (0, vec![1, 2]),
                (1, vec![1, 2]),
                (2, vec![5, 6]),
                (3, vec![5, 6]),
            ]
        );
    }

    #[test]
    fn pinned_vcpus_get_one_cpu_of_their_node() {
        let topology = two_node_topology();
        let affinities = vcpu_affinities(&topology, &[1, 2, 5, 6], true);
        assert_eq!(
            affinities,
            [(0, vec![1]), (1, vec![2]), (2, vec![5]), (3, vec![6])]
        );
    }

    #[test]
    fn vcpu_affinities_fall_back_to_the_whole_cpuset() {
        let topology = two_node_topology();
        // No CPU of node 1 is in the cpuset.
        let affinities = vcpu_affinities(&topology, &[1, 2], false);
        assert_eq!(affinities[2], (2, vec![1, 2]));
        // Without a cpuset, the CPUs of the node's host NUMA nodes.
        let affinities = vcpu_affinities(&topology, &[], false);
        assert_eq!(affinities[0], (0, vec![0, 1, 2, 3]));
        assert_eq!(affinities[3], (3, vec![4, 5, 6, 7]));
    }

    #[test]
    fn sysfs_host_numa_reads_the_node_directory() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("online"), "0-1\n").unwrap();
        for (node, cpus, kib, distance) in [(0, "0-3,8", 2097152, "10 21"), (1, "", 1024, "21 10")] {
            let node_dir = root.join(format!("node{node}"));
            fs::create_dir(&node_dir).unwrap();
            fs::write(node_dir.join("cpulist"), format!("{cpus}\n")).unwrap();
            fs::write(
                node_dir.join("meminfo"),
                format!("Node {node} MemTotal:       {kib} kB\nNode {node} MemFree: 1 kB\n"),
            )
            .unwrap();
            fs::write(node_dir.join("distance"), format!("{distance}\n")).unwrap();
        }
        let host = SysfsHostNuma {
            root: root.to_path_buf(),
        };

        assert_eq!(host.nodes().unwrap(), [0, 1]);
        assert_eq!(host.cpus(0).unwrap(), [0, 1, 2, 3, 8]);
        assert!(host.cpus(1).unwrap().is_empty());
        assert_eq!(host.memory_mb(0).unwrap(), 2048);
        assert_eq!(host.distances(1).unwrap(), [21, 10]);

        let empty = tempfile::tempdir().unwrap();
        let host = SysfsHostNuma {
            root: empty.path().to_path_buf(),
        };
        assert!(host.nodes().unwrap().is_empty());
    }
}
