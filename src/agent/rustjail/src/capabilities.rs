// Copyright (c) 2019 Ant Financial
//
// SPDX-License-Identifier: Apache-2.0
//

// looks like we can use caps to manipulate capabilities
// conveniently, use caps to do it directly.. maybe

use crate::log_child;
use crate::sync::write_count;
use anyhow::{anyhow, Result};
use caps::{self, runtime, CapSet, Capability, CapsHashSet};
use oci::{Capability as LinuxCapability, LinuxCapabilities, Process};
use oci_spec::runtime as oci;
use std::collections::HashSet;
use std::os::unix::io::RawFd;
use std::str::FromStr;

fn allowed_container_capability(cap: &LinuxCapability) -> bool {
    matches!(
        cap,
        LinuxCapability::AuditWrite
            | LinuxCapability::Chown
            | LinuxCapability::DacOverride
            | LinuxCapability::Fowner
            | LinuxCapability::Fsetid
            | LinuxCapability::Kill
            | LinuxCapability::NetBindService
            | LinuxCapability::Setfcap
            | LinuxCapability::Setgid
            | LinuxCapability::Setpcap
            | LinuxCapability::Setuid
            | LinuxCapability::SysChroot
    )
}

pub fn harden_process(process: &mut Process) {
    fn filter(
        set: &Option<HashSet<LinuxCapability>>,
        removed: &mut HashSet<LinuxCapability>,
    ) -> Option<HashSet<LinuxCapability>> {
        let mut result = set.clone();
        if let Some(set) = &mut result {
            set.retain(|cap| {
                if allowed_container_capability(cap) {
                    true
                } else {
                    removed.insert(*cap);
                    false
                }
            });
        }
        result
    }

    let mut caps = process.capabilities().clone().unwrap_or_else(|| {
        let mut empty = LinuxCapabilities::default();
        empty.set_bounding(None);
        empty.set_effective(None);
        empty.set_permitted(None);
        empty.set_inheritable(None);
        empty.set_ambient(None);
        empty
    });
    let mut removed = HashSet::new();
    caps.set_bounding(filter(caps.bounding(), &mut removed));
    caps.set_effective(filter(caps.effective(), &mut removed));
    caps.set_permitted(filter(caps.permitted(), &mut removed));
    caps.set_inheritable(filter(caps.inheritable(), &mut removed));
    caps.set_ambient(filter(caps.ambient(), &mut removed));
    if !removed.is_empty() {
        warn!(slog_scope::logger(), "removing disallowed container capabilities";
            "capabilities" => format!("{removed:?}"));
    }
    process.set_capabilities(Some(caps));
}

fn to_capshashset(cfd_log: RawFd, capabilities: &Option<HashSet<LinuxCapability>>) -> CapsHashSet {
    let mut r = CapsHashSet::new();
    let binding: HashSet<LinuxCapability> = HashSet::new();
    let caps = capabilities.as_ref().unwrap_or(&binding);
    for cap in caps.iter() {
        match Capability::from_str(&format!("CAP_{cap}")) {
            Err(_) => {
                log_child!(cfd_log, "{} is not a cap", &cap.to_string());
                continue;
            }
            Ok(c) => r.insert(c),
        };
    }

    r
}

pub fn get_all_caps() -> Result<CapsHashSet> {
    // This runs after joining the container mount namespace, so procfs may be
    // controlled by the workload. Query the kernel directly before installing
    // the workload seccomp filter, which may reject selected PR_CAPBSET_READ calls.
    let caps_set = runtime::thread_all_supported();
    if caps_set.is_empty() {
        return Err(anyhow!(
            "failed to enumerate supported capabilities with PR_CAPBSET_READ"
        ));
    }
    Ok(caps_set)
}

pub fn reset_effective() -> Result<()> {
    let all = get_all_caps()?;
    caps::set(None, CapSet::Effective, &all).map_err(|e| anyhow!(e.to_string()))?;
    Ok(())
}

pub fn restrict_bounding_set(cfd_log: RawFd, caps: &LinuxCapabilities) -> Result<()> {
    let all = get_all_caps()?;
    let allowed_bounding = to_capshashset(cfd_log, caps.bounding());

    for c in all.difference(&allowed_bounding) {
        caps::drop(None, CapSet::Bounding, *c).map_err(|e| anyhow!(e.to_string()))?;
    }

    // Verify the kernel's post-drop bounding set is no broader than the OCI allowlist.
    let remaining_bounding =
        caps::read(None, CapSet::Bounding).map_err(|e| anyhow!(e.to_string()))?;
    if !remaining_bounding.is_subset(&allowed_bounding) {
        return Err(anyhow!(
            "failed to remove disallowed capabilities from the bounding set"
        ));
    }

    Ok(())
}

pub fn drop_privileges(cfd_log: RawFd, caps: &LinuxCapabilities) -> Result<()> {
    caps::set(
        None,
        CapSet::Effective,
        &to_capshashset(cfd_log, caps.effective()),
    )
    .map_err(|e| anyhow!(e.to_string()))?;
    caps::set(
        None,
        CapSet::Permitted,
        &to_capshashset(cfd_log, caps.permitted()),
    )
    .map_err(|e| anyhow!(e.to_string()))?;
    caps::set(
        None,
        CapSet::Inheritable,
        &to_capshashset(cfd_log, caps.inheritable()),
    )
    .map_err(|e| anyhow!(e.to_string()))?;

    caps::set(
        None,
        CapSet::Ambient,
        &to_capshashset(cfd_log, caps.ambient()),
    )
    .map_err(|e| anyhow!("failed to set ambient capability: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hardening_filters_every_capability_set() {
        let requested = HashSet::from([
            LinuxCapability::Chown,
            LinuxCapability::NetBindService,
            LinuxCapability::Mknod,
            LinuxCapability::SysAdmin,
            LinuxCapability::SysRawio,
            LinuxCapability::DacReadSearch,
        ]);
        let mut caps = LinuxCapabilities::default();
        caps.set_bounding(Some(requested.clone()));
        caps.set_effective(Some(requested.clone()));
        caps.set_permitted(Some(requested.clone()));
        caps.set_inheritable(Some(requested.clone()));
        caps.set_ambient(Some(requested));
        let mut process = Process::default();
        process.set_capabilities(Some(caps));

        harden_process(&mut process);

        let caps = process.capabilities().as_ref().unwrap();
        let expected = HashSet::from([LinuxCapability::Chown, LinuxCapability::NetBindService]);
        for set in [
            caps.bounding(),
            caps.effective(),
            caps.permitted(),
            caps.inheritable(),
            caps.ambient(),
        ] {
            assert_eq!(set.as_ref().unwrap(), &expected);
        }
    }

    #[test]
    fn hardening_missing_capabilities_does_not_inherit_agent_privileges() {
        let mut process = Process::default();
        process.set_capabilities(None);
        harden_process(&mut process);
        let caps = process.capabilities().as_ref().unwrap();
        assert!(caps.bounding().as_ref().is_none_or(HashSet::is_empty));
        assert!(caps.permitted().as_ref().is_none_or(HashSet::is_empty));
    }
}
