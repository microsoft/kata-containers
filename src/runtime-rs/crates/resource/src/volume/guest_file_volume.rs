// Copyright (c) 2026 Microsoft Corporation
// Copyright (c) 2026 NVIDIA Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::path::Path;
use std::sync::Arc;

use agent::{Agent, SetSandboxHostsRequest};
use anyhow::{Context, Result};
use async_trait::async_trait;
use hypervisor::device::device_manager::DeviceManager;
use kata_sys_util::mount::{get_mount_path, get_mount_type};
use kata_types::annotations::cri_containerd::{
    SANDBOX_NAMESPACE_LABEL_KEY, SANDBOX_NAME_LABEL_KEY,
};
use oci_spec::runtime as oci;
use tokio::sync::RwLock;

use super::share_fs_volume::is_watchable_volume;
use super::Volume;

const ETC_HOSTS: &str = "/etc/hosts";

/// Asks the agent for an empty directory rather than an empty file.
const GUEST_DIRECTORY_OPTION: &str = "X-kata.guest-directory";

/// Destinations of the files the agent creates from the sandbox network
/// configuration: /etc/hosts from SetSandboxHostsRequest, and the others from
/// CreateSandboxRequest.
const NETWORK_CONFIG_FILES: &[&str] = &[ETC_HOSTS, "/etc/hostname", "/etc/resolv.conf"];

/// A bind mount whose source file or directory gets created by the agent,
/// instead of being copied from the host when there is no shared filesystem.
///
/// The mount reaches the agent without a source, so that the agent picks a
/// guest file for it. The host does not send any file contents, except for
/// the lines of the pod's hosts file.
pub(crate) struct GuestFileVolume {
    mount: oci::Mount,
}

impl GuestFileVolume {
    pub(crate) async fn new(
        m: &oci::Mount,
        spec: &oci::Spec,
        agent: Arc<dyn Agent>,
    ) -> Result<Self> {
        if m.destination() == Path::new(ETC_HOSTS) {
            let source = get_mount_path(m.source());
            let content = tokio::fs::read_to_string(&source)
                .await
                .with_context(|| format!("read hosts file {source}"))?;

            let annotation = |key| {
                spec.annotations()
                    .as_ref()
                    .and_then(|annotations| annotations.get(key))
                    .cloned()
                    .unwrap_or_default()
            };
            agent
                .set_sandbox_hosts(SetSandboxHostsRequest {
                    hosts: hosts_lines(&content),
                    sandbox_name: annotation(SANDBOX_NAME_LABEL_KEY),
                    sandbox_namespace: annotation(SANDBOX_NAMESPACE_LABEL_KEY),
                })
                .await
                .context("set sandbox hosts")?;
        }

        Ok(Self {
            mount: guest_file_mount(m),
        })
    }
}

/// The mount without a source, asking for a directory if the host source is
/// an empty directory.
fn guest_file_mount(m: &oci::Mount) -> oci::Mount {
    let mut mount = m.clone();
    mount.set_source(None);

    if is_empty_dir(&get_mount_path(m.source())) {
        let mut options = mount.options().clone().unwrap_or_default();
        options.push(GUEST_DIRECTORY_OPTION.to_string());
        mount.set_options(Some(options));
    }

    mount
}

#[async_trait]
impl Volume for GuestFileVolume {
    fn get_volume_mount(&self) -> Result<Vec<oci::Mount>> {
        Ok(vec![self.mount.clone()])
    }

    fn get_storage(&self) -> Result<Vec<agent::Storage>> {
        Ok(vec![])
    }

    fn get_device_id(&self) -> Result<Option<String>> {
        Ok(None)
    }

    async fn cleanup(&self, _device_manager: &RwLock<DeviceManager>) -> Result<()> {
        // The agent removes the guest files; there are no host resources.
        Ok(())
    }
}

/// Whether the agent can create the source of this mount by itself: a network
/// configuration file, an empty file, or an empty directory - such as the
/// volumes containerd creates for the VOLUME paths of an image.
pub(crate) fn is_guest_file_volume(m: &oci::Mount) -> bool {
    if get_mount_type(m) != "bind" {
        return false;
    }

    if NETWORK_CONFIG_FILES
        .iter()
        .any(|f| m.destination() == Path::new(f))
    {
        return true;
    }

    let source = get_mount_path(m.source());
    std::fs::metadata(&source).is_ok_and(|metadata| metadata.is_file() && metadata.len() == 0)
        || is_empty_dir(&source)
}

// Kubernetes content volumes always hold kubelet's ..data link, so are never
// empty; checked anyway, since they must reach the guest as EROFS images.
fn is_empty_dir(source: &str) -> bool {
    let path = Path::new(source);
    path.is_dir()
        && !is_watchable_volume(&path.to_path_buf())
        && std::fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_none())
}

fn hosts_lines(content: &str) -> Vec<String> {
    content.lines().map(String::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mount(destination: &str, typ: &str, source: &Path) -> oci::Mount {
        let mut m = oci::Mount::default();
        m.set_destination(PathBuf::from(destination));
        m.set_typ(Some(typ.to_string()));
        m.set_source(Some(source.to_path_buf()));
        m
    }

    #[test]
    fn test_is_guest_file_volume() {
        let dir = tempfile::tempdir().unwrap();
        let empty = dir.path().join("empty");
        let data = dir.path().join("data");
        std::fs::write(&empty, "").unwrap();
        std::fs::write(&data, "data").unwrap();

        for destination in NETWORK_CONFIG_FILES {
            assert!(is_guest_file_volume(&mount(destination, "bind", &data)));
        }
        assert!(is_guest_file_volume(&mount(
            "/dev/termination-log",
            "bind",
            &empty
        )));

        // Files and directories with contents still need to be copied.
        assert!(!is_guest_file_volume(&mount("/data", "bind", &data)));
        assert!(!is_guest_file_volume(&mount("/data", "bind", dir.path())));

        let empty_dir = dir.path().join("empty-dir");
        std::fs::create_dir(&empty_dir).unwrap();
        assert!(is_guest_file_volume(&mount("/data", "bind", &empty_dir)));
        assert!(!is_guest_file_volume(&mount(
            "/missing",
            "bind",
            &dir.path().join("missing")
        )));
        assert!(!is_guest_file_volume(&mount("/etc/hosts", "tmpfs", &data)));
    }

    #[test]
    fn test_guest_file_mount() {
        let dir = tempfile::tempdir().unwrap();
        let empty_file = dir.path().join("empty-file");
        let empty_dir = dir.path().join("empty-dir");
        std::fs::write(&empty_file, "").unwrap();
        std::fs::create_dir(&empty_dir).unwrap();

        let with_options = |mut m: oci::Mount| {
            m.set_options(Some(vec!["rbind".to_string(), "rw".to_string()]));
            m
        };

        let m = guest_file_mount(&with_options(mount("/data", "bind", &empty_dir)));
        assert_eq!(m.source(), &None);
        assert_eq!(
            m.options().as_ref().unwrap(),
            &vec!["rbind", "rw", GUEST_DIRECTORY_OPTION]
        );

        let m = guest_file_mount(&with_options(mount(
            "/dev/termination-log",
            "bind",
            &empty_file,
        )));
        assert_eq!(m.source(), &None);
        assert_eq!(m.options().as_ref().unwrap(), &vec!["rbind", "rw"]);
    }

    #[test]
    fn test_hosts_lines() {
        let content = "# Kubernetes-managed hosts file.\n\
                       127.0.0.1\tlocalhost\n\
                       10.244.0.5\tpod1\n\
                       \n\
                       # Entries added by HostAliases.\n\
                       1.2.3.4\tfoo\tbar\n";

        assert_eq!(
            hosts_lines(content),
            vec![
                "# Kubernetes-managed hosts file.",
                "127.0.0.1\tlocalhost",
                "10.244.0.5\tpod1",
                "",
                "# Entries added by HostAliases.",
                "1.2.3.4\tfoo\tbar",
            ]
        );
    }
}
