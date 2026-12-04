// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! Files that the guest creates for container bind mounts the host sends
//! without a source.
//!
//! Without a shared filesystem, the host used to send these files with
//! CopyFile, choosing their guest paths and contents. Instead, the host now
//! leaves the mount source empty and the agent picks the source:
//!
//! - /etc/hosts, /etc/hostname and /etc/resolv.conf use one file per sandbox,
//!   written from SetSandboxHostsRequest and CreateSandboxRequest.
//! - A mount with the X-kata.guest-directory option gets a new, empty
//!   directory, owned by the container. The directory gets the mode and
//!   ownership of the same path in the container image, if any, like the
//!   volumes containerd creates for the VOLUME paths of an image.
//! - Any other such mount gets a new, empty file, owned by the container.

use std::fs;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use oci_spec::runtime::Spec;
use safe_path::scoped_join;

use crate::network::KATA_GUEST_SANDBOX_DNS_FILE;

pub(crate) const KATA_GUEST_SANDBOX_DIR: &str = "/run/kata-containers/sandbox";
const HOSTS_FILE: &str = "hosts";
const HOSTNAME_FILE: &str = "hostname";
const EMPTY_FILES_DIR: &str = "empty-files";
const EMPTY_DIRS_DIR: &str = "empty-dirs";

/// Mount option asking for an empty directory rather than an empty file. Only
/// meaningful to the agent, which removes it.
const GUEST_DIRECTORY_OPTION: &str = "X-kata.guest-directory";

/// Used when the container image has nothing at the mount destination, as
/// containerd does for the volumes it creates.
const EMPTY_DIR_MODE: u32 = 0o755;

// Matches the mode kubelet gives the termination log, so that containers
// running as any user can write their termination message.
const EMPTY_FILE_MODE: u32 = 0o666;

const SANDBOX_FILE_MODE: u32 = 0o644;

/// Writes the sandbox hostname file, from the hostname in
/// CreateSandboxRequest.
pub fn setup_guest_hostname(hostname: &str) -> Result<()> {
    if hostname.is_empty() {
        return Ok(());
    }

    // Trailing newline, matching the file containerd writes on the host.
    write_sandbox_file(
        &Path::new(KATA_GUEST_SANDBOX_DIR).join(HOSTNAME_FILE),
        &format!("{hostname}\n"),
    )
}

/// Writes the sandbox hosts file, from the lines in SetSandboxHostsRequest.
pub fn setup_guest_hosts(hosts: &[String]) -> Result<()> {
    do_setup_guest_hosts(&Path::new(KATA_GUEST_SANDBOX_DIR).join(HOSTS_FILE), hosts)
}

fn do_setup_guest_hosts(path: &Path, hosts: &[String]) -> Result<()> {
    if hosts.is_empty() {
        bail!("no hosts file lines");
    }

    if hosts.iter().any(|line| line.contains(['\n', '\r'])) {
        bail!("hosts file lines cannot contain line breaks");
    }

    let mut content = hosts.join("\n");
    content.push('\n');

    write_sandbox_file(path, &content)
}

fn write_sandbox_file(path: &Path, content: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create {dir:?}"))?;
    }

    fs::write(path, content).with_context(|| format!("write {path:?}"))?;
    fs::set_permissions(path, fs::Permissions::from_mode(SANDBOX_FILE_MODE))
        .with_context(|| format!("set permissions of {path:?}"))
}

/// Points the bind mounts that have no source to files created by the guest.
///
/// `bundle_dir` is the directory of the container, where the new empty files
/// get created, and which gets removed together with the container.
pub fn setup_guest_file_mounts(bundle_dir: &Path, spec: &mut Spec) -> Result<()> {
    do_setup_guest_file_mounts(
        Path::new(KATA_GUEST_SANDBOX_DIR),
        Path::new(KATA_GUEST_SANDBOX_DNS_FILE),
        bundle_dir,
        spec,
    )
}

fn do_setup_guest_file_mounts(
    sandbox_dir: &Path,
    resolv_conf: &Path,
    bundle_dir: &Path,
    spec: &mut Spec,
) -> Result<()> {
    let rootfs = spec.root().as_ref().map(|root| root.path().clone());
    let Some(mounts) = spec.mounts_mut().as_mut() else {
        return Ok(());
    };

    for (index, m) in mounts.iter_mut().enumerate() {
        if m.typ().as_deref() != Some("bind") {
            continue;
        }

        if m.source()
            .as_ref()
            .is_some_and(|s| !s.as_os_str().is_empty())
        {
            continue;
        }

        let destination = m.destination().clone();

        let mut options = m.options().clone().unwrap_or_default();
        if options.iter().any(|o| o == GUEST_DIRECTORY_OPTION) {
            options.retain(|o| o != GUEST_DIRECTORY_OPTION);
            let image_dir = rootfs
                .as_deref()
                .and_then(|rootfs| scoped_join(rootfs, &destination).ok());
            let source = create_empty_dir(
                &bundle_dir.join(EMPTY_DIRS_DIR),
                index,
                image_dir.as_deref(),
            )
            .with_context(|| format!("create empty directory for {destination:?}"))?;
            m.set_options(Some(options));
            m.set_source(Some(source));
            continue;
        }

        let destination = destination.as_path();
        let sandbox_file = if destination == Path::new("/etc/hosts") {
            Some(sandbox_dir.join(HOSTS_FILE))
        } else if destination == Path::new("/etc/hostname") {
            Some(sandbox_dir.join(HOSTNAME_FILE))
        } else if destination == Path::new("/etc/resolv.conf") {
            Some(resolv_conf.to_path_buf())
        } else {
            None
        };

        let source = match sandbox_file {
            Some(file) => {
                if !file.is_file() {
                    return Err(anyhow!(
                        "the host did not provide the contents of {destination:?}"
                    ));
                }
                file
            }
            None => create_empty_file(&bundle_dir.join(EMPTY_FILES_DIR), index)
                .with_context(|| format!("create empty file for {destination:?}"))?,
        };

        m.set_source(Some(source));
    }

    Ok(())
}

/// `image_dir` is the mount destination in the container image, whose mode
/// and ownership the new directory gets if it is a directory.
fn create_empty_dir(dir: &Path, index: usize, image_dir: Option<&Path>) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;

    let path = dir.join(index.to_string());
    fs::create_dir(&path)?;

    match image_dir
        .and_then(|d| fs::symlink_metadata(d).ok())
        .filter(|metadata| metadata.is_dir())
    {
        Some(metadata) => {
            fs::set_permissions(&path, fs::Permissions::from_mode(metadata.mode() & 0o7777))?;
            chown(&path, Some(metadata.uid()), Some(metadata.gid()))?;
        }
        None => fs::set_permissions(&path, fs::Permissions::from_mode(EMPTY_DIR_MODE))?,
    }

    Ok(path)
}

fn create_empty_file(dir: &Path, index: usize) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;

    let path = dir.join(index.to_string());
    fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&path)?;

    // Explicitly, because the mode used when creating the file is subject to
    // the umask.
    fs::set_permissions(&path, fs::Permissions::from_mode(EMPTY_FILE_MODE))?;

    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci_spec::runtime::Mount;
    use tempfile::tempdir;

    fn mount(destination: &str, typ: &str, source: Option<&str>) -> Mount {
        let mut m = Mount::default();
        m.set_destination(PathBuf::from(destination));
        m.set_typ(Some(typ.to_string()));
        m.set_source(source.map(PathBuf::from));
        m
    }

    fn spec_with(mounts: Vec<Mount>) -> Spec {
        let mut spec = Spec::default();
        spec.set_mounts(Some(mounts));
        spec
    }

    fn sources(spec: &Spec) -> Vec<Option<PathBuf>> {
        spec.mounts()
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.source().clone())
            .collect()
    }

    #[test]
    fn test_setup_guest_hosts() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sandbox").join(HOSTS_FILE);

        let hosts = vec![
            "127.0.0.1\tlocalhost".to_string(),
            String::new(),
            "10.0.0.1\tpod1".to_string(),
        ];
        do_setup_guest_hosts(&path, &hosts).unwrap();

        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "127.0.0.1\tlocalhost\n\n10.0.0.1\tpod1\n"
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            SANDBOX_FILE_MODE
        );
    }

    #[test]
    fn test_setup_guest_hosts_rejects_bad_lines() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(HOSTS_FILE);

        assert!(do_setup_guest_hosts(&path, &[]).is_err());
        assert!(do_setup_guest_hosts(&path, &["1.2.3.4\ta\n5.6.7.8\tb".to_string()]).is_err());
        assert!(do_setup_guest_hosts(&path, &["1.2.3.4\ta\r".to_string()]).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn test_setup_guest_file_mounts_uses_sandbox_files() {
        let dir = tempdir().unwrap();
        let sandbox_dir = dir.path().join("sandbox");
        let resolv_conf = sandbox_dir.join("resolv.conf");
        let bundle_dir = dir.path().join("bundle");

        fs::create_dir_all(&sandbox_dir).unwrap();
        for name in [HOSTS_FILE, HOSTNAME_FILE, "resolv.conf"] {
            fs::write(sandbox_dir.join(name), "x\n").unwrap();
        }

        let mut spec = spec_with(vec![
            mount("/etc/hosts", "bind", None),
            mount("/etc/hostname", "bind", Some("")),
            mount("/etc/resolv.conf", "bind", None),
        ]);
        do_setup_guest_file_mounts(&sandbox_dir, &resolv_conf, &bundle_dir, &mut spec).unwrap();

        assert_eq!(
            sources(&spec),
            vec![
                Some(sandbox_dir.join(HOSTS_FILE)),
                Some(sandbox_dir.join(HOSTNAME_FILE)),
                Some(resolv_conf),
            ]
        );
        assert!(!bundle_dir.exists());
    }

    #[test]
    fn test_setup_guest_file_mounts_needs_sandbox_files() {
        let dir = tempdir().unwrap();
        let sandbox_dir = dir.path().join("sandbox");
        let resolv_conf = sandbox_dir.join("resolv.conf");
        let bundle_dir = dir.path().join("bundle");

        for destination in ["/etc/hosts", "/etc/hostname", "/etc/resolv.conf"] {
            let mut spec = spec_with(vec![mount(destination, "bind", None)]);
            assert!(
                do_setup_guest_file_mounts(&sandbox_dir, &resolv_conf, &bundle_dir, &mut spec)
                    .is_err(),
                "{} without a sandbox file",
                destination
            );
        }
    }

    #[test]
    fn test_setup_guest_file_mounts_creates_empty_files() {
        let dir = tempdir().unwrap();
        let sandbox_dir = dir.path().join("sandbox");
        let resolv_conf = sandbox_dir.join("resolv.conf");
        let bundle_dir = dir.path().join("bundle");
        let empty_dir = bundle_dir.join(EMPTY_FILES_DIR);

        let mut spec = spec_with(vec![
            mount("/proc", "proc", Some("proc")),
            mount("/dev/termination-log", "bind", None),
            mount("/data/empty", "bind", Some("")),
        ]);
        do_setup_guest_file_mounts(&sandbox_dir, &resolv_conf, &bundle_dir, &mut spec).unwrap();

        assert_eq!(
            sources(&spec),
            vec![
                Some(PathBuf::from("proc")),
                Some(empty_dir.join("1")),
                Some(empty_dir.join("2")),
            ]
        );
        for name in ["1", "2"] {
            let metadata = fs::metadata(empty_dir.join(name)).unwrap();
            assert!(metadata.is_file());
            assert_eq!(metadata.len(), 0);
            assert_eq!(metadata.permissions().mode() & 0o777, EMPTY_FILE_MODE);
        }
    }

    #[test]
    fn test_setup_guest_file_mounts_creates_empty_dirs() {
        let dir = tempdir().unwrap();
        let sandbox_dir = dir.path().join("sandbox");
        let resolv_conf = sandbox_dir.join("resolv.conf");
        let bundle_dir = dir.path().join("bundle");
        let empty_dirs = bundle_dir.join(EMPTY_DIRS_DIR);

        // The container image has a /data directory, but no /cache.
        let rootfs = dir.path().join("rootfs");
        fs::create_dir_all(rootfs.join("data")).unwrap();
        fs::set_permissions(rootfs.join("data"), fs::Permissions::from_mode(0o1770)).unwrap();

        let with_options = |mut m: Mount, options: &[&str]| {
            m.set_options(Some(options.iter().map(|o| o.to_string()).collect()));
            m
        };
        let mut spec = spec_with(vec![
            with_options(
                mount("/data", "bind", None),
                &["rbind", "rprivate", "rw", GUEST_DIRECTORY_OPTION],
            ),
            with_options(
                mount("/cache", "bind", None),
                &["rbind", GUEST_DIRECTORY_OPTION, "ro"],
            ),
        ]);
        let mut root = oci_spec::runtime::Root::default();
        root.set_path(rootfs.clone());
        spec.set_root(Some(root));

        do_setup_guest_file_mounts(&sandbox_dir, &resolv_conf, &bundle_dir, &mut spec).unwrap();

        assert_eq!(
            sources(&spec),
            vec![Some(empty_dirs.join("0")), Some(empty_dirs.join("1"))]
        );

        let options: Vec<Vec<String>> = spec
            .mounts()
            .as_ref()
            .unwrap()
            .iter()
            .map(|m| m.options().clone().unwrap())
            .collect();
        assert_eq!(
            options,
            vec![vec!["rbind", "rprivate", "rw"], vec!["rbind", "ro"]]
        );

        let metadata = fs::metadata(empty_dirs.join("0")).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o1770);
        assert_eq!(fs::read_dir(empty_dirs.join("0")).unwrap().count(), 0);

        let metadata = fs::metadata(empty_dirs.join("1")).unwrap();
        assert!(metadata.is_dir());
        assert_eq!(metadata.permissions().mode() & 0o7777, EMPTY_DIR_MODE);
    }

    #[test]
    fn test_setup_guest_file_mounts_keeps_host_sources() {
        let dir = tempdir().unwrap();
        let sandbox_dir = dir.path().join("sandbox");
        let resolv_conf = sandbox_dir.join("resolv.conf");
        let bundle_dir = dir.path().join("bundle");

        let shared = "/run/kata-containers/shared/containers/abc-resolv.conf";
        let mut spec = spec_with(vec![
            mount("/etc/resolv.conf", "bind", Some(shared)),
            mount("/dev/shm", "bind", Some("/run/kata-containers/sandbox/shm")),
        ]);
        let expected = sources(&spec);
        do_setup_guest_file_mounts(&sandbox_dir, &resolv_conf, &bundle_dir, &mut spec).unwrap();

        assert_eq!(sources(&spec), expected);
        assert!(!bundle_dir.exists());
    }
}
