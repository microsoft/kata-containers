// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! Guest-side publication for a stable, read-only view of verified generations.
//! The caller owns policy authorization and serializes against container removal.

#[cfg(all(feature = "devicemapper", feature = "agent-policy"))]
pub(super) mod lifecycle;

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};

use anyhow::{anyhow, ensure, Context, Result};

use crate::guest_files::random_mount_source;

const DATA: &str = "..data";
const GENERATIONS: &str = "..generations";

#[derive(Debug)]
pub(super) struct Publication {
    root: PathBuf,
    active: Generation,
    retired: Option<Generation>,
    links: BTreeSet<OsString>,
}

#[derive(Clone, Debug)]
pub(super) struct Generation {
    pub(super) name: OsString,
    pub(super) verity_device: String,
}

impl Publication {
    /// `root` is guest-owned and not yet visible to the workload. The initial
    /// image must already be mounted and validated under `..generations`.
    pub(super) fn new(root: PathBuf, initial: Generation) -> Result<Self> {
        let keys = generation_keys(&root, &initial.name)?;
        let mut publication = Self {
            root,
            active: initial.clone(),
            retired: None,
            links: BTreeSet::new(),
        };
        publication.publish(&initial.name, keys)?;
        Ok(publication)
    }

    /// Publish an already-mounted and validated replacement. A failed switch
    /// leaves the old generation active.
    pub(super) fn replace(&mut self, next: Generation) -> Result<()> {
        ensure!(
            self.retired.is_none(),
            "previous generation is still retiring"
        );
        ensure!(
            next.name != self.active.name && next.verity_device != self.active.verity_device,
            "replacement must use a different generation and device"
        );
        let keys = generation_keys(&self.root, &next.name)?;
        self.publish(&next.name, keys)?;
        self.retired = Some(std::mem::replace(&mut self.active, next));
        Ok(())
    }

    /// The caller must request removal separately. A detached mount or a
    /// missing device node alone isn't proof that the device can be unplugged.
    #[cfg(all(feature = "devicemapper", feature = "agent-policy"))]
    pub(super) fn poll_retirement(&mut self) -> Result<Option<Generation>> {
        self.poll_retirement_with(kata_types::dmverity::is_dmverity_device_released)
    }

    fn poll_retirement_with(
        &mut self,
        device_released: impl FnOnce(&str) -> Result<bool>,
    ) -> Result<Option<Generation>> {
        let Some(retired) = &self.retired else {
            return Ok(None);
        };
        if device_released(&retired.verity_device)? {
            return Ok(self.retired.take());
        }
        Ok(None)
    }

    fn publish(&mut self, generation: &OsStr, keys: BTreeSet<OsString>) -> Result<()> {
        let mut staged = scopeguard::guard(Vec::<PathBuf>::new(), |paths| {
            for path in paths {
                remove_link(&path);
            }
        });
        // New links are dangling until the switch; removed links become
        // dangling at the switch and are then pruned.
        for key in keys.difference(&self.links) {
            let path = self.root.join(key);
            symlink(Path::new(DATA).join(key), &path)
                .with_context(|| format!("publish volume entry {key:?}"))?;
            staged.push(path);
        }
        let next_link = random_mount_source(&self.root)?;
        symlink(Path::new(GENERATIONS).join(generation), &next_link)
            .context("stage volume generation link")?;
        staged.push(next_link.clone());
        fs::rename(next_link, self.root.join(DATA)).context("switch volume generation")?;
        scopeguard::ScopeGuard::into_inner(staged);

        let root = &self.root;
        self.links
            .retain(|key| keys.contains(key) || !remove_link(&root.join(key)));
        self.links.extend(keys);
        Ok(())
    }
}

fn generation_keys(root: &Path, generation: &OsStr) -> Result<BTreeSet<OsString>> {
    let mut components = Path::new(generation).components();
    ensure!(
        matches!(components.next(), Some(Component::Normal(name)) if name == generation)
            && components.next().is_none(),
        "invalid generation name"
    );
    fs::read_dir(root.join(GENERATIONS).join(generation))
        .context("read verified volume generation")?
        .map(|entry| {
            let name = entry?.file_name();
            if name.as_encoded_bytes().starts_with(b"..") {
                return Err(anyhow!("reserved volume entry {name:?}"));
            }
            Ok(name)
        })
        .collect()
}

fn remove_link(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Err(err) => {
            warn!(slog_scope::logger(), "failed to remove volume publication link";
                "path" => ?path, "error" => %err);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::tempdir;

    fn generation(root: &Path, name: &str, files: &[(&str, &str)]) -> Generation {
        let dir = root.join(GENERATIONS).join(name);
        fs::create_dir_all(&dir).unwrap();
        for (key, content) in files {
            fs::write(dir.join(key), content).unwrap();
        }
        Generation {
            name: name.into(),
            verity_device: format!("/dev/mapper/{name}"),
        }
    }

    #[test]
    fn switches_contents_and_waits_for_device_release() {
        let root = tempdir().unwrap();
        let root = root.path();
        let first = generation(root, "first", &[("key", "old"), ("removed", "old")]);
        let second = generation(root, "second", &[("key", "new"), ("added", "new")]);
        let mut publication = Publication::new(root.to_path_buf(), first.clone()).unwrap();
        let mut old = fs::File::open(root.join("key")).unwrap();

        publication.replace(second).unwrap();
        assert_eq!(fs::read_to_string(root.join("key")).unwrap(), "new");
        assert_eq!(fs::read_to_string(root.join("added")).unwrap(), "new");
        assert!(!root.join("removed").is_symlink());
        let mut contents = String::new();
        old.read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "old");

        assert!(publication
            .poll_retirement_with(|_| Ok(false))
            .unwrap()
            .is_none());
        assert!(publication
            .poll_retirement_with(|_| anyhow::bail!("device status unavailable"))
            .is_err());
        assert!(publication.replace(first.clone()).is_err());
        drop(old);
        assert_eq!(
            publication
                .poll_retirement_with(|device| Ok(device == first.verity_device))
                .unwrap()
                .unwrap()
                .name,
            first.name
        );
        publication.replace(first).unwrap();
    }

    #[test]
    fn failed_switch_rolls_back_new_links() {
        let root = tempdir().unwrap();
        let root = root.path();
        let first = generation(root, "first", &[("key", "old")]);
        let second = generation(
            root,
            "second",
            &[("key", "new"), ("added", "new"), ("conflict", "new")],
        );
        let mut publication = Publication::new(root.to_path_buf(), first).unwrap();
        fs::create_dir(root.join("conflict")).unwrap();
        assert!(publication.replace(second).is_err());
        assert!(!root.join("added").is_symlink());
        assert_eq!(fs::read_to_string(root.join("key")).unwrap(), "old");
        assert!(publication.retired.is_none());
    }
}
