// Copyright (c) 2026 Kata Containers community
//
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, Context, Result};
use ch_config::VmConfig;
use serde::{Deserialize, Serialize};

pub(super) const DISK_MAP_FILE: &str = "disk-map.json";
const DISK_MAP_VERSION: u32 = 1;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DiskMap {
    format_version: u32,
    disks: Vec<DiskAssociation>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn config() -> VmConfig {
        VmConfig {
            disks: Some(
                ["boot", "native-b", "native-a"]
                    .iter()
                    .map(|id| ch_config::DiskConfig {
                        id: Some((*id).into()),
                        path: Some(PathBuf::from(format!("/source/{id}"))),
                        readonly: *id == "native-b",
                        ..Default::default()
                    })
                    .collect(),
            ),
            ..Default::default()
        }
    }

    fn mapping() -> HashMap<String, String> {
        HashMap::from([
            ("kata-a".into(), "native-a".into()),
            ("kata-b".into(), "native-b".into()),
            ("removed-disk".into(), "removed-native".into()),
            ("network".into(), "native-net".into()),
        ])
    }

    fn paths() -> Vec<(String, PathBuf)> {
        vec![
            ("kata-a".into(), "/restore/a".into()),
            ("kata-b".into(), "/restore/b".into()),
        ]
    }

    #[test]
    fn disk_identity_survives_reordering_and_chained_checkpoints() {
        let directory = tempfile::tempdir().unwrap();
        let boot = Path::new("/source/boot");
        let mut config = config();
        let mut expected = serde_json::to_value(&config).unwrap();
        expected["disks"][1]["path"] = "/restore/b".into();
        expected["disks"][2]["path"] = "/restore/a".into();
        DiskMap::capture(&config, boot, &mapping())
            .unwrap()
            .write(directory.path())
            .unwrap();
        let loaded = DiskMap::load(directory.path()).unwrap();
        let restored_ids = loaded
            .rebind(&mut config, boot, &paths(), &HashMap::new())
            .unwrap();
        assert_eq!(restored_ids.len(), 2);
        assert_eq!(serde_json::to_value(&config).unwrap(), expected);

        let second = DiskMap::capture(&config, boot, &restored_ids).unwrap();
        config.disks.as_mut().unwrap().swap(1, 2);
        let new_paths = vec![
            ("kata-b".into(), PathBuf::from("/next/b")),
            ("kata-a".into(), PathBuf::from("/next/a")),
        ];
        let next_ids = second
            .rebind(&mut config, boot, &new_paths, &HashMap::new())
            .unwrap();
        assert_eq!(next_ids, restored_ids);
        assert_eq!(
            config.disks.as_ref().unwrap()[1].path.as_deref(),
            Some(Path::new("/next/a"))
        );
        assert_eq!(
            config.disks.as_ref().unwrap()[2].path.as_deref(),
            Some(Path::new("/next/b"))
        );
    }

    #[test]
    fn disk_map_rejects_mismatched_inventories_without_rewriting_disks() {
        let boot = Path::new("/source/boot");
        let valid =
            serde_json::to_value(DiskMap::capture(&config(), boot, &mapping()).unwrap()).unwrap();
        for case in 0..11 {
            let mut value = valid.clone();
            let mut config = config();
            let mut blocks = paths();
            let mut existing = HashMap::new();
            match case {
                0 => value["format_version"] = 2.into(),
                1 => {
                    value["disks"].as_array_mut().unwrap().pop();
                }
                2 => value["disks"][1]["kata_device_id"] = "kata-a".into(),
                3 => value["disks"][1]["clh_device_id"] = "native-a".into(),
                4 => value["disks"][0]["clh_device_id"] = "unknown".into(),
                5 => value["disks"][0]["kata_device_id"] = "".into(),
                6 => config.disks.as_mut().unwrap()[1].id = Some("native-a".into()),
                7 => blocks[0].0 = "unknown".into(),
                8 => blocks.push(blocks[0].clone()),
                9 => {
                    existing.insert("kata-a".into(), "unrelated".into());
                }
                _ => {
                    existing.insert("unrelated".into(), "native-b".into());
                }
            }
            let original = serde_json::to_value(&config).unwrap();
            let map: DiskMap = serde_json::from_value(value).unwrap();
            assert!(
                map.rebind(&mut config, boot, &blocks, &existing).is_err(),
                "case {}",
                case
            );
            assert_eq!(
                serde_json::to_value(&config).unwrap(),
                original,
                "case {}",
                case
            );
        }
    }

    #[test]
    fn capture_requires_complete_unambiguous_native_disk_ids() {
        let boot = Path::new("/source/boot");
        let mut ids = mapping();
        ids.remove("kata-a");
        assert!(DiskMap::capture(&config(), boot, &ids).is_err());
        ids.insert("kata-a".into(), "native-a".into());
        ids.insert("another-kata-a".into(), "native-a".into());
        assert!(DiskMap::capture(&config(), boot, &ids).is_err());
    }

    #[test]
    fn missing_disk_map_has_no_order_based_fallback() {
        let directory = tempfile::tempdir().unwrap();
        let error = DiskMap::load(directory.path()).unwrap_err();
        assert!(format!("{error:#}").contains("must be recreated"));
        fs::write(
            directory.path().join(DISK_MAP_FILE),
            b"{\"format_version\":1}",
        )
        .unwrap();
        assert!(DiskMap::load(directory.path()).is_err());
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DiskAssociation {
    kata_device_id: String,
    clh_device_id: String,
}

fn workload_disk_ids(config: &VmConfig, boot_image: &Path) -> Result<HashSet<String>> {
    let mut ids = HashSet::new();
    for disk in config.disks.as_deref().unwrap_or_default() {
        if disk.path.as_deref() == Some(boot_image) {
            continue;
        }
        let id = disk
            .id
            .as_ref()
            .filter(|id| !id.is_empty())
            .context("snapshot workload disk has no native CLH ID")?;
        if !ids.insert(id.clone()) {
            return Err(anyhow!("duplicate snapshot workload disk ID {id}"));
        }
    }
    Ok(ids)
}

impl DiskMap {
    pub(super) fn capture(
        config: &VmConfig,
        boot_image: &Path,
        device_ids: &HashMap<String, String>,
    ) -> Result<Self> {
        let native_ids = workload_disk_ids(config, boot_image)?;
        // The live map also contains other device types and detached devices.
        let mut disks = device_ids
            .iter()
            .filter(|(_, native)| native_ids.contains(*native))
            .map(|(kata, native)| DiskAssociation {
                kata_device_id: kata.clone(),
                clh_device_id: native.clone(),
            })
            .collect::<Vec<_>>();
        disks.sort_by(|a, b| a.kata_device_id.cmp(&b.kata_device_id));
        let map = Self {
            format_version: DISK_MAP_VERSION,
            disks,
        };
        map.validate(&native_ids)?;
        Ok(map)
    }

    fn validate(&self, native_ids: &HashSet<String>) -> Result<()> {
        if self.format_version != DISK_MAP_VERSION {
            return Err(anyhow!(
                "unsupported CLH disk map version {}",
                self.format_version
            ));
        }
        let mut kata_ids = HashSet::new();
        let mut mapped_native = HashSet::new();
        for disk in &self.disks {
            if disk.kata_device_id.is_empty()
                || disk.clh_device_id.is_empty()
                || !kata_ids.insert(&disk.kata_device_id)
                || !mapped_native.insert(disk.clh_device_id.clone())
            {
                return Err(anyhow!("invalid or duplicate CLH disk association"));
            }
        }
        if &mapped_native != native_ids {
            return Err(anyhow!(
                "CLH disk map does not match snapshot workload disks"
            ));
        }
        Ok(())
    }

    pub(super) fn write(&self, state_dir: &Path) -> Result<()> {
        let path = state_dir.join(DISK_MAP_FILE);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .with_context(|| format!("create CLH disk map {}", path.display()))?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.sync_all().context("sync CLH disk map")
    }

    pub(super) fn load(state_dir: &Path) -> Result<Self> {
        let path = state_dir.join(DISK_MAP_FILE);
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&path)
            .with_context(|| format!(
                "open CLH disk map {}; checkpoints without disk identity metadata must be recreated",
                path.display(),
            ))?;
        if !file.metadata()?.is_file() {
            return Err(anyhow!("CLH disk map is not a regular file"));
        }
        serde_json::from_reader(file).context("decode CLH disk map")
    }

    pub(super) fn rebind(
        &self,
        config: &mut VmConfig,
        boot_image: &Path,
        blocks: &[(String, PathBuf)],
        existing_ids: &HashMap<String, String>,
    ) -> Result<HashMap<String, String>> {
        self.validate(&workload_disk_ids(config, boot_image)?)?;
        let mut paths = HashMap::new();
        for (id, path) in blocks {
            if id.is_empty() || !path.is_absolute() || paths.insert(id.as_str(), path).is_some() {
                return Err(anyhow!("invalid or duplicate restored block device {id}"));
            }
        }
        if paths.len() != self.disks.len() {
            return Err(anyhow!(
                "restored block inventory does not match CLH disk map"
            ));
        }

        let mut restored_ids = HashMap::new();
        let mut native_paths = HashMap::new();
        for disk in &self.disks {
            let path = paths
                .get(disk.kata_device_id.as_str())
                .with_context(|| format!("restored block {} is missing", disk.kata_device_id))?;
            if existing_ids.contains_key(&disk.kata_device_id)
                || existing_ids.values().any(|id| id == &disk.clh_device_id)
            {
                return Err(anyhow!(
                    "restored block identity collides with an existing device"
                ));
            }
            native_paths.insert(disk.clh_device_id.as_str(), *path);
            restored_ids.insert(disk.kata_device_id.clone(), disk.clh_device_id.clone());
        }

        // All three inventories match before changing any snapshot disk paths.
        for disk in config.disks.as_deref_mut().unwrap_or_default() {
            if disk.path.as_deref() != Some(boot_image) {
                let id = disk
                    .id
                    .as_deref()
                    .context("snapshot workload disk has no native CLH ID")?;
                disk.path = Some(
                    native_paths
                        .get(id)
                        .context("snapshot workload disk has no restored backing")?
                        .to_path_buf(),
                );
            }
        }
        Ok(restored_ids)
    }
}
