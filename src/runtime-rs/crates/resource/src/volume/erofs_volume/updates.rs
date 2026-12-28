// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::{
    ffi::{OsStr, OsString},
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{ensure, Context, Result};
use hypervisor::device::device_manager::DeviceManager;
use tokio::{
    sync::{oneshot, Mutex, RwLock},
    task::JoinHandle,
    time::{interval, MissedTickBehavior},
};

use super::{build_image_for_payload, configmap_payload, remove_image, AttachedImage};

const POLL_INTERVAL: Duration = Duration::from_secs(2);

pub(super) struct ConfigMapUpdates {
    source: PathBuf,
    cid: String,
    destination: String,
    image_path: PathBuf,
    generations: Arc<Mutex<Generations>>,
    watcher: Mutex<Watcher>,
}

#[derive(Default)]
struct Watcher {
    stopped: bool,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

struct Generation {
    revision: u64,
    payload: OsString,
    image: AttachedImage,
    detached: bool,
}

struct Generations {
    active: Option<Generation>,
    retired: Option<Generation>,
    pending: Option<Generation>,
}

impl ConfigMapUpdates {
    pub(super) fn new(
        source: PathBuf,
        cid: String,
        destination: &str,
        payload: OsString,
        initial: &AttachedImage,
    ) -> Self {
        Self {
            source,
            cid,
            destination: destination.to_owned(),
            image_path: initial.image_path.clone(),
            generations: Arc::new(Mutex::new(Generations {
                active: Some(Generation {
                    revision: 1,
                    payload,
                    image: initial.clone(),
                    detached: false,
                }),
                retired: None,
                pending: None,
            })),
            watcher: Mutex::default(),
        }
    }

    pub(super) async fn start(&self, d: Arc<RwLock<DeviceManager>>, agent: Arc<dyn agent::Agent>) {
        let mut watcher = self.watcher.lock().await;
        if watcher.stopped || watcher.task.is_some() {
            return;
        }
        let (stop, mut stopped) = oneshot::channel();
        let source = self.source.clone();
        let image_path = self.image_path.clone();
        let cid = self.cid.clone();
        let destination = self.destination.clone();
        let generations = self.generations.clone();
        watcher.stop = Some(stop);
        watcher.task = Some(tokio::spawn(async move {
            let mut ticker = interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stopped => break,
                    _ = ticker.tick() => {}
                }
                // Stop between ticks, never while attaching a device or
                // while a replacement RPC might still publish it.
                if let Err(error) = generations
                    .lock()
                    .await
                    .tick(&source, &image_path, &cid, &destination, &d, agent.as_ref())
                    .await
                {
                    warn!(sl!(), "watchable ConfigMap update failed";
                        "container" => &cid, "mount" => &destination, "error" => format!("{error:#}"));
                }
            }
        }));
    }

    pub(super) async fn stop(&self) {
        let mut watcher = self.watcher.lock().await;
        watcher.stopped = true;
        if let Some(stop) = watcher.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = &mut watcher.task {
            if let Err(error) = task.await {
                warn!(sl!(), "watchable ConfigMap task failed"; "error" => %error);
            }
            watcher.task = None;
        }
    }

    pub(super) async fn cleanup(&self, d: &RwLock<DeviceManager>) -> Result<()> {
        self.stop().await;
        let mut generations = self.generations.lock().await;
        detach(d, &mut generations.retired).await?;
        detach(d, &mut generations.active).await?;
        // An unacknowledged candidate may still have a deferred mapping
        // even after RemoveContainer succeeds. Leave it attached until VM exit.
        Ok(())
    }

    pub(super) async fn cleanup_after_vm_exit(&self) -> Result<()> {
        self.stop().await;
        let generations = self.generations.lock().await;
        for generation in [
            &generations.pending,
            &generations.retired,
            &generations.active,
        ]
        .iter()
        .copied()
        .flatten()
        {
            remove_generation_image(&generation.image.image_path)?;
        }
        Ok(())
    }
}

impl Generations {
    async fn tick(
        &mut self,
        source: &Path,
        image_path: &Path,
        cid: &str,
        destination: &str,
        d: &RwLock<DeviceManager>,
        agent: &dyn agent::Agent,
    ) -> Result<()> {
        let active = self
            .active
            .as_ref()
            .context("ConfigMap has no active generation")?;
        let request = agent::UpdateWatchableVolumeRequest {
            container_id: cid.to_owned(),
            mount_path: destination.to_owned(),
            ..Default::default()
        };

        if self.retired.is_some() {
            let status = agent.update_watchable_volume(request).await?;
            if self.retirement_acknowledged(&status)? {
                detach(d, &mut self.retired).await?;
            }
            return Ok(());
        }

        if self.pending.is_none() {
            let payload = configmap_payload(source)?;
            if payload == active.payload {
                return Ok(());
            }
            let revision = active
                .revision
                .checked_add(1)
                .context("ConfigMap revision overflow")?;
            let image_path = image_path.with_extension(format!("rev-{revision}.erofs"));
            let image = build_replacement(source, &payload, &image_path, d).await?;
            self.pending = Some(Generation {
                revision,
                payload,
                image,
                detached: false,
            });
        }

        let request = self.replacement_request(request)?;
        let status = agent.update_watchable_volume(request).await?;
        self.acknowledge_replacement(&status)
    }

    fn replacement_request(
        &self,
        mut request: agent::UpdateWatchableVolumeRequest,
    ) -> Result<agent::UpdateWatchableVolumeRequest> {
        let pending = self
            .pending
            .as_ref()
            .context("ConfigMap has no pending generation")?;
        request.revision = pending.revision;
        request.replacement = Some(pending.image.storage.clone());
        Ok(request)
    }

    fn acknowledge_replacement(
        &mut self,
        status: &agent::UpdateWatchableVolumeResponse,
    ) -> Result<()> {
        let pending = self
            .pending
            .as_ref()
            .context("ConfigMap has no pending generation")?;
        check_status(status, pending.revision)?;
        self.retired = self.active.take();
        self.active = self.pending.take();
        Ok(())
    }

    fn retirement_acknowledged(
        &self,
        status: &agent::UpdateWatchableVolumeResponse,
    ) -> Result<bool> {
        let active = self
            .active
            .as_ref()
            .context("ConfigMap has no active generation")?;
        let retired = self
            .retired
            .as_ref()
            .context("ConfigMap has no retired generation")?;
        check_status(status, active.revision)?;
        Ok(status.released_through >= retired.revision)
    }
}

fn check_status(status: &agent::UpdateWatchableVolumeResponse, expected: u64) -> Result<()> {
    ensure!(
        status.active_revision == expected && status.released_through < expected,
        "unexpected ConfigMap acknowledgment: active {}, released through {}, expected active {expected}",
        status.active_revision, status.released_through
    );
    Ok(())
}

async fn build_replacement(
    source: &Path,
    payload: &OsStr,
    path: &Path,
    d: &RwLock<DeviceManager>,
) -> Result<AttachedImage> {
    let result = match build_image_for_payload(source, Some(payload), path).await {
        Ok(verity) => AttachedImage::attach(d, path, &verity).await,
        Err(error) => Err(error),
    };
    if result.is_err() {
        remove_image(path);
    }
    result
}

async fn detach(d: &RwLock<DeviceManager>, generation: &mut Option<Generation>) -> Result<()> {
    if let Some(current) = generation {
        if !current.detached {
            d.write()
                .await
                .try_remove_device(&current.image.device_id)
                .await?;
            current.detached = true;
        }
        remove_generation_image(&current.image.image_path)?;
        *generation = None;
    }
    Ok(())
}

fn remove_generation_image(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).with_context(|| format!("remove {path:?}")),
    }
    if let Some(dir) = path.parent() {
        match fs::remove_dir(dir) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
                ) => {}
            Err(error) => return Err(error).with_context(|| format!("remove {dir:?}")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generation(revision: u64, image_path: PathBuf) -> Generation {
        Generation {
            revision,
            payload: format!("..{revision}").into(),
            image: AttachedImage {
                storage: agent::Storage {
                    source: format!("0:{revision}"),
                    ..Default::default()
                },
                device_id: format!("device-{revision}"),
                image_path,
            },
            detached: false,
        }
    }

    fn status(active_revision: u64, released_through: u64) -> agent::UpdateWatchableVolumeResponse {
        agent::UpdateWatchableVolumeResponse {
            active_revision,
            released_through,
        }
    }

    #[test]
    fn retries_the_candidate_and_waits_for_an_exact_release_acknowledgment() {
        let mut generations = Generations {
            active: Some(generation(1, "first.erofs".into())),
            retired: None,
            pending: Some(generation(2, "second.erofs".into())),
        };
        let sent = generations.replacement_request(Default::default()).unwrap();
        assert_eq!(sent.revision, 2);
        assert!(generations.acknowledge_replacement(&status(1, 0)).is_err());
        assert!(generations.retired.is_none());
        assert!(sent == generations.replacement_request(Default::default()).unwrap());

        generations.acknowledge_replacement(&status(2, 0)).unwrap();
        assert!(generations.pending.is_none());
        assert!(!generations.retirement_acknowledged(&status(2, 0)).unwrap());
        assert!(generations.retirement_acknowledged(&status(2, 2)).is_err());
        assert!(generations.retirement_acknowledged(&status(3, 1)).is_err());
        assert!(generations.retirement_acknowledged(&status(2, 1)).unwrap());
    }

    #[tokio::test]
    async fn vm_exit_cleanup_removes_an_unacknowledged_image() {
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("first.erofs");
        let second = dir.path().join("second.erofs");
        fs::write(&first, "").unwrap();
        fs::write(&second, "").unwrap();
        let initial = generation(1, first.clone());
        let updates = ConfigMapUpdates::new(
            dir.path().to_owned(),
            "cid".into(),
            "/config",
            initial.payload,
            &initial.image,
        );
        updates.generations.lock().await.pending = Some(generation(2, second.clone()));
        updates.cleanup_after_vm_exit().await.unwrap();
        assert!(!first.exists());
        assert!(!second.exists());
    }
}
