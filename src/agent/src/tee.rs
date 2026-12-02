// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::fs;
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context, Result};
use kata_types::initdata::{verify_launch_field, ProtectedPlatform};
use slog::Logger;

/// Present on every SEV-SNP guest, even if the sev-guest driver didn't load.
const SNP_PLATFORM_DEVICE: &str = "/sys/bus/platform/devices/sev-guest";

const TSM_REPORT_DIR: &str = "/sys/kernel/config/tsm/report";
const TSM_REPORT_ENTRY: &str = "kata-agent-initdata";

/// `HOST_DATA` in the SEV-SNP `ATTESTATION_REPORT` structure (AMD SEV-SNP firmware ABI
/// specification).
const SNP_HOST_DATA: Range<usize> = 0xC0..0xE0;

const CPUINFO: &str = "/proc/cpuinfo";

const TDX_MRCONFIGID: &str = "/sys/class/misc/tdx_guest/measurements/mrconfigid";

/// Checks the launch field on SEV-SNP and TDX guests. Other guests pass.
pub fn verify_initdata_digest(logger: &Logger, digest: Option<&[u8]>) -> Result<()> {
    let platform = detect()?;
    if matches!(platform, ProtectedPlatform::NoProtection) {
        return Ok(());
    }

    verify_launch_field(platform, &read_launch_field(platform)?, digest)?;
    match digest {
        Some(_) => info!(logger, "{platform:?} launch field matches the initdata"),
        None => info!(
            logger,
            "{platform:?} launch field is unset, as expected without initdata"
        ),
    }
    Ok(())
}

fn detect() -> Result<ProtectedPlatform> {
    // Not `exists()`, which reads an I/O error as false and would skip the check.
    let snp = Path::new(SNP_PLATFORM_DEVICE)
        .try_exists()
        .with_context(|| format!("check {SNP_PLATFORM_DEVICE}"))?;
    if snp {
        return Ok(ProtectedPlatform::Snp);
    }

    let cpuinfo = fs::read_to_string(CPUINFO).context("read /proc/cpuinfo")?;
    Ok(if is_tdx_guest(&cpuinfo) {
        ProtectedPlatform::Tdx
    } else {
        ProtectedPlatform::NoProtection
    })
}

fn read_launch_field(platform: ProtectedPlatform) -> Result<Vec<u8>> {
    match platform {
        ProtectedPlatform::Snp => {
            let report = TsmReport::create(Path::new(TSM_REPORT_DIR))?.read_snp_report()?;
            snp_host_data(&report)
        }
        ProtectedPlatform::Tdx => fs::read(TDX_MRCONFIGID).context("read TDX MRCONFIGID"),
        ProtectedPlatform::Cca | ProtectedPlatform::Se | ProtectedPlatform::NoProtection => {
            bail!("reading the launch field isn't supported on {platform:?}")
        }
    }
}

/// Uses the `tdx_guest` CPU flag, which the host can't hide. The host can make the TDX guest
/// driver fail, so going by `/sys/class/misc/tdx_guest` would let it skip the check.
fn is_tdx_guest(cpuinfo: &str) -> bool {
    cpuinfo
        .lines()
        .find(|line| line.starts_with("flags"))
        .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "tdx_guest"))
}

fn snp_host_data(report: &[u8]) -> Result<Vec<u8>> {
    report
        .get(SNP_HOST_DATA)
        .map(<[u8]>::to_vec)
        .with_context(|| format!("SEV-SNP report is too short: {} bytes", report.len()))
}

#[derive(Debug)]
struct TsmReport(PathBuf);

impl TsmReport {
    fn create(report_dir: &Path) -> Result<Self> {
        let path = report_dir.join(TSM_REPORT_ENTRY);
        fs::create_dir(&path).with_context(|| {
            format!(
                "create {}: configfs-TSM is needed to read HOST_DATA",
                path.display()
            )
        })?;
        Ok(Self(path))
    }

    fn read_snp_report(&self) -> Result<Vec<u8>> {
        let provider =
            fs::read_to_string(self.0.join("provider")).context("read configfs-TSM provider")?;
        ensure!(
            provider.trim() == "sev_guest",
            "unexpected configfs-TSM provider {provider:?}"
        );

        // inblob becomes the report's REPORT_DATA field, which we don't use. sev-guest requires
        // exactly 64 bytes.
        fs::write(self.0.join("inblob"), [0u8; 64]).context("write configfs-TSM inblob")?;
        fs::read(self.0.join("outblob")).context("read configfs-TSM outblob")
    }
}

impl Drop for TsmReport {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snp_report(host_data: [u8; 32]) -> Vec<u8> {
        let mut report = vec![0xff; 0x4A0];
        report[0xC0..0xE0].copy_from_slice(&host_data);
        report
    }

    #[test]
    fn test_snp_host_data() {
        assert_eq!(snp_host_data(&snp_report([0xa5; 32])).unwrap(), [0xa5; 32]);
    }

    #[test]
    fn test_is_tdx_guest() {
        assert!(is_tdx_guest(
            "processor\t: 0\nflags\t\t: fpu tdx_guest tsc\n"
        ));
        assert!(!is_tdx_guest("processor\t: 0\nflags\t\t: fpu tsc\n"));
    }

    #[test]
    fn test_read_snp_report() {
        let entry = tempfile::tempdir().unwrap();
        fs::write(entry.path().join("provider"), "sev_guest\n").unwrap();
        fs::write(entry.path().join("outblob"), snp_report([0xa5; 32])).unwrap();

        let report = TsmReport(entry.path().to_path_buf())
            .read_snp_report()
            .unwrap();
        assert_eq!(report, snp_report([0xa5; 32]));
    }
}
