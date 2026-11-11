// Copyright (c) 2026 Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

//! Device access control for cgroup v2.
//!
//! cgroup v2 has no devices controller, so writing rules to `devices.allow`
//! and `devices.deny` is not possible. Device access is instead enforced by a
//! `BPF_PROG_TYPE_CGROUP_DEVICE` program attached to the cgroup. This module
//! compiles a list of device cgroup rules into such a program and attaches it.
//!
//! The generated program follows cgroup v1 semantics: rules are evaluated in
//! order, and for every requested access type (mknod, read, write) the last
//! rule that matches the device and includes that access type decides. An
//! access is granted only if every requested access type is allowed. Accesses
//! that no rule matches are denied.

use crate::cgroups_rs::devices::{DevicePermissions, DeviceType};
use crate::cgroups_rs::DeviceResource;
use anyhow::{anyhow, Context, Result};
use std::convert::TryFrom;
use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

// Values from include/uapi/linux/bpf.h.
const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_PROG_ATTACH: libc::c_int = 8;
const BPF_PROG_DETACH: libc::c_int = 9;
const BPF_PROG_TYPE_CGROUP_DEVICE: u32 = 15;
const BPF_CGROUP_DEVICE: u32 = 6;
const BPF_F_ALLOW_MULTI: u32 = 2;

const BPF_DEVCG_ACC_MKNOD: i32 = 1;
const BPF_DEVCG_ACC_READ: i32 = 2;
const BPF_DEVCG_ACC_WRITE: i32 = 4;
const BPF_DEVCG_DEV_BLOCK: i32 = 1;
const BPF_DEVCG_DEV_CHAR: i32 = 2;

// Instruction encoding.
const BPF_LDX_MEM_W: u8 = 0x61;
const BPF_ALU32_AND_K: u8 = 0x54;
const BPF_ALU32_RSH_K: u8 = 0x74;
const BPF_ALU32_MOV_X: u8 = 0xbc;
const BPF_ALU64_MOV_K: u8 = 0xb7;
const BPF_JMP_JA: u8 = 0x05;
const BPF_JMP_JEQ_K: u8 = 0x15;
const BPF_JMP_JNE_K: u8 = 0x55;
const BPF_JMP_EXIT: u8 = 0x95;

const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;

const PROG_NAME: &[u8] = b"kata_devices";
const LICENSE: &[u8] = b"Apache-2.0\0";
const VERIFIER_LOG_SIZE: usize = 256 * 1024;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        // `dst_reg` and `src_reg` are C bitfields, whose layout depends on
        // the byte order.
        #[cfg(target_endian = "little")]
        let regs = (src << 4) | (dst & 0x0f);
        #[cfg(target_endian = "big")]
        let regs = (dst << 4) | (src & 0x0f);

        Self {
            code,
            regs,
            off,
            imm,
        }
    }

    #[cfg(test)]
    fn dst(&self) -> u8 {
        #[cfg(target_endian = "little")]
        return self.regs & 0x0f;
        #[cfg(target_endian = "big")]
        return self.regs >> 4;
    }

    #[cfg(test)]
    fn src(&self) -> u8 {
        #[cfg(target_endian = "little")]
        return self.regs >> 4;
        #[cfg(target_endian = "big")]
        return self.regs & 0x0f;
    }
}

/// A minimal assembler supporting forward jumps to labels.
#[derive(Default)]
struct Assembler {
    insns: Vec<BpfInsn>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize)>,
}

impl Assembler {
    fn new_label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    fn bind(&mut self, label: usize) {
        self.labels[label] = Some(self.insns.len());
    }

    fn is_referenced(&self, label: usize) -> bool {
        self.fixups.iter().any(|(_, l)| *l == label)
    }

    fn emit(&mut self, insn: BpfInsn) {
        self.insns.push(insn);
    }

    fn jump(&mut self, code: u8, dst: u8, imm: i32, label: usize) {
        self.fixups.push((self.insns.len(), label));
        self.emit(BpfInsn::new(code, dst, 0, 0, imm));
    }

    fn finish(mut self) -> Result<Vec<BpfInsn>> {
        for (pos, label) in self.fixups {
            let target = self.labels[label].ok_or_else(|| anyhow!("unbound BPF label"))?;
            let off = i16::try_from(target as i64 - pos as i64 - 1)
                .map_err(|_| anyhow!("device cgroup BPF program is too large"))?;
            self.insns[pos].off = off;
        }
        Ok(self.insns)
    }
}

fn device_number(n: i64, what: &str) -> Result<Option<i32>> {
    if n < 0 {
        return Ok(None);
    }
    i32::try_from(n)
        .map(Some)
        .map_err(|_| anyhow!("invalid device {} number {}", what, n))
}

/// Compile device cgroup rules into a `BPF_PROG_TYPE_CGROUP_DEVICE` program.
///
/// A negative major or minor number matches any device.
pub(crate) fn compile(rules: &[DeviceResource]) -> Result<Vec<BpfInsn>> {
    let mut asm = Assembler::default();
    let deny = asm.new_label();

    // struct bpf_cgroup_dev_ctx { u32 access_type; u32 major; u32 minor; },
    // where access_type is (BPF_DEVCG_ACC_* << 16) | BPF_DEVCG_DEV_*.
    asm.emit(BpfInsn::new(BPF_LDX_MEM_W, R2, R1, 0, 0));
    asm.emit(BpfInsn::new(BPF_ALU32_AND_K, R2, 0, 0, 0xffff));
    asm.emit(BpfInsn::new(BPF_LDX_MEM_W, R3, R1, 0, 0));
    asm.emit(BpfInsn::new(BPF_ALU32_RSH_K, R3, 0, 0, 16));
    asm.emit(BpfInsn::new(BPF_LDX_MEM_W, R4, R1, 4, 0));
    asm.emit(BpfInsn::new(BPF_LDX_MEM_W, R5, R1, 8, 0));

    let accesses = [
        (DevicePermissions::MkNod, BPF_DEVCG_ACC_MKNOD),
        (DevicePermissions::Read, BPF_DEVCG_ACC_READ),
        (DevicePermissions::Write, BPF_DEVCG_ACC_WRITE),
    ];

    for (perm, acc) in accesses {
        let next_access = asm.new_label();

        // Skip this access type if it was not requested.
        asm.emit(BpfInsn::new(BPF_ALU32_MOV_X, R1, R3, 0, 0));
        asm.emit(BpfInsn::new(BPF_ALU32_AND_K, R1, 0, 0, acc));
        asm.jump(BPF_JMP_JEQ_K, R1, 0, next_access);

        // The last matching rule wins, so evaluate the rules in reverse.
        let mut decided = false;
        for rule in rules.iter().rev().filter(|r| r.access.contains(&perm)) {
            let next_rule = asm.new_label();
            let mut conditional = false;

            let devtype = match rule.devtype {
                DeviceType::Block => Some(BPF_DEVCG_DEV_BLOCK),
                DeviceType::Char => Some(BPF_DEVCG_DEV_CHAR),
                DeviceType::All => None,
            };
            let checks = [
                (R2, devtype),
                (R4, device_number(rule.major, "major")?),
                (R5, device_number(rule.minor, "minor")?),
            ];
            for (reg, value) in checks {
                if let Some(value) = value {
                    asm.jump(BPF_JMP_JNE_K, reg, value, next_rule);
                    conditional = true;
                }
            }

            asm.jump(
                BPF_JMP_JA,
                0,
                0,
                if rule.allow { next_access } else { deny },
            );

            if !conditional {
                // This rule matches every device, so earlier rules are
                // unreachable, and the verifier rejects unreachable code.
                decided = true;
                break;
            }
            asm.bind(next_rule);
        }

        if !decided {
            asm.jump(BPF_JMP_JA, 0, 0, deny);
        }
        asm.bind(next_access);
    }

    asm.emit(BpfInsn::new(BPF_ALU64_MOV_K, R0, 0, 0, 1));
    asm.emit(BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));

    if asm.is_referenced(deny) {
        asm.bind(deny);
        asm.emit(BpfInsn::new(BPF_ALU64_MOV_K, R0, 0, 0, 0));
        asm.emit(BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));
    }

    asm.finish()
}

#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
#[derive(Default)]
struct ProgAttachAttr {
    target_fd: u32,
    attach_bpf_fd: u32,
    attach_type: u32,
    attach_flags: u32,
    replace_bpf_fd: u32,
}

fn bpf<T>(cmd: libc::c_int, attr: &T) -> io::Result<libc::c_long> {
    // SAFETY: attr points to a properly initialized bpf_attr variant, and
    // its size is passed so the kernel does not read past it.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *const T as *const c_void,
            std::mem::size_of::<T>() as libc::c_uint,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

fn load_program(insns: &[BpfInsn]) -> Result<OwnedFd> {
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_CGROUP_DEVICE,
        insn_cnt: u32::try_from(insns.len())?,
        insns: insns.as_ptr() as u64,
        license: LICENSE.as_ptr() as u64,
        ..Default::default()
    };
    attr.prog_name[..PROG_NAME.len()].copy_from_slice(PROG_NAME);

    let err = match bpf(BPF_PROG_LOAD, &attr) {
        // SAFETY: on success BPF_PROG_LOAD returns a new file descriptor that
        // nothing else owns.
        Ok(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) }),
        Err(err) => err,
    };

    // Retry with the verifier log enabled to report why it failed.
    let mut log = vec![0u8; VERIFIER_LOG_SIZE];
    attr.log_level = 1;
    attr.log_size = log.len() as u32;
    attr.log_buf = log.as_mut_ptr() as u64;
    if let Ok(fd) = bpf(BPF_PROG_LOAD, &attr) {
        // SAFETY: as above.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    }
    let len = log.iter().position(|b| *b == 0).unwrap_or(log.len());
    Err(anyhow!(err).context(format!(
        "load device cgroup BPF program, verifier log: {}",
        String::from_utf8_lossy(&log[..len]).trim()
    )))
}

fn prog_attach_attr(cgroup: &File, prog: &OwnedFd, flags: u32) -> ProgAttachAttr {
    ProgAttachAttr {
        target_fd: cgroup.as_raw_fd() as u32,
        attach_bpf_fd: prog.as_raw_fd() as u32,
        attach_type: BPF_CGROUP_DEVICE,
        attach_flags: flags,
        ..Default::default()
    }
}

/// Manages the device cgroup BPF program attached to a cgroup v2 directory.
#[derive(Debug)]
pub struct DeviceFilter {
    cgroup_path: PathBuf,
    state: Mutex<FilterState>,
}

#[derive(Debug, Default)]
struct FilterState {
    // `None` means all devices are allowed and no program is attached.
    rules: Option<Vec<DeviceResource>>,
    prog: Option<OwnedFd>,
}

impl DeviceFilter {
    pub fn new(cgroup_path: impl Into<PathBuf>) -> Self {
        Self {
            cgroup_path: cgroup_path.into(),
            state: Mutex::new(FilterState::default()),
        }
    }

    pub fn cgroup_path(&self) -> &Path {
        &self.cgroup_path
    }

    /// Replace the device rules. `None` allows access to all devices.
    pub fn set_rules(&self, rules: Option<Vec<DeviceResource>>) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.rules == rules && (rules.is_none() || state.prog.is_some()) {
            return Ok(());
        }
        self.replace_program(&mut state, rules)
    }

    /// Append device rules to the current ones, as writing them to
    /// `devices.allow` or `devices.deny` would with cgroup v1. Does nothing
    /// when all devices are already allowed.
    pub fn add_rules(&self, rules: &[DeviceResource]) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let new_rules = match state.rules.as_ref() {
            Some(current) if !rules.is_empty() => {
                let mut new_rules = current.clone();
                new_rules.extend_from_slice(rules);
                new_rules
            }
            _ => return Ok(()),
        };
        self.replace_program(&mut state, Some(new_rules))
    }

    fn replace_program(
        &self,
        state: &mut FilterState,
        rules: Option<Vec<DeviceResource>>,
    ) -> Result<()> {
        let cgroup = File::open(&self.cgroup_path)
            .with_context(|| format!("open cgroup {}", self.cgroup_path.display()))?;

        // Attach the new program before detaching the old one, so that the
        // cgroup is never left without a device filter.
        let new_prog = match rules.as_ref() {
            Some(rules) => {
                let prog = load_program(&compile(rules)?)?;
                bpf(
                    BPF_PROG_ATTACH,
                    &prog_attach_attr(&cgroup, &prog, BPF_F_ALLOW_MULTI),
                )
                .with_context(|| {
                    format!(
                        "attach device cgroup BPF program to {}",
                        self.cgroup_path.display()
                    )
                })?;
                Some(prog)
            }
            None => None,
        };

        let old_prog = std::mem::replace(&mut state.prog, new_prog);
        state.rules = rules;

        if let Some(old_prog) = old_prog {
            bpf(BPF_PROG_DETACH, &prog_attach_attr(&cgroup, &old_prog, 0)).with_context(|| {
                format!(
                    "detach device cgroup BPF program from {}",
                    self.cgroup_path.display()
                )
            })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_utils::skip_if_not_root;

    const WILDCARD: i64 = -1;

    fn rule(
        allow: bool,
        devtype: DeviceType,
        major: i64,
        minor: i64,
        access: &str,
    ) -> DeviceResource {
        DeviceResource {
            allow,
            devtype,
            major,
            minor,
            access: access
                .chars()
                .map(|c| match c {
                    'r' => DevicePermissions::Read,
                    'w' => DevicePermissions::Write,
                    'm' => DevicePermissions::MkNod,
                    _ => panic!("invalid access {}", c),
                })
                .collect(),
        }
    }

    fn deny_all() -> DeviceResource {
        rule(false, DeviceType::All, WILDCARD, WILDCARD, "rwm")
    }

    // Interpret the subset of eBPF emitted by compile().
    fn run(insns: &[BpfInsn], devtype: i32, access: i32, major: u32, minor: u32) -> u64 {
        let ctx = [((access as u32) << 16) | devtype as u32, major, minor];
        let mut regs = [0u64; 11];
        let mut pc = 0usize;
        loop {
            let insn = insns[pc];
            let (dst, src) = (insn.dst() as usize, insn.src() as usize);
            pc += 1;
            match insn.code {
                BPF_LDX_MEM_W => {
                    assert_eq!(src, 1);
                    regs[dst] = ctx[insn.off as usize / 4] as u64;
                }
                BPF_ALU32_AND_K => regs[dst] = (regs[dst] as u32 & insn.imm as u32) as u64,
                BPF_ALU32_RSH_K => regs[dst] = (regs[dst] as u32 >> insn.imm) as u64,
                BPF_ALU32_MOV_X => regs[dst] = regs[src] as u32 as u64,
                BPF_ALU64_MOV_K => regs[dst] = insn.imm as i64 as u64,
                BPF_JMP_JA => pc = (pc as i64 + insn.off as i64) as usize,
                BPF_JMP_JEQ_K => {
                    if regs[dst] == insn.imm as i64 as u64 {
                        pc = (pc as i64 + insn.off as i64) as usize;
                    }
                }
                BPF_JMP_JNE_K => {
                    if regs[dst] != insn.imm as i64 as u64 {
                        pc = (pc as i64 + insn.off as i64) as usize;
                    }
                }
                BPF_JMP_EXIT => return regs[0],
                code => panic!("unexpected opcode {:#x}", code),
            }
        }
    }

    const B: i32 = BPF_DEVCG_DEV_BLOCK;
    const C: i32 = BPF_DEVCG_DEV_CHAR;
    const M: i32 = BPF_DEVCG_ACC_MKNOD;
    const R: i32 = BPF_DEVCG_ACC_READ;
    const W: i32 = BPF_DEVCG_ACC_WRITE;

    #[test]
    fn test_compile_rule_semantics() {
        struct TestCase {
            rules: Vec<DeviceResource>,
            // (type, access, major, minor, allowed)
            checks: Vec<(i32, i32, u32, u32, bool)>,
        }

        let test_cases = [
            TestCase {
                rules: vec![],
                checks: vec![(C, R, 1, 3, false), (B, M, 1, 10, false)],
            },
            TestCase {
                rules: vec![deny_all()],
                checks: vec![(C, R | W, 1, 3, false), (B, R, 1, 10, false)],
            },
            TestCase {
                rules: vec![
                    deny_all(),
                    rule(true, DeviceType::Char, WILDCARD, WILDCARD, "m"),
                    rule(true, DeviceType::Block, WILDCARD, WILDCARD, "m"),
                    rule(true, DeviceType::Char, 1, 3, "rwm"),
                    rule(true, DeviceType::Char, 136, WILDCARD, "rwm"),
                ],
                checks: vec![
                    // mknod is allowed for every device, but not access.
                    (B, M, 1, 10, true),
                    (B, R, 1, 10, false),
                    (B, W, 254, 0, false),
                    (B, R | W, 254, 0, false),
                    (C, M, 4, 1, true),
                    (C, R, 4, 1, false),
                    // /dev/null
                    (C, R | W, 1, 3, true),
                    (C, M | R | W, 1, 3, true),
                    (B, R, 1, 3, false),
                    (C, R, 1, 4, false),
                    // /dev/pts/*
                    (C, R | W, 136, 0, true),
                    (C, R | W, 136, 42, true),
                ],
            },
            TestCase {
                // The last matching rule wins.
                rules: vec![
                    deny_all(),
                    rule(true, DeviceType::Block, 8, 0, "rw"),
                    rule(false, DeviceType::Block, 8, 0, "w"),
                ],
                checks: vec![
                    (B, R, 8, 0, true),
                    (B, W, 8, 0, false),
                    (B, R | W, 8, 0, false),
                    (B, R, 8, 1, false),
                ],
            },
            TestCase {
                rules: vec![
                    deny_all(),
                    rule(false, DeviceType::Block, 8, 0, "w"),
                    rule(true, DeviceType::Block, 8, 0, "rw"),
                ],
                checks: vec![(B, R | W, 8, 0, true)],
            },
            TestCase {
                // Every requested access type must be allowed, possibly by
                // different rules.
                rules: vec![
                    deny_all(),
                    rule(true, DeviceType::Char, 10, 200, "r"),
                    rule(true, DeviceType::Char, 10, 200, "w"),
                ],
                checks: vec![(C, R | W, 10, 200, true), (C, M, 10, 200, false)],
            },
            TestCase {
                // A type "a" rule matches block and char devices.
                rules: vec![deny_all(), rule(true, DeviceType::All, 1, WILDCARD, "r")],
                checks: vec![
                    (B, R, 1, 10, true),
                    (C, R, 1, 3, true),
                    (C, W, 1, 3, false),
                    (C, R, 2, 3, false),
                ],
            },
            TestCase {
                rules: vec![rule(true, DeviceType::All, WILDCARD, WILDCARD, "rwm")],
                checks: vec![(B, R | W | M, 1, 10, true), (C, R, 5, 1, true)],
            },
            TestCase {
                rules: vec![
                    rule(true, DeviceType::All, WILDCARD, WILDCARD, "rwm"),
                    rule(false, DeviceType::Block, 1, WILDCARD, "rw"),
                ],
                checks: vec![
                    (B, R, 1, 10, false),
                    (B, M, 1, 10, true),
                    (C, R, 1, 3, true),
                ],
            },
        ];

        for (i, tc) in test_cases.iter().enumerate() {
            let insns = compile(&tc.rules).unwrap();
            for (devtype, access, major, minor, allowed) in &tc.checks {
                assert_eq!(
                    run(&insns, *devtype, *access, *major, *minor),
                    *allowed as u64,
                    "test case {}: type {} access {} {}:{}",
                    i,
                    devtype,
                    access,
                    major,
                    minor
                );
            }
        }
    }

    #[test]
    fn test_compile_invalid_device_number() {
        let rules = [rule(true, DeviceType::Char, i64::from(u32::MAX), 0, "r")];
        assert!(compile(&rules).is_err());
    }

    #[test]
    fn test_compile_too_many_rules() {
        let rules: Vec<_> = (0..20000)
            .map(|i| rule(true, DeviceType::Char, i, 0, "rwm"))
            .collect();
        assert!(compile(&rules).is_err());
    }

    #[test]
    fn test_device_filter_attach() {
        skip_if_not_root!();
        if !crate::cgroups_rs::hierarchies::is_cgroup2_unified_mode() {
            println!("INFO: Skipping the test as cgroup v2 is not used");
            return;
        }

        let path = PathBuf::from(format!(
            "/sys/fs/cgroup/kata-agent-devices-bpf-test-{}",
            std::process::id()
        ));
        std::fs::create_dir(&path).unwrap();
        scopeguard::defer! {
            let _ = std::fs::remove_dir(&path);
        }

        let filter = DeviceFilter::new(&path);
        filter
            .set_rules(Some(vec![
                deny_all(),
                rule(true, DeviceType::Char, 1, 3, "rwm"),
            ]))
            .unwrap();

        // Read a device from a process in the cgroup.
        let can_read = |dev: &str| -> bool {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "echo $$ > {}/cgroup.procs && head -c 1 {} > /dev/null",
                    path.display(),
                    dev
                ))
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success()
        };
        assert!(can_read("/dev/null"));
        assert!(!can_read("/dev/zero"));

        filter
            .add_rules(&[rule(true, DeviceType::Char, 1, 5, "r")])
            .unwrap();
        assert!(can_read("/dev/zero"));

        filter
            .set_rules(Some(vec![
                deny_all(),
                rule(true, DeviceType::Char, 1, 3, "rwm"),
            ]))
            .unwrap();
        assert!(!can_read("/dev/zero"));

        filter.set_rules(None).unwrap();
        assert!(filter.state.lock().unwrap().prog.is_none());
        assert!(can_read("/dev/zero"));
    }
}
