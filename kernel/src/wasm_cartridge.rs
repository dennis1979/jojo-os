//! Zero-dependency, zero-allocation `no_std` WebAssembly 1.0 Digital Cartridge Loader.
//!
//! Enforces JoJo's pre-load & runtime security pipeline for Wasm OaaS slices / AI agents:
//! 1. Ed25519 Behavioral Attestation check BEFORE parsing a single Wasm opcode.
//! 2. Standard WebAssembly 1.0 binary section parser (`\0asm\x01\0\0\0`).
//! 3. Strict host-import allowlist: ONLY `("jojo", "syscall")` is permitted.
//! 4. Fuel-limited stack machine interpreter bridging `jojo.syscall(id)` directly into
//!    `KernelSandbox::evaluate()` (Taint Tracking + Visibility Gate).

use crate::crypto::ed25519_verify;
use crate::jojo_core::{Decision, KernelSandbox, Syscall, TaintState, VisibilityTier};
use crate::kprintln;

const MAX_STACK: usize = 64;
const MAX_LOCALS: usize = 16;
const MAX_FUEL: usize = 1024;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CartridgeError {
    InvalidSignature,
    InvalidMagicOrVersion,
    MalformedSection,
    ForbiddenImport,
    MissingRunExport,
    UnsupportedOpcode(u8),
    StackUnderflow,
    StackOverflow,
    OutOfFuel,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CartridgeResult {
    pub return_value: i32,
    pub steps_executed: usize,
    pub final_taint: TaintState,
}

pub struct SignedCartridge<'a> {
    pub id: &'static str,
    pub allow_network: bool,
    pub wasm_bytes: &'a [u8],
    pub auditor_pub: [u8; 32],
    pub signature: [u8; 64],
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Result<u8, CartridgeError> {
        if self.pos >= self.data.len() {
            return Err(CartridgeError::MalformedSection);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CartridgeError> {
        if self.pos + len > self.data.len() {
            return Err(CartridgeError::MalformedSection);
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    fn read_uleb32(&mut self) -> Result<u32, CartridgeError> {
        let mut result: u32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            result |= ((byte & 0x7f) as u32) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(CartridgeError::MalformedSection)
    }

    fn read_sleb32(&mut self) -> Result<i32, CartridgeError> {
        let mut result: i32 = 0;
        let mut shift: u32 = 0;
        for _ in 0..5 {
            let byte = self.read_u8()?;
            result |= ((byte & 0x7f) as i32) << shift;
            shift += 7;
            if (byte & 0x80) == 0 {
                if shift < 32 && (byte & 0x40) != 0 {
                    result |= !0i32 << shift;
                }
                return Ok(result);
            }
        }
        Err(CartridgeError::MalformedSection)
    }

    fn read_str(&mut self) -> Result<&'a str, CartridgeError> {
        let len = self.read_uleb32()? as usize;
        let raw = self.read_bytes(len)?;
        core::str::from_utf8(raw).map_err(|_| CartridgeError::MalformedSection)
    }
}

fn dispatch_jojo_syscall(sandbox: &mut KernelSandbox, sys_num: i32) -> i32 {
    let mapped = match sys_num {
        1 => Some(Syscall::VaultReadConfidential),
        2 => Some(Syscall::NetFetchUntrusted),
        3 => Some(Syscall::NetSendExternal),
        4 => Some(Syscall::VaultWriteReversible),
        5 => Some(Syscall::ButlerObserveScreen {
            target_visibility: VisibilityTier::Blind,
            user_invoked: true,
        }),
        6 => Some(Syscall::FinanceTransfer),
        _ => None,
    };

    match mapped {
        Some(sc) => {
            let (risk, dec) = sandbox.evaluate(sc);
            kprintln!("  [WASM->EL1 jojo.syscall({})] [{:?}] {:?}", sys_num, risk, dec);
            match dec {
                Decision::Allow(_) => 0,
                Decision::AllowWithSnapshot(_) => 1,
                Decision::RequireTrustedUi(_) => 2,
                Decision::RequireHardwareL3(_) => 3,
                Decision::Deny(_) => -1,
            }
        }
        None => {
            kprintln!("  [WASM->EL1 jojo.syscall({})] DENY: unknown syscall", sys_num);
            -1
        }
    }
}

/// Verify Ed25519 signature, validate Wasm 1.0 structure & imports, and execute `run()`.
pub fn verify_and_run_cartridge(
    cartridge: &SignedCartridge<'_>,
) -> Result<CartridgeResult, CartridgeError> {
    // 1. Pre-load cryptographic attestation gate
    if !ed25519_verify(
        &cartridge.auditor_pub,
        cartridge.wasm_bytes,
        &cartridge.signature,
    ) {
        return Err(CartridgeError::InvalidSignature);
    }

    // 2. Validate standard WebAssembly 1.0 magic & version header
    let mut r = Reader::new(cartridge.wasm_bytes);
    if r.read_bytes(8)? != b"\x00asm\x01\x00\x00\x00" {
        return Err(CartridgeError::InvalidMagicOrVersion);
    }

    let mut jojo_syscall_func_idx: Option<u32> = None;
    let mut num_imported_funcs: u32 = 0;
    let mut run_export_func_idx: Option<u32> = None;
    let mut run_code_body: Option<&[u8]> = None;

    while r.remaining() > 0 {
        let sec_id = r.read_u8()?;
        let sec_len = r.read_uleb32()? as usize;
        let sec_data = r.read_bytes(sec_len)?;
        let mut sr = Reader::new(sec_data);

        match sec_id {
            // Section 2: Import — strictly allow ONLY ("jojo", "syscall")
            2 => {
                let count = sr.read_uleb32()?;
                for _ in 0..count {
                    let module = sr.read_str()?;
                    let name = sr.read_str()?;
                    let kind = sr.read_u8()?;
                    if kind != 0x00 || module != "jojo" || name != "syscall" {
                        return Err(CartridgeError::ForbiddenImport);
                    }
                    let _type_idx = sr.read_uleb32()?;
                    jojo_syscall_func_idx = Some(num_imported_funcs);
                    num_imported_funcs += 1;
                }
            }
            // Section 7: Export — find exported "run" function
            7 => {
                let count = sr.read_uleb32()?;
                for _ in 0..count {
                    let name = sr.read_str()?;
                    let kind = sr.read_u8()?;
                    let idx = sr.read_uleb32()?;
                    if kind == 0x00 && name == "run" {
                        run_export_func_idx = Some(idx);
                    }
                }
            }
            // Section 10: Code — locate body of exported "run" function
            10 => {
                let target_defined_idx = match run_export_func_idx {
                    Some(idx) if idx >= num_imported_funcs => idx - num_imported_funcs,
                    _ => return Err(CartridgeError::MissingRunExport),
                };
                let count = sr.read_uleb32()?;
                for i in 0..count {
                    let body_len = sr.read_uleb32()? as usize;
                    let body = sr.read_bytes(body_len)?;
                    if i == target_defined_idx {
                        run_code_body = Some(body);
                    }
                }
            }
            // Type (1), Function (3), Custom (0), etc. — skip safely
            _ => {}
        }
    }

    let body = run_code_body.ok_or(CartridgeError::MissingRunExport)?;
    let mut br = Reader::new(body);

    // Skip local declarations
    let local_decl_groups = br.read_uleb32()?;
    for _ in 0..local_decl_groups {
        let _cnt = br.read_uleb32()?;
        let _val_type = br.read_u8()?;
    }

    // 3. Execute inside zero-allocation, fuel-limited Wasm stack VM
    let mut sandbox = KernelSandbox::new(cartridge.id, cartridge.allow_network);
    let mut stack = [0i32; MAX_STACK];
    let mut sp: usize = 0;
    let mut locals = [0i32; MAX_LOCALS];
    let mut steps: usize = 0;

    while br.remaining() > 0 {
        if steps >= MAX_FUEL {
            return Err(CartridgeError::OutOfFuel);
        }
        steps += 1;

        let op = br.read_u8()?;
        match op {
            0x01 => {} // nop
            0x0b | 0x0f => break, // end / return
            0x10 => {
                // call <func_idx>
                let func_idx = br.read_uleb32()?;
                if Some(func_idx) != jojo_syscall_func_idx {
                    return Err(CartridgeError::ForbiddenImport);
                }
                if sp < 1 {
                    return Err(CartridgeError::StackUnderflow);
                }
                sp -= 1;
                let sys_num = stack[sp];
                let ret = dispatch_jojo_syscall(&mut sandbox, sys_num);
                stack[sp] = ret;
                sp += 1;
            }
            0x1a => {
                // drop
                if sp < 1 {
                    return Err(CartridgeError::StackUnderflow);
                }
                sp -= 1;
            }
            0x20 => {
                // local.get
                let idx = br.read_uleb32()? as usize;
                if idx >= MAX_LOCALS || sp >= MAX_STACK {
                    return Err(CartridgeError::StackOverflow);
                }
                stack[sp] = locals[idx];
                sp += 1;
            }
            0x21 => {
                // local.set
                let idx = br.read_uleb32()? as usize;
                if idx >= MAX_LOCALS || sp < 1 {
                    return Err(CartridgeError::StackUnderflow);
                }
                sp -= 1;
                locals[idx] = stack[sp];
            }
            0x22 => {
                // local.tee
                let idx = br.read_uleb32()? as usize;
                if idx >= MAX_LOCALS || sp < 1 {
                    return Err(CartridgeError::StackUnderflow);
                }
                locals[idx] = stack[sp - 1];
            }
            0x41 => {
                // i32.const
                let val = br.read_sleb32()?;
                if sp >= MAX_STACK {
                    return Err(CartridgeError::StackOverflow);
                }
                stack[sp] = val;
                sp += 1;
            }
            0x46 | 0x47 | 0x6a | 0x6b | 0x6c => {
                if sp < 2 {
                    return Err(CartridgeError::StackUnderflow);
                }
                let b = stack[sp - 1];
                let a = stack[sp - 2];
                sp -= 2;
                let res = match op {
                    0x46 => i32::from(a == b),
                    0x47 => i32::from(a != b),
                    0x6a => a.wrapping_add(b),
                    0x6b => a.wrapping_sub(b),
                    0x6c => a.wrapping_mul(b),
                    _ => unreachable!(),
                };
                stack[sp] = res;
                sp += 1;
            }
            other => return Err(CartridgeError::UnsupportedOpcode(other)),
        }
    }

    let return_value = if sp > 0 { stack[sp - 1] } else { 0 };
    Ok(CartridgeResult {
        return_value,
        steps_executed: steps,
        final_taint: sandbox.taint,
    })
}
