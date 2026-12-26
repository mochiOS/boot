//! mBoot が指定した専用領域で起動時の変更案を作る。許可の判断は IPM が行う。

use crate::domain_hypercall::invoke_raw;
use mnu_abi::hypervisor::{
    DomainBootInfo, HYPERCALL_INVALID_ARGUMENT, HYPERCALL_SUCCESS, HYPERCALL_UNSUPPORTED,
};

const OFFER: u64 = 0x4541_0111;
const FREEZE: u64 = 0x4541_0112;
const SUBMIT: u64 = 0x4541_0113;
const PAGE: usize = 4096;
const SIZE: u64 = 32 * PAGE as u64;

unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(size)?;
    *input = rest;
    Some(value)
}

fn word(input: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(take(input, 4)?.try_into().ok()?) as usize)
}

fn edits(mut input: &[u8], output: &mut [u8]) -> Option<()> {
    let count = word(&mut input)?;
    if !(1..=256).contains(&count) {
        return None;
    }

    let mut end = 0;
    for _ in 0..count {
        let start = u16::from_le_bytes(take(&mut input, 2)?.try_into().ok()?) as usize;
        let size = u16::from_le_bytes(take(&mut input, 2)?.try_into().ok()?) as usize;
        if start < end || size == 0 {
            return None;
        }

        end = start.checked_add(size)?;
        let bytes = output.get_mut(start..end)?;
        if bytes != take(&mut input, size)? {
            return None;
        }
        bytes.copy_from_slice(take(&mut input, size)?);
    }
    input.is_empty().then_some(())
}

fn candidate(rule: &[u8], output: &mut [u8], previous: u64) -> Option<u64> {
    if !rule.starts_with(b"mBoot-CodeRule-1") {
        return None;
    }
    let address = u64::from_le_bytes(rule.get(80..88)?.try_into().ok()?);
    let start = core::ptr::addr_of!(__text_start) as u64;
    let end = core::ptr::addr_of!(__text_end) as u64;
    if address <= previous
        || address % PAGE as u64 != 0
        || address < start
        || address.checked_add(PAGE as u64)? > end
    {
        return None;
    }

    // 起動 CPU のみが動作し、元のコードは読取り専用のまま保持される。
    let source = unsafe { core::slice::from_raw_parts(address as *const u8, PAGE) };
    output.copy_from_slice(source);
    edits(rule.get(92..)?, output)?;
    Some(address)
}

fn build(stage: u64, mut body: &[u8]) -> Option<u64> {
    let batch = body.starts_with(b"mBoot-CodeList-1");
    let count = if batch {
        body = &body[16..];
        word(&mut body)?
    } else {
        1
    };
    if count > 31 || (batch && count < 2) {
        return None;
    }

    let mut first = 0;
    let mut previous = 0;
    for index in 0..count {
        let size = if batch { word(&mut body)? } else { body.len() };
        let rule = take(&mut body, size)?;
        // 2枚目には mBoot が渡した規則がある。
        let offset = (index + usize::from(index != 0)) * PAGE;
        let output =
            unsafe { core::slice::from_raw_parts_mut((stage as usize + offset) as *mut u8, PAGE) };
        previous = candidate(rule, output, previous)?;
        if index == 0 {
            first = previous;
        }
    }
    body.is_empty().then_some(first)
}

pub fn prepare(info: &DomainBootInfo, reserved_end: u64) -> Option<u64> {
    let backend = info.hypervisor_backend;
    let stage = unsafe { invoke_raw(backend, OFFER, 0, 0, 0) };
    if matches!(stage, HYPERCALL_UNSUPPORTED | HYPERCALL_INVALID_ARGUMENT) {
        return Some(info.boot_module_start);
    }
    if stage < reserved_end
        || stage % SIZE != 0
        || stage.checked_add(SIZE)? > info.boot_module_start
    {
        return None;
    }

    let rules = unsafe { core::slice::from_raw_parts((stage as usize + PAGE) as *const u8, PAGE) };
    let size = usize::from_le_bytes(rules[..8].try_into().ok()?);
    let first = build(stage, rules.get(8..8usize.checked_add(size)?)?)?;
    if unsafe { invoke_raw(backend, FREEZE, stage, first, 0) } != HYPERCALL_SUCCESS {
        return None;
    }

    // 拒否時は mBoot が元ページの保持を確認してから復帰する。
    let result = unsafe { invoke_raw(backend, SUBMIT, stage, first, 0) };
    matches!(result, HYPERCALL_SUCCESS | HYPERCALL_INVALID_ARGUMENT).then_some(stage)
}
