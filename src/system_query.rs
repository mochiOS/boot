use crate::domain_hypercall::invoke_raw;
use mnu_abi::hypervisor::{HypercallNumber, HYPERCALL_SUCCESS};

const MAILBOX: *mut u8 = 0x30000 as *mut u8;
const PORT: u64 = 17;
const SEND_WAIT: u64 = 0x4541_010a;
const RECEIVE: u64 = 0x4541_0101;
const PREFIX: usize = 16;
const HEADER: usize = 24;

fn header(kind: u8, size: u8) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(b"EA01");
    bytes[4] = 1;
    bytes[8] = kind;
    bytes[12] = size;
    bytes[16] = 1;
    bytes
}

// 最初の要求を発行する前に、照会スコープの未使用の記録を STATUS で確認する。
// 起動時に署名済みの照会を自動実行せず、返却枠も消費しない。
pub fn check(backend: u32) -> bool {
    const STATUS: [u8; 6] = [0x83, 0x82, 21, 1, 1, 0xf4];
    const EMPTY: [u8; 4] = [0x83, 1, 0, 0xf6];
    const MASK: u64 = 1 << PORT;

    // リンカーで予約した通信ページを単一の起動 CPU が占有している。
    let ready = unsafe {
        MAILBOX.cast::<[u8; HEADER]>().write(header(2, STATUS.len() as u8));
        MAILBOX.add(HEADER).cast::<[u8; STATUS.len()]>().write(STATUS);
        invoke_raw(backend, SEND_WAIT, PORT, (HEADER + STATUS.len()) as u64, MASK)
    };
    if ready & ((1 << 48) - 1) != MASK {
        return false;
    }

    let mut received = ready >> 48;
    if received == 0 {
        received = unsafe { invoke_raw(backend, RECEIVE, PORT, 0, 0) };
    }
    if received != (HEADER + EMPTY.len()) as u64 {
        return false;
    }

    // 送信元と世代は mBoot が付与する。応答の種別、通番、長さ、内容も固定する。
    let reply = unsafe { MAILBOX.cast::<[u8; PREFIX + HEADER + EMPTY.len()]>().read() };
    if reply[..8] != 4u64.to_le_bytes()
        || reply[8..PREFIX] != 1u64.to_le_bytes()
        || reply[PREFIX..PREFIX + HEADER] != header(5, EMPTY.len() as u8)
        || reply[PREFIX + HEADER..] != EMPTY
    {
        return false;
    }

    let message = b"IPM query channel verified\n";
    mnu::hypervisor_guest::invoke(
        HypercallNumber::ConsoleWrite, message.as_ptr() as u64, message.len() as u64, 0,
    ) == HYPERCALL_SUCCESS
}
