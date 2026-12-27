use crate::domain_hypercall::invoke_raw;
use mnu_abi::hypervisor::{HypercallNumber, HYPERCALL_SUCCESS};

const MAILBOX: *mut u8 = 0x30000 as *mut u8;
const PORT: u64 = 17;
const SEND_WAIT: u64 = 0x4541_010a;
const RECEIVE: u64 = 0x4541_0101;
const PREFIX: usize = 16;
const HEADER: usize = 24;

fn header(kind: u8, size: u8, sequence: u8) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(b"EA01");
    bytes[4] = 1;
    bytes[8] = kind;
    bytes[12] = size;
    bytes[16] = sequence;
    bytes
}

#[derive(Clone, Copy)]
struct Channel {
    backend: u32,
    session: [u8; PREFIX],
}

impl Channel {
    fn send(self, kind: u8, sequence: u8, payload: &[u8]) -> Option<u64> {
        let size = u8::try_from(payload.len()).ok()?;
        if HEADER + payload.len() > 128 {
            return None;
        }

        // リンカーで予約した通信ページを単一の起動 CPU が占有している。
        let ready = unsafe {
            MAILBOX.cast::<[u8; PREFIX]>().write(self.session);
            let frame = MAILBOX.add(PREFIX);
            frame.cast::<[u8; HEADER]>().write(header(kind, size, sequence));
            frame.add(HEADER).copy_from_nonoverlapping(payload.as_ptr(), payload.len());
            let len = PREFIX + HEADER + payload.len();
            invoke_raw(self.backend, SEND_WAIT, PORT, len as u64, 1 << PORT)
        };
        Some(ready)
    }

    #[cfg(any(feature = "system-query-test", feature = "system-effect-test"))]
    fn rejects_other_boot(mut self, kind: u8, payload: &[u8]) -> bool {
        // 起動番号の上位だけを変える。現在の要求の通番も返却枠も消費しない。
        self.session[12] ^= 1;
        self.send(kind, 2, payload) == Some(mnu_abi::hypervisor::HYPERCALL_INVALID_ARGUMENT)
    }
}

fn exchange(channel: Channel, kind: u8, sequence: u8, payload: &[u8], expected: &[u8]) -> bool {
    const MASK: u64 = 1 << PORT;
    let Ok(reply_size) = u8::try_from(expected.len()) else { return false };
    let Some(ready) = channel.send(kind, sequence, payload) else { return false };
    if ready & ((1 << 48) - 1) != MASK {
        return false;
    }

    let mut received = ready >> 48;
    if received == 0 {
        received = unsafe { invoke_raw(channel.backend, RECEIVE, PORT, 0, 0) };
    }
    if received != (HEADER + expected.len()) as u64 {
        return false;
    }

    // 送信元と世代は mBoot が付与する。応答の種別、通番、長さ、内容も固定する。
    let reply = unsafe { core::slice::from_raw_parts(MAILBOX, PREFIX + HEADER + expected.len()) };
    reply[..8] == 4u64.to_le_bytes()
        && reply[8..PREFIX] == 1u64.to_le_bytes()
        && reply[PREFIX..PREFIX + HEADER] == header(5, reply_size, sequence)
        && &reply[PREFIX + HEADER..] == expected
}

// 通常起動では未使用の記録だけを照会し、署名済み照会の返却枠を消費しない。
pub fn check(backend: u32) -> bool {
    const STATUS: [u8; 6] = [0x83, 0x82, 21, 1, 1, 0xf4];
    const EMPTY: [u8; 4] = [0x83, 1, 0, 0xf6];
    // 初回の送信でページを上書きする前に、mBoot が渡した起動時の値を固定する。
    let session = unsafe { MAILBOX.cast::<[u8; PREFIX]>().read_volatile() };
    if session[..8] != 1u64.to_le_bytes() || session[8..] == [0; 8] {
        return false;
    }
    let channel = Channel { backend, session };
    if !exchange(channel, 2, 1, &STATUS, &EMPTY) {
        return false;
    }

    #[cfg(feature = "system-query-test")]
    if !probe::check_count(channel) {
        return false;
    }

    #[cfg(feature = "system-effect-test")]
    if !effect::verify(channel) {
        return false;
    }

    report(b"IPM query channel verified\n")
}

fn report(message: &[u8]) -> bool {
    mnu::hypervisor_guest::invoke(
        HypercallNumber::ConsoleWrite, message.as_ptr() as u64, message.len() as u64, 0,
    ) == HYPERCALL_SUCCESS
}

#[cfg(feature = "system-effect-test")]
mod effect;

#[cfg(feature = "system-query-test")]
mod probe {
    use super::{exchange, report, Channel};

    const SUBMIT: u8 = 1;
    const STATUS: u8 = 2;
    const ACK: u8 = 7;

    // boot_query.idl の count に対する SELF 要求。スコープ21、主体1、照会権限19。
    fn count(serial: u8, enabled: bool) -> [u8; 42] {
        let mut request = [0; 42];
        request[..7].copy_from_slice(&[0x8a, 0x82, 21, 1, serial, 0, 0x75]);
        request[7..28].copy_from_slice(b"::ipm::Queries::count");
        request[28..].copy_from_slice(&[
            1, 0x82, 1, 1, 0x82, 19, 1, 0xf6, 0x82, 1, 1, 0x82, 2, 0xf4 | enabled as u8,
        ]);
        request
    }

    pub(super) fn check_count(channel: Channel) -> bool {
        const FIRST: &[u8] = &[0x83, 0, 1, 0x86, 0x82, 21, 1, 1, 2, 1, 0, 2];
        const SPENT: &[u8] = &[0x83, 0, 1, 0x86, 0x82, 21, 1, 1, 2, 1, 0, 0xf6];
        const RETIRED: &[u8] = &[0x83, 0, 3, 0];
        const DENIED: &[u8] = &[0x83, 0, 1, 0x86, 0x82, 21, 1, 2, 0, 2, 1, 0xf6];

        // 同じ要求の再送と本文付きの状態照会で、二度目の開示がないことを確認する。
        let request = count(1, true);
        if !channel.rejects_other_boot(SUBMIT, &request)
            || !exchange(channel, SUBMIT, 2, &request, FIRST)
            || !exchange(channel, SUBMIT, 3, &request, SPENT)
            || !exchange(channel, STATUS, 4, &[0x83, 0x82, 21, 1, 1, 0xf5], SPENT)
            || !exchange(channel, ACK, 5, &[0x82, 0x82, 21, 1, 1], RETIRED)
        {
            return false;
        }

        // 次の要求は署名済みの認可関数が拒否する。記録を解放してから起動を続ける。
        exchange(channel, SUBMIT, 6, &count(2, false), DENIED)
            && exchange(channel, ACK, 7, &[0x82, 0x82, 21, 1, 2], RETIRED)
            && report(b"IPM signed query verified\n")
    }
}
