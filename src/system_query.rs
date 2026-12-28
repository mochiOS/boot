use crate::domain_hypercall::invoke_raw;
use mnu_abi::hypervisor::{HypercallNumber, HYPERCALL_SUCCESS};

const MAILBOX: *mut u8 = 0x30000 as *mut u8;
#[cfg(all(feature = "system-window", feature = "system-query"))]
compile_error!("System の照会と固定領域の操作は別々の起動構成が必要です");
#[cfg(feature = "system-process")]
const PORT: u64 = 20;
#[cfg(feature = "system-window")]
const PORT: u64 = 11;
#[cfg(feature = "system-query")]
const PORT: u64 = 17;
const SEND_WAIT: u64 = 0x4541_010a;
const RECEIVE: u64 = 0x4541_0101;
const PREFIX: usize = 16;
const HEADER: usize = 24;

#[cfg(feature = "system-query")]
const QUERY: u8 = 21;
#[cfg(feature = "system-query")]
const STATUS: u8 = 2;
#[cfg(feature = "system-query")]
const EMPTY: &[u8] = &[0x83, 1, 0, 0xf6];

// 世代番号が最大幅でも、移転を含む要求はフレームの本文に収まる。
struct Body {
    bytes: [u8; 128 - HEADER],
    len: usize,
}

impl Body {
    fn new(prefix: &[u8]) -> Self {
        Self { bytes: [0; 128 - HEADER], len: 0 }.append(prefix)
    }

    fn append(mut self, bytes: &[u8]) -> Self {
        let end = self.len + bytes.len();
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
        self
    }

    // CBOR の符号なし整数は、値を表せる最短の幅で送る。
    fn number(self, value: u64) -> Self {
        match value {
            0..=23 => self.append(&[value as u8]),
            24..=255 => self.append(&[0x18, value as u8]),
            256..=65535 => self.append(&[0x19]).append(&(value as u16).to_be_bytes()),
            65536..=4294967295 => self.append(&[0x1a]).append(&(value as u32).to_be_bytes()),
            _ => self.append(&[0x1b]).append(&value.to_be_bytes()),
        }
    }

    fn reference(self, id: u8, generation: u64) -> Self {
        self.append(&[0x82]).number(id.into()).number(generation)
    }
}

impl core::ops::Deref for Body {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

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
    fn epoch(self) -> u64 {
        u64::from_le_bytes(self.session[8..].try_into().unwrap())
    }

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
    // 初回の送信でページを上書きする前に、mBoot が渡した起動時の値を固定する。
    let session = unsafe { MAILBOX.cast::<[u8; PREFIX]>().read_volatile() };
    if session[..8] != 1u64.to_le_bytes() || session[8..] == [0; 8] {
        return false;
    }
    let channel = Channel { backend, session };
    #[cfg(feature = "system-window")]
    return window::run(channel);

    #[cfg(feature = "system-process")]
    return process::run(channel);

    #[cfg(feature = "system-query")]
    query(channel)
}

#[cfg(feature = "system-query")]
fn query(channel: Channel) -> bool {
    let status = Body::new(&[0x83]).reference(QUERY, channel.epoch()).append(&[1, 0xf4]);
    if !exchange(channel, STATUS, 1, &status, EMPTY) {
        return false;
    }

    #[cfg(feature = "system-query-test")]
    if !operations::verify(channel, probe::check_count) {
        return false;
    }

    #[cfg(feature = "system-effect-test")]
    if !operations::verify(channel, effect::verify) {
        return false;
    }

    report(b"IPM query channel verified\n")
}

fn report(message: &[u8]) -> bool {
    mnu::hypervisor_guest::invoke(
        HypercallNumber::ConsoleWrite, message.as_ptr() as u64, message.len() as u64, 0,
    ) == HYPERCALL_SUCCESS
}

#[cfg(any(feature = "system-query-test", feature = "system-effect-test"))]
mod operations {
    use super::{exchange, report, Body, Channel, EMPTY, QUERY, STATUS};

    pub(super) const SUBMIT: u8 = 1;
    pub(super) const STOP: u8 = 3;
    pub(super) const CONTROL_STATUS: u8 = 4;
    const ACK: u8 = 7;
    pub(super) const READ: u8 = 19;
    pub(super) const NULL: u8 = 0xf6;

    pub(super) struct Session {
        channel: Channel,
        pub epoch: u64,
        sequence: u8,
    }

    // 前回の全要求を同じ順に構成し、拒否された後で今回の操作を検査する。
    pub(super) fn verify(channel: Channel, run: fn(&mut Session) -> bool) -> bool {
        if let Some(value) = option_env!("MBOOT_TEST_SYSTEM_PRIOR_EPOCH") {
            let Ok(epoch) = value.parse::<u64>() else { return false };
            if epoch == 0 || epoch == channel.epoch() {
                return false;
            }

            let mut prior = Session { channel, epoch, sequence: 0 };
            let status = Body::new(&[0x83]).reference(QUERY, epoch).append(&[1, 0xf4]);
            if !prior.send(STATUS, &status, EMPTY) || !run(&mut prior)
                || !report(b"IPM prior System requests rejected\n")
            {
                return false;
            }
        }

        // 通番 1 は起動時の STATUS で使用済み。
        run(&mut Session { channel, epoch: channel.epoch(), sequence: 1 })
    }

    impl Session {
        pub fn replaying(&self) -> bool {
            self.epoch != self.channel.epoch()
        }

        pub fn rejects_other_boot(&self, kind: u8, payload: &[u8]) -> bool {
            self.replaying() || self.channel.rejects_other_boot(kind, payload)
        }

        pub fn send(&mut self, kind: u8, payload: &[u8], expected: &[u8]) -> bool {
            self.sequence += 1;
            if !self.replaying() {
                return exchange(self.channel, kind, self.sequence, payload, expected);
            }

            // 前回の通信全体は mBoot が拒否し、外側だけ更新した旧本文は IPM が拒否する。
            let mut previous = self.channel;
            previous.session[8..].copy_from_slice(&self.epoch.to_le_bytes());
            let rejected = mnu_abi::hypervisor::HYPERCALL_INVALID_ARGUMENT;
            previous.send(kind, self.sequence, payload) == Some(rejected)
                && exchange(self.channel, kind, self.sequence, payload, EMPTY)
        }

        pub fn retire(&mut self, scope: u8, serial: u8) -> bool {
            let ack = Body::new(&[0x82]).reference(scope, self.epoch).append(&[serial]);
            self.send(ACK, &ack, &[0x83, 0, 3, 0])
        }

        pub fn reply(&self, scope: u8, serial: u8, result: &[u8; 4]) -> Body {
            Body::new(&[0x83, 0, 1, 0x86]).reference(scope, self.epoch).append(&[serial]).append(result)
        }

        pub fn request(&self, scope: u8, serial: u8, authority: u8, name: &[u8], args: [u8; 2]) -> Body {
            submit((scope, self.epoch), serial, (authority, self.epoch), name, args)
        }

        pub fn reject_stale(&mut self, scope: u8, authority: u8, name: &[u8], args: [u8; 2]) -> bool {
            // 外側の起動番号を保ったまま、本文中の参照だけを一つずつ旧世代にする。
            let old = (self.epoch ^ (1 << 32)).max(1);
            let stale_scope = submit((scope, old), 1, (authority, self.epoch), name, args);
            let stale_auth = submit((scope, self.epoch), 1, (authority, old), name, args);
            let control = authority + 1;
            let stale_status = Body::new(&[0x81]).reference(control, old);
            let stale_stop = Body::new(&[0x81]).reference(authority, old);

            self.send(SUBMIT, &stale_scope, EMPTY)
                && self.send(SUBMIT, &stale_auth, EMPTY)
                && self.send(STOP, &stale_stop, EMPTY)
                && self.send(CONTROL_STATUS, &stale_status, EMPTY)
                && (self.replaying() || report(b"IPM stale references rejected\n"))
        }
    }

    fn submit(scope: (u8, u64), serial: u8, authority: (u8, u64), name: &[u8], args: [u8; 2]) -> Body {
        // 操作名は固定の短い文字列。主体と返信先には mBoot のドメイン世代を用いる。
        assert!(name.len() < 24);
        Body::new(&[0x8a])
            .reference(scope.0, scope.1)
            .append(&[serial, 0, 0x60 + name.len() as u8])
            .append(name)
            .append(&[1])
            .reference(1, 1)
            .reference(authority.0, authority.1)
            .append(&[NULL])
            .reference(1, 1)
            .append(&[0x82])
            .append(&args)
    }
}

#[cfg(feature = "system-effect-test")]
mod effect;

#[cfg(feature = "system-query-test")]
mod probe {
    use super::operations::{Session, NULL, READ, SUBMIT};
    use super::{report, Body, QUERY, STATUS};

    const COUNT: &[u8] = b"::ipm::Queries::count";

    pub(super) fn check_count(session: &mut Session) -> bool {
        let request = session.request(QUERY, 1, READ, COUNT, [2, 0xf5]);
        let first = session.reply(QUERY, 1, &[2, 1, 0, 2]);
        let spent = session.reply(QUERY, 1, &[2, 1, 0, NULL]);
        let status = Body::new(&[0x83]).reference(QUERY, session.epoch).append(&[1, 0xf5]);

        // 同じ要求の再送と本文付きの状態照会で、二度目の開示がないことを確認する。
        if !session.rejects_other_boot(SUBMIT, &request)
            || !session.reject_stale(QUERY, READ, COUNT, [2, 0xf5])
            || !session.send(SUBMIT, &request, &first)
            || !session.send(SUBMIT, &request, &spent)
            || !session.send(STATUS, &status, &spent)
            || !session.retire(QUERY, 1)
        {
            return false;
        }

        // 次の要求は署名済みの認可関数が拒否する。記録を解放してから起動を続ける。
        let disabled = session.request(QUERY, 2, READ, COUNT, [2, 0xf4]);
        let denied = session.reply(QUERY, 2, &[0, 2, 1, NULL]);
        session.send(SUBMIT, &disabled, &denied)
            && session.retire(QUERY, 2)
            && (session.replaying() || report(b"IPM signed query verified\n"))
    }
}

#[cfg(feature = "system-window")]
mod window;
#[cfg(feature = "system-process")]
mod process;

#[cfg(any(feature = "system-window", feature = "system-process"))]
fn submit(channel: Channel, serial: u8, authority: u8, operation: &[u8], args: &Body) -> bool {
    expect(channel, serial, authority, operation, args, [2, 1, 0])
}

#[cfg(any(feature = "system-window", feature = "system-process"))]
fn expect(channel: Channel, serial: u8, authority: u8, operation: &[u8], args: &Body, result: [u8; 3]) -> bool {
    let epoch = channel.epoch();
    let request = Body::new(&[0x8a]).reference(PORT as u8, epoch)
        .append(&[serial, 0]);
    let request = if operation.len() < 24 {
        request.append(&[0x60 + operation.len() as u8])
    } else {
        request.append(&[0x78, operation.len() as u8])
    };
    let request = request.append(operation).append(&[1]).reference(1, 1)
        .reference(authority, epoch).append(&[0xf6]).reference(1, 1).append(args);
    let expected = Body::new(&[0x83, 0, 1, 0x86]).reference(PORT as u8, epoch)
        .append(&[serial]).append(&result).append(&[0xf6]);
    let ack = Body::new(&[0x82]).reference(PORT as u8, epoch).append(&[serial]);

    let sequence = serial * 2 - 1;
    exchange(channel, 1, sequence, &request, &expected)
        && exchange(channel, 7, sequence + 1, &ack, &[0x83, 0, 3, 0])
}
