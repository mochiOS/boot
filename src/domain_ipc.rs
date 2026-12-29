//! 起動時の一方向通信。共有ページを上書きする前に、返信をローカルに固定する。

use super::domain_frame::{Body, HEADER, header};
use crate::domain_hypercall::invoke_raw;

const PAGE: *mut u8 = 0x30000 as *mut u8;
const SEND_WAIT: u64 = 0x4541_010a;
const RECEIVE: u64 = 0x4541_0101;
const MESSAGE: &[u8; 8] = b"starting";

struct Endpoint {
    backend: u32,
    session: [u8; 16],
    port: u8,
    principal: u8,
    authority: u8,
}

impl Endpoint {
    fn epoch(&self) -> u64 {
        u64::from_le_bytes(self.session[8..].try_into().unwrap())
    }

    fn exchange(&self, data: &[u8], response: &mut [u8; 128]) -> Option<usize> {
        let port = u64::from(self.port);
        if data.len() > 128 || self.epoch() == 0 {
            return None;
        }
        // このページはリンカーで予約され、起動直後の単一 vCPU だけが使用する。
        let ready = unsafe {
            PAGE.cast::<[u8; 16]>().write(self.session);
            PAGE.add(16).copy_from_nonoverlapping(data.as_ptr(), data.len());
            invoke_raw(self.backend, SEND_WAIT, port, 16 + data.len() as u64, 1 << port)
        };
        if ready & ((1 << 48) - 1) != 1 << port {
            return None;
        }
        let mut size = ready >> 48;
        if size == 0 {
            size = unsafe { invoke_raw(self.backend, RECEIVE, port, 0, 0) };
        }
        if size == 0 || size > 128 {
            return None;
        }
        let reply = unsafe { core::slice::from_raw_parts(PAGE, 16 + size as usize) };
        if reply[..8] != 4u64.to_le_bytes() || reply[8..16] != 1u64.to_le_bytes() {
            return None;
        }
        response[..size as usize].copy_from_slice(&reply[16..]);
        Some(size as usize)
    }

    fn request(&self, serial: u8, operation: &[u8], args: Body) -> Body {
        let epoch = self.epoch();
        Body::new(&[0x8a]).reference(self.port, epoch)
            .append(&[serial, 0]).operation(operation)
            .append(&[1]).reference(self.principal, 1).reference(self.authority, epoch)
            .append(&[0xf6]).reference(self.session[0], 1).append(&args)
    }

    // 初回応答の参照は同じ要求の再送でも状態照会でも開示しない。
    #[cfg(all(feature = "system-process-share", feature = "system-process-test"))]
    fn check_mapping_replay(&self, serial: u8, seq: u8, request: &[u8], result: Body) -> Option<()> {
        let expected = result.append(&[2, 1, 0, 0xf6]);
        let status = Body::new(&[0x83]).reference(self.port, self.epoch()).append(&[serial, 0xf4]);
        let mut query = [0; 128];
        query[..HEADER].copy_from_slice(&header(2, status.len() as u8, seq));
        query[HEADER..HEADER + status.len()].copy_from_slice(&status);

        let mut reply = [0; 128];
        for frame in [request, &query[..HEADER + status.len()]] {
            let len = self.exchange(frame, &mut reply)?;
            if len != HEADER + expected.len() || reply[..HEADER] != header(5, expected.len() as u8, seq)
                || reply[HEADER..len] != expected[..]
            {
                return None;
            }
        }
        Some(())
    }

    #[cfg(any(feature = "domain-share", feature = "domain-ipc", feature = "system-process-ipc"))]
    fn submit(&self, serial: u8, request: &Body, delivery: bool) -> Option<bool> {
        self.submit_result(serial, request, delivery, &[0xf6])
    }

    fn submit_result(&self, serial: u8, request: &Body, delivery: bool, value: &[u8]) -> Option<bool> {
        let accepted = self.issue(serial, request, delivery, value)?;
        self.acknowledge(serial)?;
        Some(accepted)
    }

    fn issue(&self, serial: u8, request: &Body, delivery: bool, value: &[u8]) -> Option<bool> {
        self.issue_with_delivery(serial, request, delivery, value, || true)
    }

    fn issue_with_delivery(
        &self, serial: u8, request: &Body, delivery: bool, value: &[u8],
        on_delivery: impl FnOnce() -> bool,
    ) -> Option<bool> {
        let seq = serial * 2 - 1;
        let mut wire = [0; 128];
        wire[..HEADER].copy_from_slice(&header(1, request.len() as u8, seq));
        let size = HEADER + request.len();
        wire[HEADER..size].copy_from_slice(request);

        let mut response = [0; 128];
        let mut len = self.exchange(&wire[..size], &mut response)?;
        let received = delivery && &response[..len] == MESSAGE;
        if received {
            if !on_delivery() {
                return None;
            }
            // 同じ要求番号で受領票を回収する。本文を再送させない。
            len = self.exchange(&wire[..size], &mut response)?;
        }
        let result = Body::new(&[0x83, 0, 1, 0x86]).reference(self.port, self.epoch()).append(&[serial]);
        if len < HEADER + result.len() + 4 || response[..HEADER] != header(5, (len - HEADER) as u8, seq)
            || !response[HEADER..len].starts_with(&result)
        {
            return None;
        }
        let accepted = match &response[HEADER + result.len()..len] {
            [2, 1, 0, returned @ ..] if received == delivery && returned == value => true,
            [0, 2, 1, 0xf6] if !received => false,
            _ => return None,
        };
        #[cfg(all(feature = "system-process-share", feature = "system-process-test"))]
        if accepted && value != [0xf6] {
            self.check_mapping_replay(serial, seq, &wire[..size], result)?;
        }

        Some(accepted)
    }

    fn expect_reply(&self, kind: u8, seq: u8, body: &Body, expected: &[u8]) -> Option<()> {
        let mut wire = [0; 128];
        wire[..HEADER].copy_from_slice(&header(kind, body.len() as u8, seq));
        wire[HEADER..HEADER + body.len()].copy_from_slice(body);

        let mut response = [0; 128];
        let len = self.exchange(&wire[..HEADER + body.len()], &mut response)?;
        (len == HEADER + expected.len() && response[..HEADER] == header(5, expected.len() as u8, seq)
            && &response[HEADER..len] == expected).then_some(())
    }

    fn acknowledge(&self, serial: u8) -> Option<()> {
        let ack = Body::new(&[0x82]).reference(self.port, self.epoch()).append(&[serial]);
        self.expect_reply(7, serial * 2, &ack, &[0x83, 0, 3, 0])
    }

    // 子の終了後も受領済みの記録だけを返す。ACK 後には再送でも復元しない。
    #[cfg(all(feature = "system-process-ipc", feature = "system-process-test", not(feature = "system-process-ipc-cancel")))]
    fn check_retired_delivery(&self, serial: u8, request: &Body) -> Option<()> {
        let epoch = self.epoch();
        let status = Body::new(&[0x83]).reference(self.port, epoch).append(&[serial, 0xf5]);
        let result = Body::new(&[0x83, 0, 1, 0x86]).reference(self.port, epoch)
            .append(&[serial, 2, 1, 0, 0xf6]);
        let absent = [0x83, 1, 0, 0xf6];

        self.expect_reply(2, 48, &status, &result)?;
        self.expect_reply(1, 49, request, &result)?;
        self.acknowledge(serial)?;
        self.expect_reply(2, 50, &status, &absent)?;
        self.expect_reply(1, 51, request, &absent)
    }
}

// 最初の応答で通信ページが上書きされる前に、起動世代を一度だけ取得する。
#[cfg(any(feature = "domain-ipc", feature = "domain-share"))]
pub fn start(backend: u32) -> bool {
    let session = unsafe { PAGE.cast::<[u8; 16]>().read_volatile() };
    #[cfg(feature = "domain-share")]
    if !offer(backend, session) {
        return false;
    }
    #[cfg(feature = "domain-ipc")]
    if !send(backend, session) {
        return false;
    }
    true
}

#[cfg(feature = "domain-share")]
fn offer(backend: u32, session: [u8; 16]) -> bool {
    let (port, region) = if cfg!(feature = "domain-ipc") { (32, 33) } else { (12, 22) };
    let app = Endpoint { backend, session, port, principal: 13, authority: 27 };
    let epoch = app.epoch();
    if session[..8] != 3u64.to_le_bytes() || epoch == 0 {
        return false;
    }

    #[cfg(feature = "domain-share-test")]
    mark_window(0x30);

    // 申請だけを行う。受理されても System に公開済みとはみなさない。
    let request = |serial, generation, recipient, rights| {
        let args = Body::new(&[0x83]).reference(region, generation).reference(recipient, epoch).number(rights);
        app.submit(serial, &app.request(serial, b"::ea::core::memory_share", args), false)
    };
    #[cfg(feature = "domain-share-test")]
    if request(1, if epoch == 1 { 2 } else { 1 }, 1, 1) != Some(false)
        || request(2, epoch, 4, 1) != Some(false)
        || request(3, epoch, 1, 3) != Some(false)
    {
        return false;
    }
    #[cfg(feature = "domain-share-test")]
    {
        let sender = Endpoint { authority: 23, ..app };
        let args = Body::new(&[0x83]).reference(region, epoch).reference(1, epoch).number(1);
        if sender.submit(4, &sender.request(4, b"::ea::core::memory_share", args), false) != Some(false) {
            return false;
        }
    }
    let serial = if cfg!(feature = "domain-share-test") { 5 } else { 1 };
    if request(serial, epoch, 1, 1) != Some(true) {
        return false;
    }
    #[cfg(feature = "domain-share-test")]
    if request(serial + 1, epoch, 1, 1) != Some(false) {
        return false;
    }
    true
}

// 共有元と復元先を区別し、各ページの途中も含めて照合する。
#[cfg(any(feature = "domain-share-test", all(feature = "system-process-share", feature = "system-process-test")))]
fn window_byte(tag: u8, offset: usize) -> u8 {
    tag ^ offset as u8 ^ (offset >> 8) as u8
}

#[cfg(any(feature = "domain-share-test", all(feature = "system-process-share", feature = "system-process-test")))]
fn mark_window(tag: u8) {
    for offset in 0..3 * 4096 {
        unsafe { ((0x32000 + offset) as *mut u8).write_volatile(window_byte(tag, offset)) };
    }
}

#[cfg(all(feature = "system-process-share", feature = "system-process-test"))]
fn matches_window(tag: u8) -> bool {
    (0..3 * 4096).all(|offset| {
        unsafe { ((0x32000 + offset) as *const u8).read_volatile() == window_byte(tag, offset) }
    })
}

#[cfg(all(feature = "system-process-share", feature = "system-process-test"))]
pub fn restored() -> bool {
    matches_window(0xa0)
}

#[cfg(feature = "system-process-share")]
pub fn map_share(backend: u32, session: [u8; 16]) -> bool {
    let (port, region) = if cfg!(feature = "system-process-ipc") { (31, 33) } else { (11, 22) };
    let system = Endpoint { backend, session, port, principal: 1, authority: 29 };
    let epoch = system.epoch();
    let request = |serial, authority, generation, length, rights| {
        let receiver = Endpoint { authority, ..system };
        let args = Body::new(&[0x86]).reference(3, epoch).reference(region, generation)
            .number(0x32000).number(0).number(length).number(rights);
        let mapping = Body::new(&[]).reference(30, epoch);
        receiver.submit_result(serial, &receiver.request(serial, b"::ea::core::memory_map", args), false, &mapping)
    };
    let accept = |serial| request(serial, system.authority, epoch, 12288, 1);

    #[cfg(feature = "system-process-test")]
    {
        mark_window(0xa0);
        let stale = if epoch == 1 { 2 } else { 1 };
        let denied = request(1, 29, epoch, 12288, 3) == Some(false)
            && request(2, 29, epoch, 4096, 1) == Some(false)
            && request(3, 27, epoch, 12288, 1) == Some(false)
            && request(4, 29, stale, 12288, 1) == Some(false)
            && request(5, 29, epoch, 12288, 5) == Some(false);

        // 最初の正しい要求では試験用の照合値が一致しない。元のページが残ることを確認する。
        return denied && restored() && accept(6) == Some(false) && restored()
            && accept(7) == Some(true) && matches_window(0x30)
            && accept(8) == Some(false) && matches_window(0x30);
    }
    #[cfg(not(feature = "system-process-test"))]
    {
        // 送信側が先に実行されるとは限らない。未受理の場合だけ次の番号で申請する。
        for serial in 1..=23 {
            match accept(serial) {
                Some(false) => continue,
                result => return result == Some(true),
            }
        }
        false
    }
}

#[cfg(feature = "domain-ipc")]
fn send(backend: u32, session: [u8; 16]) -> bool {
    let app = Endpoint { backend, session, port: 12, principal: 13, authority: 23 };
    let epoch = app.epoch();
    let pair = Body::new(&[0x82]).reference(3, epoch).reference(1, epoch);
    // 起動時に指定された通信路と世代が一致した場合だけ送信を始める。
    let channel = Body::new(&[]).reference(21, epoch);
    let connect = app.request(1, b"::ea::core::ipc_connect", pair);
    if session[..8] != 3u64.to_le_bytes()
        || app.submit_result(1, &connect, false, &channel) != Some(true)
    {
        return false;
    }
    let mut update = [0; 28];
    update[..4].copy_from_slice(b"BUF1");
    update[12..20].copy_from_slice(MESSAGE);
    let mut reply = [0; 128];
    if app.exchange(&update, &mut reply) != Some(1) || reply[0] != 1 {
        return false;
    }
    #[cfg(feature = "domain-ipc-test")]
    if !check_send_limits(&app) {
        return false;
    }
    let data = || Body::new(&[0x84]).reference(21, epoch).reference(22, epoch).append(&[0, 8]);
    #[cfg(all(feature = "domain-ipc-test", feature = "domain-share-test"))]
    {
        // 共有申請が成功しても、その権限では正しい長さのメッセージを送れない。
        let transfer = Endpoint { authority: 27, ..app };
        let request = transfer.request(5, b"::ea::core::ipc_send", data());
        if transfer.submit(5, &request, false) != Some(false) {
            return false;
        }
    }
    let serial = match (cfg!(feature = "domain-ipc-test"), cfg!(feature = "domain-share-test")) {
        (true, true) => 6,
        (true, false) => 5,
        _ => 2,
    };
    if app.submit(serial, &app.request(serial, b"::ea::core::ipc_send", data()), false) != Some(true) {
        return false;
    }
    #[cfg(feature = "domain-ipc-disconnect")]
    {
        // 旧世代での切断を拒否した後、未配信のまま現世代を閉じる。
        let stale = Body::new(&[0x81]).reference(21, epoch ^ 1);
        let current = Body::new(&[0x81]).reference(21, epoch);
        let operation = b"::ea::core::ipc_disconnect";
        if app.submit(serial + 1, &app.request(serial + 1, operation, stale), false) != Some(false)
            || app.submit(serial + 2, &app.request(serial + 2, operation, current), false) != Some(true)
        {
            return false;
        }
    }
    true
}

#[cfg(feature = "domain-ipc-test")]
fn check_send_limits(app: &Endpoint) -> bool {
    let epoch = app.epoch();
    let large = Body::new(&[0x84]).reference(21, epoch).reference(22, epoch).append(&[0, 9]);
    let wrong = Body::new(&[0x81]).reference(21, epoch);
    // 送信バッファを System に読み取り専用で共有する権限は付与していない。
    let share = Body::new(&[0x83]).reference(22, 1).reference(1, 1).number(1);
    app.submit(2, &app.request(2, b"::ea::core::ipc_send", large), false) == Some(false)
        && app.submit(3, &app.request(3, b"::ea::core::ipc_receive", wrong), false) == Some(false)
        && app.submit(4, &app.request(4, b"::ea::core::memory_share", share), false) == Some(false)
}

#[cfg(feature = "system-process-ipc-cancel")]
pub fn closed(backend: u32, session: [u8; 16], serial: u8) -> bool {
    let parent = Endpoint { backend, session, port: 11, principal: 1, authority: 24 };
    let channel = Body::new(&[0x81]).reference(21, parent.epoch());
    let request = parent.request(serial, b"::ea::core::ipc_receive", channel);
    parent.submit(serial, &request, true) == Some(false)
}

#[cfg(all(feature = "system-process-ipc", not(feature = "system-process-ipc-cancel")))]
pub fn receive(backend: u32, session: [u8; 16], after_delivery: impl FnOnce() -> bool) -> bool {
    let parent = Endpoint { backend, session, port: 11, principal: 1, authority: 24 };
    #[cfg(feature = "system-process-test")]
    {
        let epoch = parent.epoch();
        let reverse = Body::new(&[0x84]).reference(21, epoch).reference(22, epoch).append(&[0, 8]);
        let attempt = parent.request(1, b"::ea::core::ipc_send", reverse);
        if parent.submit(1, &attempt, false) != Some(false) {
            return false;
        }
    }
    let first = if cfg!(feature = "system-process-test") { 2 } else { 1 };
    #[cfg(feature = "system-process-ipc-delayed")]
    let mut stop = Some(after_delivery);
    for serial in first..=23 {
        let channel = Body::new(&[0x81]).reference(21, parent.epoch());
        let request = parent.request(serial, b"::ea::core::ipc_receive", channel);
        // 試験時だけ成功した受信の ACK を子の終了後まで保留する。
        #[cfg(feature = "system-process-ipc-delayed")]
        let result = parent.issue_with_delivery(serial, &request, true, &[0xf6], || {
            // 本文の受信直後、IPM に受領票を回収させる前に子を終了する。
            stop.take().is_some_and(|terminate| terminate())
        });
        #[cfg(all(feature = "system-process-test", not(feature = "system-process-ipc-delayed")))]
        let result = parent.issue(serial, &request, true, &[0xf6]);
        #[cfg(not(feature = "system-process-test"))]
        let result = parent.submit(serial, &request, true);

        match result {
            Some(true) => {}
            #[cfg(feature = "system-process-test")]
            Some(false) if parent.acknowledge(serial).is_none() => return false,
            Some(false) => continue,
            None => return false,
        }

        #[cfg(not(feature = "system-process-ipc-delayed"))]
        if !after_delivery() {
            return false;
        }
        #[cfg(feature = "system-process-test")]
        return parent.check_retired_delivery(serial, &request).is_some();
        #[cfg(not(feature = "system-process-test"))]
        return true;
    }
    false
}
