//! boot_effect.idl を使い、System から変更・照会・停止を順に検査する。
use super::{exchange, report, Channel};

const SUBMIT: u8 = 1;
const STOP: u8 = 3;
const CONTROL_STATUS: u8 = 4;
const ACK: u8 = 7;
const QUERY: u8 = 21;
const EFFECT: u8 = 22;
const READ: u8 = 19;
const WRITE: u8 = 23;
const NULL: u8 = 0xf6;

// この試験の操作名は3文字、引数は論理オブジェクトの位置0と値。
fn request(scope: u8, serial: u8, authority: u8, name: &[u8; 3], value: u8) -> [u8; 36] {
    let mut bytes = [0; 36];
    bytes[..7].copy_from_slice(&[0x8a, 0x82, scope, 1, serial, 0, 0x6f]);
    bytes[7..19].copy_from_slice(b"::ipm::Ops::");
    bytes[19..22].copy_from_slice(name);
    bytes[22..].copy_from_slice(&[
        1, 0x82, 1, 1, 0x82, authority, 1, NULL, 0x82, 1, 1, 0x82, 0, value,
    ]);
    bytes
}

struct Session {
    channel: Channel,
    sequence: u8,
}

impl Session {
    fn send(&mut self, kind: u8, payload: &[u8], expected: &[u8]) -> bool {
        self.sequence += 1;
        exchange(self.channel, kind, self.sequence, payload, expected)
    }

    fn retire(&mut self, scope: u8, serial: u8) -> bool {
        self.send(ACK, &[0x82, 0x82, scope, 1, serial], &[0x83, 0, 3, 0])
    }

    fn change(&mut self, serial: u8, authority: u8, name: &[u8; 3], value: u8, accepted: bool) -> bool {
        let payload = request(EFFECT, serial, authority, name, value);
        let reply = if accepted {
            [0x83, 0, 1, 0x86, 0x82, EFFECT, 1, serial, 2, 1, 0, NULL]
        } else {
            [0x83, 0, 1, 0x86, 0x82, EFFECT, 1, serial, 0, 2, 1, NULL]
        };

        self.send(SUBMIT, &payload, &reply)
            && self.send(SUBMIT, &payload, &reply)
            && self.retire(EFFECT, serial)
    }

    fn read(&mut self, serial: u8, value: u8) -> bool {
        let payload = request(QUERY, serial, READ, b"get", 0);
        let reply = [0x83, 0, 1, 0x86, 0x82, QUERY, 1, serial, 2, 1, 0, value];
        self.send(SUBMIT, &payload, &reply)
    }

    fn verify_update(&mut self) -> bool {
        // 返却枠は2回分あるが、更新前の値は再送で開示できない。
        self.change(1, READ, b"add", 7, false)
            && self.change(2, WRITE, b"add", 7, true)
            && self.read(1, 7)
            && self.change(3, WRITE, b"set", 8, true)
            && self.read(1, NULL)
            && self.retire(QUERY, 1)
            && self.read(2, 8)
            && self.retire(QUERY, 2)
    }

    fn verify_denials(&mut self) -> bool {
        // 操作制約、資源制約、起動設定の順に拒否を確認する。
        self.change(4, WRITE, b"set", 16, false)
            && self.change(5, WRITE, b"del", 0, false)
            && self.change(6, WRITE, b"put", 9, false)
            && self.read(3, 8)
            && self.retire(QUERY, 3)
    }

    fn verify_private_version(&mut self) -> bool {
        let fresh = request(QUERY, 5, READ, b"get", 0);
        let denied = [0x83, 0, 1, 0x86, 0x82, QUERY, 1, 5, 0, 2, 1, NULL];

        // 旧版の再送と、非公開版への新規要求を区別する。再公開後も拒否記録は変わらない。
        self.read(4, 8)
            && self.change(7, WRITE, b"set", 15, true)
            && self.read(4, NULL)
            && self.retire(QUERY, 4)
            && self.send(SUBMIT, &fresh, &denied)
            && self.change(8, WRITE, b"set", 8, true)
            && self.send(SUBMIT, &fresh, &denied)
            && self.retire(QUERY, 5)
    }

    fn verify_position_fault(&mut self) -> bool {
        // 対象は1件だけ。範囲外の取得は評価エラーとして固定し、本文を返さない。
        let mut invalid = request(QUERY, 6, READ, b"get", 0);
        invalid[34] = 1;
        let failed = [0x83, 0, 1, 0x86, 0x82, QUERY, 1, 6, 0, 2, 4, NULL];

        self.send(SUBMIT, &invalid, &failed)
            && self.send(SUBMIT, &invalid, &failed)
            && self.retire(QUERY, 6)
    }

    fn verify_stop(&mut self) -> bool {
        let stopped = [0x83, 0, 2, 0x82, 0x82, 0x18, 24, 1, 2];
        let update = request(EFFECT, 9, WRITE, b"set", 9);

        // 変更を止めても独立した照会は最終確定値を取得できる。
        self.send(STOP, &[0x81, 0x82, WRITE, 1], &stopped)
            && self.send(SUBMIT, &update, &[0x83, 1, 0, NULL])
            && self.read(7, 8)
    }

    fn verify_both_closed(&mut self) -> bool {
        let stopped = [0x83, 0, 2, 0x82, 0x82, 20, 1, 2];
        let fresh = request(QUERY, 8, READ, b"get", 0);

        // 旧要求に残る2回目の返却枠も、新しい要求も利用できない。
        self.send(STOP, &[0x81, 0x82, READ, 1], &stopped)
            && self.send(CONTROL_STATUS, &[0x81, 0x82, 20, 1], &stopped)
            && self.read(7, NULL)
            && self.retire(QUERY, 7)
            && self.send(SUBMIT, &fresh, &[0x83, 1, 0, NULL])
    }
}

pub(super) fn verify(channel: Channel) -> bool {
    // 通番1は起動時の STATUS で使用済み。
    let mut session = Session { channel, sequence: 1 };
    let previous = request(EFFECT, 1, WRITE, b"add", 7);
    if !channel.rejects_other_boot(SUBMIT, &previous)
        || !channel.rejects_other_boot(STOP, &[0x81, 0x82, WRITE, 1])
    {
        return false;
    }
    session.verify_update()
        && session.verify_denials()
        && session.verify_private_version()
        && session.verify_position_fault()
        && session.verify_stop()
        && session.verify_both_closed()
        && report(b"IPM signed effect verified\n")
}
