//! boot_effect.idl を使い、System から変更・照会・停止を順に検査する。
use super::operations::{Session, CONTROL_STATUS, NULL, READ, STOP, SUBMIT};
use super::{report, Body, Channel, EMPTY, QUERY};

const EFFECT: u8 = 22;
const WRITE: u8 = 23;
const GET: &[u8] = b"::ipm::Ops::get";
const SET: &[u8] = b"::ipm::Ops::set";
const ADD: &[u8] = b"::ipm::Ops::add";

impl Session {
    fn change(&mut self, serial: u8, authority: u8, name: &[u8], value: u8, accepted: bool) -> bool {
        let payload = self.request(EFFECT, serial, authority, name, [0, value]);
        let result = if accepted { [2, 1, 0, NULL] } else { [0, 2, 1, NULL] };
        let reply = self.reply(EFFECT, serial, &result);

        self.send(SUBMIT, &payload, &reply)
            && self.send(SUBMIT, &payload, &reply)
            && self.retire(EFFECT, serial)
    }

    fn read(&mut self, serial: u8, value: u8) -> bool {
        let payload = self.request(QUERY, serial, READ, GET, [0, 0]);
        let reply = self.reply(QUERY, serial, &[2, 1, 0, value]);
        self.send(SUBMIT, &payload, &reply)
    }

    fn verify_update(&mut self) -> bool {
        // 返却枠は2回分あるが、更新前の値は再送で開示できない。
        self.change(1, READ, ADD, 7, false)
            && self.check_previous(EFFECT, 2, WRITE, ADD, [0, 7])
            && self.change(2, WRITE, ADD, 7, true)
            && self.read(1, 7)
            && self.change(3, WRITE, SET, 8, true)
            && self.read(1, NULL)
            && self.retire(QUERY, 1)
            && self.read(2, 8)
            && self.retire(QUERY, 2)
    }

    fn verify_denials(&mut self) -> bool {
        // 操作制約、資源制約、起動設定の順に拒否を確認する。
        self.change(4, WRITE, SET, 16, false)
            && self.change(5, WRITE, b"::ipm::Ops::del", 0, false)
            && self.change(6, WRITE, b"::ipm::Ops::put", 9, false)
            && self.read(3, 8)
            && self.retire(QUERY, 3)
    }

    fn verify_private_version(&mut self) -> bool {
        let fresh = self.request(QUERY, 5, READ, GET, [0, 0]);
        let denied = self.reply(QUERY, 5, &[0, 2, 1, NULL]);

        // 旧版の再送と、非公開版への新規要求を区別する。再公開後も拒否記録は変わらない。
        self.read(4, 8)
            && self.change(7, WRITE, SET, 15, true)
            && self.read(4, NULL)
            && self.retire(QUERY, 4)
            && self.send(SUBMIT, &fresh, &denied)
            && self.change(8, WRITE, SET, 8, true)
            && self.send(SUBMIT, &fresh, &denied)
            && self.retire(QUERY, 5)
    }

    fn verify_position_fault(&mut self) -> bool {
        // 対象は1件だけ。範囲外の取得は評価エラーとして固定し、本文を返さない。
        let invalid = self.request(QUERY, 6, READ, GET, [1, 0]);
        let failed = self.reply(QUERY, 6, &[0, 2, 4, NULL]);

        self.send(SUBMIT, &invalid, &failed)
            && self.send(SUBMIT, &invalid, &failed)
            && self.retire(QUERY, 6)
    }

    fn stopped(&self, control: u8) -> Body {
        Body::new(&[0x83, 0, 2, 0x82]).reference(control, self.epoch).append(&[2])
    }

    fn verify_stop(&mut self) -> bool {
        let stop = Body::new(&[0x81]).reference(WRITE, self.epoch);
        let update = self.request(EFFECT, 9, WRITE, SET, [0, 9]);

        // 変更を止めても独立した照会は最終確定値を取得できる。
        self.send(STOP, &stop, &self.stopped(24))
            && self.send(SUBMIT, &update, EMPTY)
            && self.read(7, 8)
    }

    fn verify_both_closed(&mut self) -> bool {
        let stop = Body::new(&[0x81]).reference(READ, self.epoch);
        let status = Body::new(&[0x81]).reference(20, self.epoch);
        let stopped = self.stopped(20);
        let fresh = self.request(QUERY, 8, READ, GET, [0, 0]);

        // 旧要求に残る2回目の返却枠も、新しい要求も利用できない。
        self.send(STOP, &stop, &stopped)
            && self.send(CONTROL_STATUS, &status, &stopped)
            && self.read(7, NULL)
            && self.retire(QUERY, 7)
            && self.send(SUBMIT, &fresh, EMPTY)
    }
}

pub(super) fn verify(channel: Channel) -> bool {
    let mut session = Session::new(channel);
    let previous = session.request(EFFECT, 1, WRITE, ADD, [0, 7]);
    let stop = Body::new(&[0x81]).reference(WRITE, session.epoch);
    channel.rejects_other_boot(SUBMIT, &previous)
        && channel.rejects_other_boot(STOP, &stop)
        && session.reject_stale(EFFECT, WRITE, ADD, [0, 7])
        && session.verify_update()
        && session.verify_denials()
        && session.verify_private_version()
        && session.verify_position_fault()
        && session.verify_stop()
        && session.verify_both_closed()
        && report(b"IPM signed effect verified\n")
}
