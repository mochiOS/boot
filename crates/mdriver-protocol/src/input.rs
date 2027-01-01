//! 入力 VM が書く一方向のページ。通番は System 側の読み取り位置と独立している。

use core::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

mod pair;
pub use pair::Pair;

pub const READ_EVENTS: u16 = 32;
const SLOTS: usize = 127;

#[repr(C)]
struct Record {
    serial: AtomicU64,
    kind: AtomicU32,
    values: [AtomicU32; 4],
    reserved: AtomicU32,
}

#[repr(C)]
pub struct Page {
    head: AtomicU64,
    reserved: [AtomicU64; 3],
    entries: [Record; SLOTS],
}

const _: () = assert!(core::mem::size_of::<Page>() == 4096);

#[derive(Debug, Eq, PartialEq)]
pub enum Read {
    Empty,
    Lost,
    Event([u64; 4]),
}

impl Page {
    pub fn read(&self, cursor: &mut u64) -> Read {
        let head = self.head.load(Ordering::Acquire);
        // 通番の巻き戻しで古い入力を再送しない。欠落時は押下状態の解放を呼び出し元に委ねる。
        if head < *cursor || head - *cursor > SLOTS as u64
            || self.reserved.iter().any(|word| word.load(Ordering::Relaxed) != 0)
        {
            *cursor = head.max(*cursor);
            return Read::Lost;
        }

        if head == *cursor {
            return Read::Empty;
        }

        let serial = *cursor + 1;
        let entry = &self.entries[(*cursor % SLOTS as u64) as usize];
        let Some(event) = entry.snapshot(serial) else {
            *cursor = head;
            return Read::Lost;
        };

        *cursor = serial;
        Read::Event(event)
    }
}

impl Record {
    fn snapshot(&self, serial: u64) -> Option<[u64; 4]> {
        if self.serial.load(Ordering::Acquire) != serial {
            return None;
        }

        let kind = self.kind.load(Ordering::Relaxed);
        let [a, b, c, d] = self.values.each_ref().map(|v| u64::from(v.load(Ordering::Relaxed)));
        let reserved = self.reserved.load(Ordering::Relaxed);

        // Linux は上書き前に通番をゼロにする。読み取りの前後で同じ通番を確認する。
        fence(Ordering::Acquire);
        if self.serial.load(Ordering::Relaxed) != serial || reserved != 0 {
            return None;
        }

        Some([u64::from(kind), a | b << 32, c | d << 32, 0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> Page {
        Page {
            head: AtomicU64::new(0),
            reserved: Default::default(),
            entries: core::array::from_fn(|_| Record {
                serial: AtomicU64::new(0),
                kind: AtomicU32::new(0),
                values: Default::default(),
                reserved: AtomicU32::new(0),
            }),
        }
    }

    fn put(p: &Page, kind: u32, values: [u32; 4]) {
        let index = p.head.load(Ordering::Relaxed) as usize;
        let entry = &p.entries[index];
        entry.kind.store(kind, Ordering::Relaxed);
        for (field, value) in entry.values.iter().zip(values) {
            field.store(value, Ordering::Relaxed);
        }
        entry.serial.store(index as u64 + 1, Ordering::Release);
        p.head.store(index as u64 + 1, Ordering::Release);
    }

    #[test]
    fn two_keyboards_hold_the_same_modifier_independently() {
        let (a, b) = (page(), page());
        let mut pair = Pair::default();
        put(&a, 2, [42, 1, 0, 0]);
        put(&b, 2, [42, 1, 0, 0]);
        assert_eq!(pair.read([&a, &b]), Read::Event([2, 42 | 1 << 32, 0, 0]));
        assert_eq!(pair.read([&a, &b]), Read::Empty);
        put(&a, 2, [42, 0, 0, 0]);
        assert_eq!(pair.read([&a, &b]), Read::Empty);
        put(&b, 2, [42, 0, 0, 0]);
        assert_eq!(pair.read([&a, &b]), Read::Event([2, 42, 0, 0]));
    }

    #[test]
    fn losing_one_source_keeps_the_other_pointer_active() {
        let (a, b) = (page(), page());
        let mut pair = Pair::default();
        put(&a, 1, [1, 0, 0, 1]);
        put(&a, 2, [29, 1, 0, 0]);
        put(&b, 1, [2, 0, 0, 2]);
        assert_eq!(pair.read([&a, &b]), Read::Event([1, 1, 1 << 32, 0]));
        assert_eq!(pair.read([&a, &b]), Read::Event([1, 2, 3 << 32, 0]));
        assert_eq!(pair.read([&a, &b]), Read::Event([2, 29 | 1 << 32, 0, 0]));
        a.head.store(0, Ordering::Release);
        assert_eq!(pair.read([&a, &b]), Read::Event([1, 0, 2 << 32, 0]));
        assert_eq!(pair.read([&a, &b]), Read::Event([2, 29, 0, 0]));
        put(&b, 1, [0, 0, 0, 0]);
        assert_eq!(pair.read([&a, &b]), Read::Event([1, 0, 0, 0]));
    }

    #[test]
    fn matches_linux_input_page_layout() {
        use core::mem::{offset_of, size_of};

        assert_eq!(size_of::<Page>(), 4096);
        assert_eq!(offset_of!(Page, head), 0);
        assert_eq!(offset_of!(Page, entries), 32);
        assert_eq!(size_of::<Record>(), 32);
        assert_eq!(offset_of!(Record, serial), 0);
        assert_eq!(offset_of!(Record, kind), 8);
        assert_eq!(offset_of!(Record, values), 12);
        assert_eq!(offset_of!(Record, reserved), 28);
    }

    #[test]
    fn preserves_both_halves_of_signed_pointer_reports() {
        let p = page();
        let entry = &p.entries[0];
        entry.kind.store(1, Ordering::Relaxed);
        for (word, value) in entry.values.iter().zip([-1, i32::MIN, -2, 7]) {
            word.store(value as u32, Ordering::Relaxed);
        }
        entry.serial.store(1, Ordering::Release);
        p.head.store(1, Ordering::Release);

        let mut cursor = 0;
        assert_eq!(p.read(&mut cursor), Read::Event([1, 0x8000_0000_ffff_ffff, 0x7_ffff_fffe, 0]));
        assert_eq!(p.read(&mut cursor), Read::Empty);
    }

    #[test]
    fn reserved_header_never_replays_a_discarded_event() {
        let p = page();
        let mut cursor = 0;
        for (index, word) in p.reserved.iter().enumerate() {
            let serial = index as u64 + 1;
            word.store(1 << 63, Ordering::Relaxed);
            p.entries[index].serial.store(serial, Ordering::Release);
            p.head.store(serial, Ordering::Release);
            assert_eq!(p.read(&mut cursor), Read::Lost);
            word.store(0, Ordering::Relaxed);
            assert_eq!(p.read(&mut cursor), Read::Empty);
        }
    }

    #[test]
    fn distinguishes_a_full_page_from_overrun_and_resumes_at_the_next_commit() {
        let p = page();
        let mut cursor = 0;
        p.entries[0].kind.store(1, Ordering::Relaxed);
        p.entries[0].serial.store(1, Ordering::Release);
        p.head.store(127, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Event([1, 0, 0, 0]));

        p.head.store(129, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        assert_eq!(cursor, 129);
        p.entries[2].kind.store(1, Ordering::Relaxed);
        p.entries[2].serial.store(130, Ordering::Release);
        p.head.store(130, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Event([1, 0, 0, 0]));
    }

    #[test]
    fn refuses_a_slot_being_reused_before_the_head_advances() {
        let p = page();
        let mut cursor = 0;
        p.head.store(127, Ordering::Release);
        p.entries[0].serial.store(128, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        assert_eq!(cursor, 127);
        p.head.store(126, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        assert_eq!(cursor, 127);
    }

    #[test]
    fn consumes_each_committed_record_once() {
        let p = page();
        let mut cursor = 0;
        assert_eq!(p.read(&mut cursor), Read::Empty);
        for seq in 1..=300 {
            let slot = &p.entries[(seq - 1) % SLOTS];
            slot.kind.store(2, Ordering::Relaxed);
            slot.values[0].store(30, Ordering::Relaxed);
            slot.values[1].store(1, Ordering::Relaxed);
            slot.serial.store(seq as u64, Ordering::Release);
            p.head.store(seq as u64, Ordering::Release);
            assert_eq!(p.read(&mut cursor), Read::Event([2, 30 | (1 << 32), 0, 0]));
            assert_eq!(p.read(&mut cursor), Read::Empty);
        }
    }

    #[test]
    fn drops_incomplete_overwritten_and_rewound_entries() {
        let p = page();
        let mut cursor = 0;
        p.head.store(1, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        p.entries[1].serial.store(2, Ordering::Release);
        p.entries[1].reserved.store(1, Ordering::Relaxed);
        p.head.store(2, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        p.head.store(u64::MAX, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        p.head.store(0, Ordering::Release);
        assert_eq!(p.read(&mut cursor), Read::Lost);
        assert_eq!(cursor, u64::MAX);
    }
}
