//! 2 台の通常入力を System で統合する。読み取り位置と押下状態は送信元ごとに保持する。

use super::{Page, Read};

#[derive(Default)]
struct Source {
    cursor: u64,
    keys: u128,
    buttons: u64,
    releasing: bool,
}

#[derive(Default)]
pub struct Pair {
    sources: [Source; 2],
    next: usize,
}

impl Pair {
    pub fn read(&mut self, pages: [&Page; 2]) -> Read {
        // 一方の書き込みが続いても、もう一方に必ず読み取りの機会を与える。
        for _ in 0..2 {
            let index = self.next;
            self.next ^= 1;
            let [first, second] = &mut self.sources;
            let (source, peer) = if index == 0 { (first, second) } else { (second, first) };
            if let Some(event) = source.poll(pages[index], peer) {
                return Read::Event(event);
            }
        }
        Read::Empty
    }
}

impl Source {
    fn poll(&mut self, page: &Page, peer: &Self) -> Option<[u64; 4]> {
        if self.releasing {
            return self.release(peer);
        }
        match page.read(&mut self.cursor) {
            Read::Empty => None,
            Read::Event([1, xy, wheel, 0]) if wheel >> 32 <= 7 => {
                self.buttons = wheel >> 32;
                Some([1, xy, wheel | (peer.buttons << 32), 0])
            }
            Read::Event([2, key, 0, 0]) if (1..=127).contains(&(key as u32)) && key >> 32 <= 2 => {
                self.key(key, peer)
            }
            Read::Lost | Read::Event(_) => self.release(peer),
        }
    }

    fn key(&mut self, key: u64, peer: &Self) -> Option<[u64; 4]> {
        let bit = 1u128 << (key as u32);
        let held = self.keys & bit != 0;
        match key >> 32 {
            0 if held => self.keys &= !bit,
            1 if !held => self.keys |= bit,
            2 if held => return Some([2, key, 0, 0]),
            _ => return None,
        }
        (peer.keys & bit == 0).then_some([2, key, 0, 0])
    }

    // 欠落した送信元だけを解放する。相手が押しているキーは押下中のままにする。
    fn release(&mut self, peer: &Self) -> Option<[u64; 4]> {
        self.keys &= !peer.keys;
        self.releasing = self.keys != 0;
        let buttons = core::mem::take(&mut self.buttons);
        if buttons & !peer.buttons != 0 {
            return Some([1, 0, peer.buttons << 32, 0]);
        }
        if self.keys == 0 {
            return None;
        }
        let code = self.keys.trailing_zeros();
        self.keys &= self.keys - 1;
        self.releasing = self.keys != 0;
        Some([2, u64::from(code), 0, 0])
    }
}
