pub(super) const HEADER: usize = 24;

// 世代番号が最大幅でも、移転を含む要求はフレームの本文に収まる。
pub(super) struct Body {
    bytes: [u8; 128 - HEADER],
    len: usize,
}

impl Body {
    pub(super) fn new(prefix: &[u8]) -> Self {
        Self { bytes: [0; 128 - HEADER], len: 0 }.append(prefix)
    }

    pub(super) fn append(mut self, bytes: &[u8]) -> Self {
        let end = self.len + bytes.len();
        self.bytes[self.len..end].copy_from_slice(bytes);
        self.len = end;
        self
    }

    // CBOR の符号なし整数は、値を表せる最短の幅で送る。
    pub(super) fn number(self, value: u64) -> Self {
        match value {
            0..=23 => self.append(&[value as u8]),
            24..=255 => self.append(&[0x18, value as u8]),
            256..=65535 => self.append(&[0x19]).append(&(value as u16).to_be_bytes()),
            65536..=4294967295 => self.append(&[0x1a]).append(&(value as u32).to_be_bytes()),
            _ => self.append(&[0x1b]).append(&value.to_be_bytes()),
        }
    }

    // 24 バイト以上の操作名は長さを次の 1 バイトに分ける。本文は最大 104 バイト。
    pub(super) fn operation(self, name: &[u8]) -> Self {
        let len = u8::try_from(name.len()).expect("operation exceeds frame");
        if len < 24 {
            self.append(&[0x60 + len]).append(name)
        } else {
            self.append(&[0x78, len]).append(name)
        }
    }

    pub(super) fn reference(self, id: u8, generation: u64) -> Self {
        self.append(&[0x82]).number(id.into()).number(generation)
    }
}

impl core::ops::Deref for Body {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub(super) fn header(kind: u8, size: u8, sequence: u8) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(b"EA01");
    bytes[4] = 1;
    bytes[8] = kind;
    bytes[12] = size;
    bytes[16] = sequence;
    bytes
}
