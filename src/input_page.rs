//! System 専用の読み取り位置。入力 VM の共有ページには書き戻さない。

use crate::domain_hypercall::invoke_raw;
use mnu::platform::DeviceControlResponse;
use mnu_abi::hypervisor::{
    DomainBootInfo, DOMAIN_FEATURE_FRAMEBUFFER, HYPERCALL_INVALID_ARGUMENT, HYPERCALL_UNSUPPORTED,
};
use mochios_mdriver_protocol::control::{
    MDRIVER_CONTROL_STATUS_BAD_STATE, MDRIVER_CONTROL_STATUS_END,
    MDRIVER_CONTROL_STATUS_OK, MDRIVER_CONTROL_STATUS_UNSUPPORTED_OPERATION,
};
use mochios_mdriver_protocol::input::{Page, Pair, Read};
use spin::mutex::Mutex;

static BACKEND: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const DESCRIBE: u64 = 0x4541_0127;

// 起動時に一度だけ登録し、device.input の権限確認後に読み取り位置を進める。
static CHANNEL: Mutex<Option<Channel>> = Mutex::new(None);

enum Channel {
    Single(&'static Page, u64),
    Dual([&'static Page; 2], Pair),
}

impl Channel {
    fn read(&mut self) -> Read {
        match self {
            Self::Single(page, cursor) => page.read(cursor),
            Self::Dual(pages, pair) => pair.read(*pages),
        }
    }
}

pub fn attach(info: &DomainBootInfo) -> bool {
    let address = unsafe { invoke_raw(info.hypervisor_backend, DESCRIBE, 0, 0, 0) };
    if matches!(address, HYPERCALL_UNSUPPORTED | HYPERCALL_INVALID_ARGUMENT) {
        BACKEND.store(info.hypervisor_backend, core::sync::atomic::Ordering::Release);
        return true;
    }
    if !valid_page(info, address, 0) {
        return false;
    }

    let mut channel = CHANNEL.lock();
    if channel.is_some() {
        return false;
    }

    // mBoot がこのページを恒等配置し、System 停止まで読み取り専用に維持する。
    let page = unsafe { &*(address as *const Page) };
    // 旧 mBoot は 2 枚目の問い合わせを拒否する。未承認のアドレスは使わない。
    let second = unsafe { invoke_raw(info.hypervisor_backend, DESCRIBE, 1, 0, 0) };
    let input = match second {
        HYPERCALL_UNSUPPORTED | HYPERCALL_INVALID_ARGUMENT => Channel::Single(page, 0),
        other if valid_page(info, other, 1) => {
            let peer = unsafe { &*(other as *const Page) };
            Channel::Dual([page, peer], Pair::default())
        }
        _ => return false,
    };
    *channel = Some(input);
    true
}

fn valid_page(info: &DomainBootInfo, address: u64, slot: u64) -> bool {
    const BYTES: u64 = core::mem::size_of::<Page>() as u64;

    // 共有画面の直後に送信元ごとに 1 ページを割り当てる。起動時の恒等配置は先頭 1 GiB。
    let Some(end) = address.checked_add(BYTES) else {
        return false;
    };
    let Some(limit) = info.device_window_start.checked_add(info.device_window_size) else {
        return false;
    };

    slot < 2
        && info.feature_flags & DOMAIN_FEATURE_FRAMEBUFFER != 0
        && info.framebuffer_size != 0
        && info.framebuffer_addr == info.device_window_start
        && info.framebuffer_addr.checked_add(info.framebuffer_size)
            .and_then(|end| end.checked_add(4095)).and_then(|end| (end & !4095).checked_add(slot * BYTES)) == Some(address)
        && address >= info.memory_size
        && address & (BYTES - 1) == 0
        && end <= limit
        && end <= 1 << 30
}

pub fn attached() -> bool {
    CHANNEL.lock().is_some()
}

// The host returns one bounded record, never a controller handle. Only
// device.input consumers can reach this ordinary (non-consent) event path.
fn poll_console(backend: u32) -> Option<Read> {
    let raw = unsafe { invoke_raw(backend, 0x4541_0172, 0, 0, 0) };
    match raw {
        HYPERCALL_UNSUPPORTED | HYPERCALL_INVALID_ARGUMENT => None,
        0 => Some(Read::Empty),
        _ if raw & 255 == 1 && raw >> 32 == 0 => {
            let flags = (raw >> 8) as u8;
            let x = (raw >> 16) as u8 as i32 - i32::from(flags & 16 != 0) * 256;
            let y = i32::from(flags & 32 != 0) * 256 - (raw >> 24) as u8 as i32;
            Some(Read::Event([1, x as u32 as u64 | ((y as u32 as u64) << 32), u64::from(flags & 7) << 32, 0]))
        }
        _ if raw & 255 == 2 && raw >> 17 == 0 => {
            let scan = (raw >> 8) as u8;
            let code = if raw >> 16 == 0 { scan & 127 } else {
                match scan & 127 {
                    0x1d => 97, 0x38 => 100, 0x47 => 102, 0x48 => 103, 0x49 => 104,
                    0x4b => 105, 0x4d => 106, 0x4f => 107, 0x50 => 108, 0x51 => 109,
                    0x52 => 110, 0x53 => 111, _ => return Some(Read::Empty),
                }
            };
            Some(Read::Event([2, u64::from(code) | (u64::from(scan & 128 == 0) << 32), 0, 0]))
        }
        _ => Some(Read::Lost),
    }
}

pub fn read() -> DeviceControlResponse {
    let mut channel = CHANNEL.lock();
    let (status, values) = match channel.as_mut().map(Channel::read)
        .or_else(|| poll_console(BACKEND.load(core::sync::atomic::Ordering::Acquire))) {
        None => (MDRIVER_CONTROL_STATUS_UNSUPPORTED_OPERATION, [0; 4]),
        Some(Read::Empty) => (MDRIVER_CONTROL_STATUS_END, [0; 4]),
        Some(Read::Lost) => (MDRIVER_CONTROL_STATUS_BAD_STATE, [0; 4]),
        Some(Read::Event(data)) => (MDRIVER_CONTROL_STATUS_OK, data),
    };
    DeviceControlResponse { status, device_id: 0, values }
}
