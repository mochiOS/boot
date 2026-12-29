//! A development boot medium retained in RAM. Its Data writes
//! last for this boot, so the source image is safe to use in repeated trials.

use core::ops::Range;
use mnu::platform::{self, PlatformError};
use mochios_boot_selection::gpt_identity::{SectorReader, ram_boot_partitions};
#[cfg(arm64_boot_disk)]
core::arch::global_asm!(
    include_str!(concat!(env!("OUT_DIR"), "/arm64-boot-disk.S")),
    options(raw)
);

#[cfg(arm64_boot_disk)]
unsafe extern "C" {
    static mut __arm64_boot_disk_start: u8;
    static __arm64_boot_disk_end: u8;
}

use mnu_abi::boot_media::{self as wire, SECTOR_BYTES};

struct Disk {
    base: usize,
    system: Range<usize>,
    data: Range<usize>,
    slot: Option<mochios_boot_selection::Slot>,
}

static DISK: spin::Once<Disk> = spin::Once::new();

pub(super) fn selected_slot() -> Option<mochios_boot_selection::Slot> {
    DISK.get()?.slot
}

struct ImageReader<'a>(&'a [u8]);

impl SectorReader for ImageReader<'_> {
    type Error = ();

    fn read_sector(&mut self, lba: u64, output: &mut [u8; SECTOR_BYTES]) -> Result<(), ()> {
        let range = checked_range(lba, SECTOR_BYTES, self.0.len()).ok_or(())?;
        output.copy_from_slice(&self.0[range]);
        Ok(())
    }
}

#[cfg(arm64_boot_disk)]
pub(super) fn install_embedded() -> bool {
    let base = core::ptr::addr_of_mut!(__arm64_boot_disk_start) as usize;
    let end = core::ptr::addr_of!(__arm64_boot_disk_end) as usize;
    // SAFETY: The linker owns this initialized region for the lifetime of the kernel.
    unsafe { install(base, end - base) }
}

/// The range must be uniquely owned, writable RAM retained for this boot.
pub(super) unsafe fn install(base: usize, length: usize) -> bool {
    if length == 0 || length % SECTOR_BYTES != 0 || length > isize::MAX as usize {
        return false;
    }
    // SAFETY: The caller owns the range and callbacks are still unpublished.
    let bytes = unsafe { core::slice::from_raw_parts(base as *const u8, length) };
    let Ok((system, data, slot)) =
        ram_boot_partitions(&mut ImageReader(bytes), (length / SECTOR_BYTES) as u64)
    else {
        return false;
    };
    let range = |part: mochios_boot_selection::gpt_identity::PartitionRange| {
        let size = usize::try_from(part.sectors())
            .ok()?
            .checked_mul(SECTOR_BYTES)?;
        checked_range(part.first_lba, size, length)
    };
    let (Some(system), Some(data)) = (range(system), range(data)) else {
        return false;
    };
    DISK.call_once(|| Disk {
        base,
        system,
        data,
        slot,
    });
    platform::install(&PLATFORM).is_ok() && mnu::cext::bind_platform(exchange).is_ok()
}

fn checked_range(lba: u64, length: usize, capacity: usize) -> Option<Range<usize>> {
    if length == 0 || length % SECTOR_BYTES != 0 {
        return None;
    }
    let start = usize::try_from(lba).ok()?.checked_mul(SECTOR_BYTES)?;
    let end = start.checked_add(length)?;
    (end <= capacity).then_some(start..end)
}

// The transport owns a single retained image. Never expose a whole-image write.
static ACCESS: spin::Mutex<()> = spin::Mutex::new(());

fn exchange(op: u64, frame: &mut [u8]) -> Result<(), i32> {
    let disk = DISK.get().ok_or(-6)?;
    let (word, bytes) = frame.split_at_mut_checked(8).ok_or(-22)?;
    let lba = u64::from_le_bytes(word[..].try_into().map_err(|_| -22)?);
    let empty = bytes.is_empty() && lba == 0;
    let result = match op {
        wire::IDENTIFY if empty => {
            wire::volumes((disk.system.len() / SECTOR_BYTES) as u64, true).ok_or(-22)?
        }
        wire::DATA_SECTORS if empty => (disk.data.len() / SECTOR_BYTES) as u64,
        wire::SYSTEM_ORIGIN if empty => (disk.system.start / SECTOR_BYTES) as u64,
        wire::DATA_ORIGIN if empty => (disk.data.start / SECTOR_BYTES) as u64,
        wire::DATA_FLUSH if empty => 0,
        wire::SYSTEM_READ | wire::DATA_READ | wire::DATA_WRITE => {
            let region = if op == wire::SYSTEM_READ {
                &disk.system
            } else {
                &disk.data
            };
            let range = checked_range(lba, bytes.len(), region.len()).ok_or(-22)?;
            let _guard = ACCESS.lock();
            // SAFETY: install retained this RAM, the range is bounded and ACCESS
            // excludes simultaneous references to the region.
            let media = unsafe {
                core::slice::from_raw_parts_mut(
                    (disk.base + region.start + range.start) as *mut u8,
                    bytes.len(),
                )
            };
            if op == wire::DATA_WRITE {
                media.copy_from_slice(bytes);
            } else {
                bytes.copy_from_slice(media);
            }
            0
        }
        _ => return Err(-38),
    };
    word.copy_from_slice(&result.to_le_bytes());
    Ok(())
}

static PLATFORM: platform::PlatformOps = platform::PlatformOps {
    display_info: || Err(PlatformError::Unsupported),
    display_transfer_limit: || Err(PlatformError::Unsupported),
    present_display: |_, _, _, _, _| Err(PlatformError::Unsupported),
    commit_display: |_, _, _, _| Err(PlatformError::Unsupported),
    device_control: |_, _, _, _| Err(PlatformError::Unsupported),
};
