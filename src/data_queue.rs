//! Data 専用のキュー。要求は常に一件。制御ページと DMA ページを分離する。

use super::*;
use crate::domain_hypercall::invoke_raw;

const DATA: *mut u8 = 0x30000 as *mut u8;
const CONTROL: *const [u64; 4] = 0x31000 as *const [u64; 4];
const SECTORS: u64 = 262144;
const REPORT: u64 = 0x4541_0123;

pub fn serve(
    info: &DomainBootInfo,
    requester: u16,
    resources: &[PciDeviceResource],
) -> Result<(), Error> {
    if requester != 0x18 || DMA_END > info.device_window_start {
        return Err(Error::InvalidConfiguration);
    }
    let transport = discover_transport(info, requester, resources)?;
    reset_and_negotiate(transport.common, true)?;
    let capacity = transport.capacity.ok_or(Error::MissingCapability)?;
    if capacity.read_u32(0)? as u64 != SECTORS || capacity.read_u32(4)? != 0 {
        return Err(Error::InvalidConfiguration);
    }

    // 通知前にキューを空にし、完了は used ring から取得する。
    prepare_queue_memory(REQUEST_GPA);
    unsafe {
        write_volatile(AVAILABLE_GPA as *mut u16, 1);
        write_volatile((AVAILABLE_GPA + 2) as *mut u16, 0);
    }
    let offset = configure_queue(transport.common, REQUEST_GPA)?;
    set_status_bits(transport.common, DEVICE_STATUS_DRIVER_OK)?;
    let mut index = 0u16;
    loop {
        // 発行時の起動番号を保持し、完了時に制御ページを読み直さない。
        let [serial, lba, command, epoch] = unsafe { read_volatile(CONTROL) };
        if epoch == 0 {
            return Err(Error::InvalidConfiguration);
        }

        let size = prepare(lba, command)?;
        let slot = u64::from(index % QUEUE_SIZE);
        index = index.wrapping_add(1);
        unsafe {
            write_volatile((AVAILABLE_GPA + 4 + slot * 2) as *mut u16, 0);
            fence(Ordering::Release);
            write_volatile((AVAILABLE_GPA + 2) as *mut u16, index);
        }
        fence(Ordering::SeqCst);
        notify_queue(transport, offset)?;
        let read = command >> 32 == 1;
        let success = wait(info, index, slot, if read { size + 1 } else { 1 });
        if success && read {
            unsafe { core::ptr::copy_nonoverlapping(DATA_GPA as *const u8, DATA, size as usize) };
            #[cfg(any(feature = "domain-readback-test", feature = "domain-disclosure-test"))]
            change_test_response(serial, lba, size);
        }
        // 次の許可まで専用 VM を休止する。
        let result =
            unsafe { invoke_raw(info.hypervisor_backend, REPORT, serial, success as u64, epoch) };
        if !success || result != HYPERCALL_SUCCESS {
            return Err(Error::IoFailed);
        }
    }
}

// 試験用 VM の応答だけを変更する。媒体と完了報告は正常なままにする。
#[cfg(any(feature = "domain-readback-test", feature = "domain-disclosure-test"))]
fn change_test_response(serial: u64, lba: u64, size: u32) {
    let target = if cfg!(feature = "domain-readback-test") { 15 } else { 16 };
    if serial == target && lba == SECTORS - 16 && size == 512 {
        // 確定前は末尾の余白、開示前は返却対象の先頭で照合を確認する。
        let offset = if target == 15 { 511 } else { 0 };
        unsafe {
            let byte = DATA.add(offset);
            write_volatile(byte, read_volatile(byte) ^ 1);
        }
    }
}

fn prepare(lba: u64, command: u64) -> Result<u32, Error> {
    let count = command as u32;
    let kind = match command >> 32 {
        4 if lba == 0 && count == 0 => 4,
        1 | 2 if (1..=8).contains(&count) && lba <= SECTORS - u64::from(count) => {
            (command >> 32) as u32 - 1
        }
        _ => return Err(Error::InvalidConfiguration),
    };
    let length = count * 512;
    let descriptors = DESCRIPTOR_GPA as *mut VirtqDescriptor;
    unsafe {
        write_volatile(
            REQUEST_GPA as *mut VirtioBlockRequest,
            VirtioBlockRequest {
                request_type: kind,
                reserved: 0,
                sector: lba,
            },
        );
        write_volatile(STATUS_GPA as *mut u8, 0xff);
        write_volatile(
            descriptors,
            VirtqDescriptor {
                address: 0,
                length: size_of::<VirtioBlockRequest>() as u32,
                flags: VIRTQ_DESC_F_NEXT,
                next: if kind == 4 { 2 } else { 1 },
            },
        );
        write_volatile(
            descriptors.add(1),
            VirtqDescriptor {
                address: DATA_GPA - REQUEST_GPA,
                length,
                flags: VIRTQ_DESC_F_NEXT | if kind == 0 { VIRTQ_DESC_F_WRITE } else { 0 },
                next: 2,
            },
        );
        if kind == 1 {
            core::ptr::copy_nonoverlapping(DATA, DATA_GPA as *mut u8, length as usize);
        }
    }
    Ok(length)
}

fn wait(info: &DomainBootInfo, index: u16, slot: u64, length: u32) -> bool {
    for _ in 0..4096 {
        if unsafe { read_volatile((USED_GPA + 2) as *const u16) } == index {
            fence(Ordering::Acquire);
            let used =
                unsafe { read_volatile((USED_GPA + 4 + slot * 8) as *const VirtqUsedElement) };
            let status = unsafe { read_volatile(STATUS_GPA as *const u8) };
            return used.id == 0 && used.length == length && status == VIRTIO_BLK_S_OK;
        }
        if unsafe { invoke(info.hypervisor_backend, HypercallNumber::Yield, 0, 0, 0) }
            != HYPERCALL_SUCCESS
        {
            return false;
        }
    }
    false
}
