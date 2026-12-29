//! Platform side of the boot media connection. Resolve relative sectors here
//! so no client-selected offset can cross a validated partition boundary.
use super::*;
use mnu_abi::boot_media::{self as wire, SECTOR_BYTES};
use mochios_boot_selection::gpt_identity::{PartitionRange, SectorReader, boot_partitions};

use mnu_abi::boot::{
    BOOT_FEATURE_BOOT_ESP_GUID, BOOT_FEATURE_SYSTEM_SLOT, BOOT_SYSTEM_SLOT_A, BOOT_SYSTEM_SLOT_B,
    BOOT_SYSTEM_SLOT_LEGACY,
};
use mochios_boot_selection::{
    Slot,
    gpt_identity::{UpdateLayout, UpdateTarget, find_update_layout},
};

#[derive(Clone, Copy)]
struct Layout {
    system: PartitionRange,
    data: PartitionRange,
    update: Option<(Slot, UpdateLayout, [u8; 16], u64)>,
}
static LAYOUT: spin::Once<Result<Layout, i32>> = spin::Once::new();

struct Reader;
impl SectorReader for Reader {
    type Error = i32;
    fn read_sector(&mut self, lba: u64, output: &mut [u8; 512]) -> Result<(), i32> {
        access(0, lba, output, false)
    }
}

fn access(id: u32, lba: u64, bytes: &mut [u8], write: bool) -> Result<(), i32> {
    if bytes.is_empty() || bytes.len() % SECTOR_BYTES != 0 {
        return Err(EINVAL);
    }
    let mut guard = CLIENT.lock();
    let client = guard.as_mut().ok_or(ENXIO)?;
    let block = scoped_storage::block(client, id).ok_or(ENXIO)?;
    if write && block.features & MDRIVER_DEVICE_FEATURE_BLOCK_WRITE == 0 {
        return Err(EROFS);
    }
    // SAFETY: transfer is synchronous, the slice remains exclusively borrowed.
    match unsafe { transfer(client, block, lba, bytes.as_mut_ptr(), bytes.len(), write) } {
        0 => Ok(()),
        status => Err(status),
    }
}

fn layout() -> Result<Layout, i32> {
    *LAYOUT.call_once(|| {
        initialize_storage().map_err(|_| EIO)?;
        let block = CLIENT
            .lock()
            .as_ref()
            .and_then(|client| client.block)
            .ok_or(ENXIO)?;
        if block.logical_block_size != 512 {
            return Err(EINVAL);
        }
        let info = mnu::smp::boot_info().ok_or(ENXIO)?;
        let sectors = block.capacity_sectors;
        if info.feature_flags & BOOT_FEATURE_SYSTEM_SLOT == 0
            || info.system_slot == BOOT_SYSTEM_SLOT_LEGACY
        {
            let (system, data) = boot_partitions(&mut Reader, sectors).map_err(|_| EIO)?;
            return Ok(Layout {
                system,
                data,
                update: None,
            });
        }
        if info.feature_flags & BOOT_FEATURE_BOOT_ESP_GUID == 0 {
            return Err(ENXIO);
        }
        let (running, index) = match info.system_slot {
            BOOT_SYSTEM_SLOT_A => (Slot::A, 0),
            BOOT_SYSTEM_SLOT_B => (Slot::B, 1),
            _ => return Err(ENXIO),
        };
        let guid = info.boot_esp_guid;
        let table = find_update_layout(&mut Reader, sectors, guid)
            .map_err(|_| EIO)?
            .ok_or(ENXIO)?;
        Ok(Layout {
            system: table.system[index],
            data: table.data,
            update: Some((running, table, guid, sectors)),
        })
    })
}

fn control(bytes: &mut [u8]) -> Result<(), i32> {
    let request = mnu_abi::DeviceControlRequest::decode(bytes).ok_or(EINVAL)?;
    let op = request.operation;
    let id = request.device_id;
    if op == mnu_abi::STORAGE_CONTROL_OPEN_REGION
        && CLIENT
            .lock()
            .as_ref()
            .and_then(|client| client.block)
            .is_some_and(|boot| boot.device_id == id)
    {
        return Err(EROFS);
    }
    let reply = storage_control(op, id, request.arguments).map_err(|_| EIO)?;
    let response = mnu_abi::DeviceControlResponse {
        status: reply.status,
        device_id: reply.device_id,
        values: reply.values,
    };
    bytes.copy_from_slice(&response.encode());
    Ok(())
}

pub fn exchange(op: u64, frame: &mut [u8]) -> Result<(), i32> {
    let (word, bytes) = frame.split_at_mut_checked(8).ok_or(EINVAL)?;
    let lba = u64::from_le_bytes(word[..].try_into().map_err(|_| EINVAL)?);
    let (command, id) = wire::split(op);
    let empty = lba == 0 && bytes.is_empty();
    let value = match op {
        wire::IDENTIFY if empty => wire::volumes(layout()?.system.sectors(), true).ok_or(EINVAL)?,
        wire::DATA_SECTORS if empty => layout()?.data.sectors(),
        wire::SYSTEM_ORIGIN if empty => layout()?.system.first_lba,
        wire::DATA_ORIGIN if empty => layout()?.data.first_lba,
        wire::SYSTEM_READ | wire::DATA_READ | wire::DATA_WRITE => {
            let Layout { system, data, .. } = layout()?;
            let region = if op == wire::SYSTEM_READ {
                system
            } else {
                data
            };
            if lba
                .checked_add((bytes.len() / SECTOR_BYTES) as u64)
                .is_none_or(|end| end > region.sectors())
            {
                return Err(EINVAL);
            }
            access(
                0,
                region.first_lba.checked_add(lba).ok_or(EINVAL)?,
                bytes,
                op == wire::DATA_WRITE,
            )?;
            0
        }
        wire::DESCRIBE if lba == 0 && bytes.len() == UpdateLayout::DESCRIPTION_BYTES => {
            let (_, table, guid, capacity) = layout()?.update.ok_or(EROFS)?;
            if find_update_layout(&mut Reader, capacity, guid).map_err(|_| EIO)? != Some(table) {
                return Err(EROFS);
            }
            bytes.copy_from_slice(&table.describe(guid, capacity));
            0
        }
        wire::REGION_READ
        | wire::REGION_WRITE
        | wire::REGION_FLUSH
        | wire::STATE_READ
        | wire::STATE_WRITE => {
            let (running, table, guid, capacity) = layout()?.update.ok_or(EROFS)?;
            if op == wire::REGION_FLUSH {
                if !empty {
                    return Err(EINVAL);
                }
                let status = flush(0);
                if status != 0 {
                    return Err(status);
                }
                word.fill(0);
                return Ok(());
            }
            let write = matches!(op, wire::REGION_WRITE | wire::STATE_WRITE);
            let target = if matches!(op, wire::STATE_READ | wire::STATE_WRITE) {
                if lba > 1 || bytes.len() != SECTOR_BYTES {
                    return Err(EINVAL);
                }
                UpdateTarget::StateCopy(lba)
            } else {
                UpdateTarget::Image(lba)
            };
            let plan = table
                .resolve_update(running, target, (bytes.len() / SECTOR_BYTES) as u64, write)
                .ok_or(EROFS)?;
            if plan.revalidate
                && find_update_layout(&mut Reader, capacity, guid).map_err(|_| EIO)? != Some(table)
            {
                return Err(EROFS);
            }
            access(0, plan.sector, bytes, write)?;
            0
        }
        wire::CONTROL if lba == 0 => {
            control(bytes)?;
            0
        }
        _ if wire::is_region(id) && matches!(command, wire::REGION_READ | wire::REGION_WRITE) => {
            access(id, lba, bytes, command == wire::REGION_WRITE)?;
            0
        }
        _ if empty
            && (op == wire::DATA_FLUSH
                || (wire::is_region(id) && command == wire::REGION_FLUSH)) =>
        {
            let status = flush(id);
            if status != 0 {
                return Err(status);
            }
            0
        }
        _ => return Err(EINVAL),
    };
    word.copy_from_slice(&value.to_le_bytes());
    Ok(())
}
