//! Platform side of the boot media connection. Resolve relative sectors here
//! so no client-selected offset can cross a validated partition boundary.
use super::*;
use mochios_boot_selection::gpt_identity::{PartitionRange, SectorReader, boot_partitions};

use mnu_abi::boot::{
    BOOT_FEATURE_BOOT_ESP_GUID, BOOT_FEATURE_SYSTEM_SLOT, BOOT_SYSTEM_SLOT_A, BOOT_SYSTEM_SLOT_B,
    BOOT_SYSTEM_SLOT_LEGACY,
};
use mochios_boot_selection::{
    Slot,
    gpt_identity::{UpdateLayout, find_update_layout},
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
    if bytes.is_empty() || bytes.len() % 512 != 0 {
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
    if bytes.len() != 40 || bytes[2..4] != [0; 2] {
        return Err(EINVAL);
    }
    let op = u16::from_le_bytes([bytes[0], bytes[1]]);
    let id = u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| EINVAL)?);
    let mut args = [0; 4];
    for (arg, field) in args.iter_mut().zip(bytes[8..].chunks_exact(8)) {
        *arg = u64::from_le_bytes(field.try_into().map_err(|_| EINVAL)?);
    }
    if op == mnu_abi::STORAGE_CONTROL_OPEN_REGION
        && CLIENT
            .lock()
            .as_ref()
            .and_then(|client| client.block)
            .is_some_and(|boot| boot.device_id == id)
    {
        return Err(EROFS);
    }
    let reply = storage_control(op, id, args).map_err(|_| EIO)?;
    bytes[..4].copy_from_slice(&reply.status.to_le_bytes());
    bytes[4..8].copy_from_slice(&reply.device_id.to_le_bytes());
    for (field, value) in bytes[8..].chunks_exact_mut(8).zip(reply.values) {
        field.copy_from_slice(&value.to_le_bytes());
    }
    Ok(())
}

pub fn exchange(op: u64, frame: &mut [u8]) -> Result<(), i32> {
    let (word, bytes) = frame.split_at_mut_checked(8).ok_or(EINVAL)?;
    let lba = u64::from_le_bytes(word[..].try_into().map_err(|_| EINVAL)?);
    let id = (op >> 32) as u32;
    let empty = lba == 0 && bytes.is_empty();
    let value = match op {
        1 if empty => {
            u64::from(u32::try_from(layout()?.system.sectors()).map_err(|_| EINVAL)?) | (1 << 32)
        }
        6 if empty => layout()?.data.sectors(),
        7 if empty => layout()?.system.first_lba,
        8 if empty => layout()?.data.first_lba,
        2..=4 => {
            let Layout { system, data, .. } = layout()?;
            let region = if op == 2 { system } else { data };
            if lba
                .checked_add((bytes.len() / 512) as u64)
                .is_none_or(|end| end > region.sectors())
            {
                return Err(EINVAL);
            }
            access(
                0,
                region.first_lba.checked_add(lba).ok_or(EINVAL)?,
                bytes,
                op == 4,
            )?;
            0
        }
        20 if lba == 0 && bytes.len() == UpdateLayout::DESCRIPTION_BYTES => {
            let (_, table, guid, capacity) = layout()?.update.ok_or(EROFS)?;
            if find_update_layout(&mut Reader, capacity, guid).map_err(|_| EIO)? != Some(table) {
                return Err(EROFS);
            }
            bytes.copy_from_slice(&table.describe(guid, capacity));
            0
        }
        17..=19 | 21 | 22 => {
            let (running, table, guid, capacity) = layout()?.update.ok_or(EROFS)?;
            if op == 19 {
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
            let write = matches!(op, 18 | 22);
            let state = matches!(op, 21 | 22);
            let sector = if state {
                if lba > 1 || bytes.len() != 512 {
                    return Err(EINVAL);
                }
                table.state.first_lba.checked_add(lba * 8).ok_or(EINVAL)?
            } else {
                if (table.state.first_lba..=table.state.last_lba).contains(&lba) {
                    return Err(EROFS);
                }
                lba
            };
            if !table.allows_update(running, sector, (bytes.len() / 512) as u64, write) {
                return Err(EROFS);
            }
            // Revalidate at each image boundary and before publishing either state copy.
            if write
                && (state
                    || table
                        .boot
                        .iter()
                        .chain(table.system.iter())
                        .any(|p| p.first_lba == sector))
                && find_update_layout(&mut Reader, capacity, guid).map_err(|_| EIO)? != Some(table)
            {
                return Err(EROFS);
            }
            access(0, sector, bytes, write)?;
            0
        }
        16 if lba == 0 => {
            control(bytes)?;
            0
        }
        _ if id & 0x8000_0000 != 0 && matches!(op as u32, 17 | 18) => {
            access(id, lba, bytes, op as u32 == 18)?;
            0
        }
        _ if empty && (op == 5 || (id & 0x8000_0000 != 0 && op as u32 == 19)) => {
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
