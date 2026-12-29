//! Read-only evidence that an OS-visible GPT contains the ESP used by UEFI.
//! This is not, by itself, authorization to write the disk or boot state.

const SECTOR_BYTES: usize = 512;
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
const ESP_TYPE_GUID: [u8; 16] = [
    0xc1, 0x2a, 0x73, 0x28, 0xf8, 0x1f, 0x11, 0xd2, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
const SYSTEM_TYPE_GUID: [u8; 16] = *b"mochiOS\0\x80\0mPart\x01";
const DATA_TYPE_GUID: [u8; 16] = *b"mochiOS\0\x80\0mPart\x02";
const STATE_TYPE_GUID: [u8; 16] = *b"mochiOS\0\x80\0mPart\x03";
const BOOT_TYPE_GUID: [u8; 16] = *b"mochiOS\0\x80\0mPart\x04";

pub trait SectorReader {
    type Error;
    fn read_sector(&mut self, lba: u64, sector: &mut [u8; SECTOR_BYTES])
        -> Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EspMatch {
    pub partition_index: u32,
    pub first_lba: u64,
    pub last_lba: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionRange {
    pub partition_index: u32,
    pub first_lba: u64,
    pub last_lba: u64,
}

impl PartitionRange {
    pub const fn sectors(self) -> u64 {
        self.last_lba - self.first_lba + 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateLayout {
    pub esp: PartitionRange,
    pub boot: [PartitionRange; 2],
    pub system: [PartitionRange; 2],
    pub data: PartitionRange,
    pub state: PartitionRange,
}

/// Sector offsets of the two independently published Boot State records.
pub const STATE_COPY_SECTORS: [u64; 2] = [0, 8];

fn contains_state_copies(state: PartitionRange) -> bool {
    state.last_lba.checked_sub(state.first_lba)
        .is_some_and(|last| STATE_COPY_SECTORS.iter().all(|offset| *offset <= last))
}

/// Image offsets are absolute LBAs. State copies use a separate index space.
#[derive(Clone, Copy)]
pub enum UpdateTarget {
    Image(u64),
    StateCopy(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateAccess {
    pub sector: u64,
    pub revalidate: bool,
}

impl UpdateLayout {
    /// Both native and delegated media must recheck the selected GPT before
    /// writing an image header or publishing either state copy.
    pub fn resolve_update(
        &self,
        running: crate::Slot,
        target: UpdateTarget,
        sectors: u64,
        write: bool,
    ) -> Option<UpdateAccess> {
        let (sector, boundary) = match target {
            UpdateTarget::StateCopy(index) if sectors == 1 && contains_state_copies(self.state) => {
                let offset = STATE_COPY_SECTORS.get(usize::try_from(index).ok()?)?;
                (self.state.first_lba.checked_add(*offset)?, true)
            }
            UpdateTarget::StateCopy(_) => return None,
            UpdateTarget::Image(lba) => {
                if (self.state.first_lba..=self.state.last_lba).contains(&lba) {
                    return None;
                }
                let first = self.boot.iter().chain(self.system.iter()).any(|p| p.first_lba == lba);
                (lba, first)
            }
        };
        self.allows_update(running, sector, sectors, write)
            .then_some(UpdateAccess { sector, revalidate: write && boundary })
    }

    /// Trusted boot selection is the sole producer. Each range carries its
    /// partition index, inclusive start and inclusive end in little-endian order.
    pub const DESCRIPTION_BYTES: usize = 16 + 8 + 7 * 20;

    pub fn describe(&self, guid: [u8;16], capacity: u64) -> [u8; Self::DESCRIPTION_BYTES] {
        let mut bytes = [0; Self::DESCRIPTION_BYTES];
        bytes[..16].copy_from_slice(&guid);
        bytes[16..24].copy_from_slice(&capacity.to_le_bytes());
        let parts = [self.esp, self.boot[0], self.system[0], self.boot[1], self.system[1], self.data, self.state];
        for (part, field) in parts.into_iter().zip(bytes[24..].chunks_exact_mut(20)) {
            field[..4].copy_from_slice(&part.partition_index.to_le_bytes());
            field[4..12].copy_from_slice(&part.first_lba.to_le_bytes());
            field[12..].copy_from_slice(&part.last_lba.to_le_bytes());
        }
        bytes
    }

    pub fn from_description(bytes: &[u8], guid: [u8;16]) -> Option<Self> {
        if bytes.len() != Self::DESCRIPTION_BYTES || guid == [0;16] || bytes[..16] != guid {
            return None;
        }
        let capacity = le64(&bytes[16..24]);
        let mut parts = [PartitionRange { partition_index: 0, first_lba: 0, last_lba: 0 }; 7];
        for (i, field) in bytes[24..].chunks_exact(20).enumerate() {
            let part = PartitionRange {
                partition_index: le32(&field[..4]),
                first_lba: le64(&field[4..12]),
                last_lba: le64(&field[12..]),
            };
            if part.first_lba == 0 || part.first_lba > part.last_lba || part.last_lba >= capacity
                || parts[..i].iter().any(|other| other.partition_index == part.partition_index
                    || (part.first_lba <= other.last_lba && other.first_lba <= part.last_lba))
            {
                return None;
            }
            parts[i] = part;
        }
        if !contains_state_copies(parts[6]) { return None; }
        Some(Self { esp: parts[0], boot: [parts[1],parts[3]], system: [parts[2],parts[4]], data: parts[5], state: parts[6] })
    }

    /// Authorize a single operation on an already identified boot disk.
    /// Neither ESP contents nor the selected images or Data are exposed.
    pub fn allows_update(&self, running: crate::Slot, lba: u64, sectors: u64, _write: bool) -> bool {
        let Some(last) = sectors.checked_sub(1).and_then(|n| lba.checked_add(n)) else {
            return false;
        };
        let inactive = match running {
            crate::Slot::A => 1,
            crate::Slot::B => 0,
        };
        let within = |range: PartitionRange| lba >= range.first_lba && last <= range.last_lba;
        if within(self.state) {
            return sectors == 1 && STATE_COPY_SECTORS.contains(&(lba - self.state.first_lba));
        }
        within(self.boot[inactive]) || within(self.system[inactive])
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum MatchError<E> {
    Read(E),
    InvalidGpt,
    Ambiguous,
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().unwrap())
}
fn le64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().unwrap())
}

fn crc32(mut crc: u32, bytes: &[u8]) -> u32 {
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (0u32.wrapping_sub(crc & 1)));
        }
    }
    crc
}

fn canonical_guid(on_disk: &[u8]) -> [u8; 16] {
    let mut guid: [u8; 16] = on_disk.try_into().unwrap();
    guid[..4].reverse();
    guid[4..6].reverse();
    guid[6..8].reverse();
    guid
}

#[derive(Clone, Copy)]
struct GptHeader {
    first_usable: u64,
    last_usable: u64,
    table_lba: u64,
    entry_count: u32,
    entry_size: u32,
    table_bytes: u64,
    table_sectors: u64,
    table_crc: u32,
}

fn scan_gpt<R, F>(
    reader: &mut R,
    disk_sectors: u64,
    mut visit: F,
) -> Result<GptHeader, MatchError<R::Error>>
where
    R: SectorReader,
    F: FnMut(u32, &[u8]) -> Result<(), MatchError<R::Error>>,
{
    if disk_sectors < 68 {
        return Err(MatchError::InvalidGpt);
    }
    let mut sector = [0u8; SECTOR_BYTES];
    reader
        .read_sector(1, &mut sector)
        .map_err(MatchError::Read)?;
    if &sector[..8] != b"EFI PART" || le32(&sector[8..12]) != 0x0001_0000 {
        return Err(MatchError::InvalidGpt);
    }
    let header_size = le32(&sector[12..16]) as usize;
    if !(92..=SECTOR_BYTES).contains(&header_size)
        || le32(&sector[20..24]) != 0
        || le64(&sector[24..32]) != 1
        || le64(&sector[32..40]) != disk_sectors - 1
        || sector[56..72] == [0; 16]
    {
        return Err(MatchError::InvalidGpt);
    }
    let expected_header_crc = le32(&sector[16..20]);
    sector[16..20].fill(0);
    if !crc32(!0, &sector[..header_size]) != expected_header_crc {
        return Err(MatchError::InvalidGpt);
    }
    let entry_count = le32(&sector[80..84]);
    let entry_size = le32(&sector[84..88]);
    let table_bytes = (entry_count as u64)
        .checked_mul(entry_size as u64)
        .ok_or(MatchError::InvalidGpt)?;
    let header = GptHeader {
        first_usable: le64(&sector[40..48]),
        last_usable: le64(&sector[48..56]),
        table_lba: le64(&sector[72..80]),
        entry_count,
        entry_size,
        table_bytes,
        table_sectors: table_bytes.checked_add(511).ok_or(MatchError::InvalidGpt)? / 512,
        table_crc: le32(&sector[88..92]),
    };
    if header.first_usable >= header.last_usable
        || header.last_usable >= disk_sectors - 1
        || header.table_lba < 2
        || header
            .table_lba
            .checked_add(header.table_sectors)
            .is_none_or(|end| end > header.first_usable)
        || !(1..=4096).contains(&header.entry_count)
        || !(128..=512).contains(&header.entry_size)
        || header.entry_size % 8 != 0
    {
        return Err(MatchError::InvalidGpt);
    }

    let mut table_crc = !0;
    let mut entry = [0u8; 512];
    let mut entry_fill = 0usize;
    let mut entry_index = 0u32;
    for sector_index in 0..header.table_sectors {
        reader
            .read_sector(header.table_lba + sector_index, &mut sector)
            .map_err(MatchError::Read)?;
        let remaining = header.table_bytes - sector_index * 512;
        let valid = core::cmp::min(remaining, 512) as usize;
        table_crc = crc32(table_crc, &sector[..valid]);
        for &byte in &sector[..valid] {
            entry[entry_fill] = byte;
            entry_fill += 1;
            if entry_fill == header.entry_size as usize {
                if entry[..16] != [0; 16] {
                    let first_lba = le64(&entry[32..40]);
                    let last_lba = le64(&entry[40..48]);
                    if entry[16..32] == [0; 16]
                        || first_lba < header.first_usable
                        || last_lba > header.last_usable
                        || first_lba > last_lba
                    {
                        return Err(MatchError::InvalidGpt);
                    }
                    visit(entry_index, &entry[..header.entry_size as usize])?;
                }
                entry_index += 1;
                entry_fill = 0;
            }
        }
    }
    if entry_fill != 0 || entry_index != header.entry_count || !table_crc != header.table_crc {
        return Err(MatchError::InvalidGpt);
    }
    Ok(header)
}

/// Searches one disk. The caller must enumerate every disk and reject zero or
/// multiple matching disks; a cloned GPT must never silently select disk 0.
pub fn find_boot_esp<R: SectorReader>(
    reader: &mut R,
    disk_sectors: u64,
    boot_esp_guid: [u8; 16],
) -> Result<Option<EspMatch>, MatchError<R::Error>> {
    let mut matched = None;
    if boot_esp_guid == [0; 16] {
        return Err(MatchError::InvalidGpt);
    }
    scan_gpt(reader, disk_sectors, |entry_index, entry| {
        if canonical_guid(&entry[16..32]) == boot_esp_guid {
            if entry[..16] != ESP_TYPE {
                return Err(MatchError::InvalidGpt);
            }
            if matched.is_some() {
                return Err(MatchError::Ambiguous);
            }
            matched = Some(EspMatch {
                partition_index: entry_index,
                first_lba: le64(&entry[32..40]),
                last_lba: le64(&entry[40..48]),
            });
        }
        Ok(())
    })?;
    Ok(matched)
}

/// Admit the writable partition of a legacy boot disk with exactly one System
/// and one Data partition. Metadata and all other sectors stay read-only.
pub fn legacy_data_partition<R: SectorReader>(
    reader: &mut R,
    disk_sectors: u64,
) -> Result<PartitionRange, MatchError<R::Error>> {
    boot_partitions(reader, disk_sectors).map(|(_, data)| data)
}

/// Only publish the two extents after validating the complete partition table.
pub fn boot_partitions<R: SectorReader>(
    reader: &mut R,
    disk_sectors: u64,
) -> Result<(PartitionRange, PartitionRange), MatchError<R::Error>> {
    let mut esp = None;
    let mut system = None;
    let mut data = None;
    let header = scan_gpt(reader, disk_sectors, |index, entry| {
        let target = match canonical_guid(&entry[..16]) {
            ESP_TYPE_GUID => &mut esp,
            SYSTEM_TYPE_GUID => &mut system,
            DATA_TYPE_GUID if le64(&entry[48..56]) & (1 << 60) == 0 => &mut data,
            _ => return Err(MatchError::InvalidGpt),
        };
        if target.is_some() {
            return Err(MatchError::Ambiguous);
        }
        *target = Some(PartitionRange {
            partition_index: index,
            first_lba: le64(&entry[32..40]),
            last_lba: le64(&entry[40..48]),
        });
        Ok(())
    })?;
    let (Some(system), Some(data)) = (system, data) else {
        return Err(MatchError::InvalidGpt);
    };
    if let Some(esp) = esp {
        if [system, data].iter().any(|part| part.first_lba <= esp.last_lba && esp.first_lba <= part.last_lba) {
            return Err(MatchError::InvalidGpt);
        }
    }
    if system.first_lba <= data.last_lba && data.first_lba <= system.last_lba {
        return Err(MatchError::InvalidGpt);
    }
    if disk_sectors
        .checked_sub(1 + header.table_sectors)
        .is_none_or(|backup_table| header.last_usable >= backup_table)
    {
        return Err(MatchError::InvalidGpt);
    }
    Ok((system, data))
}

/// RAM media can select a stable slot, but cannot persist a trial attempt.
pub fn ram_boot_partitions<R: SectorReader>(
    reader: &mut R,
    disk_sectors: u64,
) -> Result<(PartitionRange, PartitionRange, Option<crate::Slot>), MatchError<R::Error>> {
    let mut esp = None;
    let mut count = 0;
    let header = scan_gpt(reader, disk_sectors, |_, entry| {
        count += 1;
        let kind = canonical_guid(&entry[..16]);
        if kind == ESP_TYPE_GUID && esp.replace(canonical_guid(&entry[16..32])).is_some() {
            return Err(MatchError::Ambiguous);
        }
        if kind == DATA_TYPE_GUID && le64(&entry[48..56]) & (1 << 60) != 0 {
            return Err(MatchError::InvalidGpt);
        }
        Ok(())
    })?;
    if count <= 3 {
        let (system, data) = boot_partitions(reader, disk_sectors)?;
        return Ok((system, data, None));
    }
    if count != 7 || disk_sectors.checked_sub(1 + header.table_sectors)
        .is_none_or(|backup| header.last_usable >= backup)
    {
        return Err(MatchError::InvalidGpt);
    }
    let guid = esp.ok_or(MatchError::InvalidGpt)?;
    let layout = find_update_layout(reader, disk_sectors, guid)?.ok_or(MatchError::InvalidGpt)?;
    let mut records = [[0; crate::RECORD_LEN]; 2];
    for (record, offset) in records.iter_mut().zip(STATE_COPY_SECTORS) {
        let mut sector = [0; SECTOR_BYTES];
        reader.read_sector(layout.state.first_lba + offset, &mut sector)
            .map_err(MatchError::Read)?;
        record.copy_from_slice(&sector[..crate::RECORD_LEN]);
    }
    let state = crate::newest_valid(&records[0], &records[1]).ok_or(MatchError::InvalidGpt)?;
    if state.pending().is_some() {
        return Err(MatchError::InvalidGpt);
    }
    let slot = state.active();
    let system = layout.system[usize::from(slot == crate::Slot::B)];
    Ok((system, layout.data, Some(slot)))
}

fn partition_name_eq(entry: &[u8], expected: &str) -> bool {
    let mut units = expected.bytes();
    for offset in (56..128).step_by(2) {
        let unit = u16::from_le_bytes([entry[offset], entry[offset + 1]]);
        match units.next() {
            Some(byte) if unit == u16::from(byte) => {}
            Some(_) => return false,
            None => return unit == 0,
        }
    }
    units.next().is_none()
}

/// Resolves the complete update layout only on the disk whose ESP identity
/// was supplied by UEFI. Names and type GUIDs are both part of the contract;
/// missing, duplicate, overlapping, or unexpected matches fail closed.
pub fn find_update_layout<R: SectorReader>(
    reader: &mut R,
    disk_sectors: u64,
    boot_esp_guid: [u8; 16],
) -> Result<Option<UpdateLayout>, MatchError<R::Error>> {
    if boot_esp_guid == [0; 16] {
        return Err(MatchError::InvalidGpt);
    }
    let mut parts: [Option<PartitionRange>; 7] = [None; 7];
    scan_gpt(reader, disk_sectors, |index, entry| {
        let type_guid = canonical_guid(&entry[..16]);
        let unique_guid = canonical_guid(&entry[16..32]);
        let slot = if unique_guid == boot_esp_guid {
            if type_guid != ESP_TYPE_GUID || !partition_name_eq(entry, "mochiOS ESP") {
                return Err(MatchError::InvalidGpt);
            }
            Some(0)
        } else {
            if type_guid == BOOT_TYPE_GUID && partition_name_eq(entry, "mochiOS Boot A") {
                Some(1)
            } else if type_guid == SYSTEM_TYPE_GUID && partition_name_eq(entry, "mochiOS System A")
            {
                Some(2)
            } else if type_guid == BOOT_TYPE_GUID && partition_name_eq(entry, "mochiOS Boot B") {
                Some(3)
            } else if type_guid == SYSTEM_TYPE_GUID && partition_name_eq(entry, "mochiOS System B")
            {
                Some(4)
            } else if type_guid == DATA_TYPE_GUID && partition_name_eq(entry, "mochiOS Data") {
                Some(5)
            } else if type_guid == STATE_TYPE_GUID && partition_name_eq(entry, "mochiOS Boot State")
            {
                Some(6)
            } else {
                None
            }
        };
        if let Some(slot) = slot {
            if parts[slot].is_some() {
                return Err(MatchError::Ambiguous);
            }
            parts[slot] = Some(PartitionRange {
                partition_index: index,
                first_lba: le64(&entry[32..40]),
                last_lba: le64(&entry[40..48]),
            });
        }
        Ok(())
    })?;
    if parts[0].is_none() {
        return Ok(None);
    }
    if parts.iter().any(Option::is_none) {
        return Err(MatchError::InvalidGpt);
    }
    let parts = parts.map(Option::unwrap);
    if !contains_state_copies(parts[6]) {
        return Err(MatchError::InvalidGpt);
    }
    for left in 0..parts.len() {
        for right in left + 1..parts.len() {
            if parts[left].first_lba <= parts[right].last_lba
                && parts[right].first_lba <= parts[left].last_lba
            {
                return Err(MatchError::InvalidGpt);
            }
        }
    }
    Ok(Some(UpdateLayout {
        esp: parts[0],
        boot: [parts[1], parts[3]],
        system: [parts[2], parts[4]],
        data: parts[5],
        state: parts[6],
    }))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec;
    use std::vec::Vec;

    const GUID: [u8; 16] = [
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];

    struct MemoryDisk(Vec<[u8; 512]>);
    impl SectorReader for MemoryDisk {
        type Error = ();
        fn read_sector(&mut self, lba: u64, sector: &mut [u8; 512]) -> Result<(), Self::Error> {
            *sector = *self.0.get(lba as usize).ok_or(())?;
            Ok(())
        }
    }

    fn finish_crcs(disk: &mut MemoryDisk) {
        let entry_count = le32(&disk.0[1][80..84]) as usize;
        let entry_size = le32(&disk.0[1][84..88]) as usize;
        let table_bytes = entry_count * entry_size;
        let mut checksum = !0;
        for offset in 0..table_bytes {
            checksum = crc32(
                checksum,
                &disk.0[2 + offset / 512][offset % 512..offset % 512 + 1],
            );
        }
        let table_crc = !checksum;
        disk.0[1][88..92].copy_from_slice(&table_crc.to_le_bytes());
        disk.0[1][16..20].fill(0);
        let header_crc = !crc32(!0, &disk.0[1][..92]);
        disk.0[1][16..20].copy_from_slice(&header_crc.to_le_bytes());
    }

    fn fixture_disk() -> MemoryDisk {
        let mut disk = MemoryDisk(vec![[0u8; 512]; 128]);
        let header = &mut disk.0[1];
        header[..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[32..40].copy_from_slice(&127u64.to_le_bytes());
        header[40..48].copy_from_slice(&34u64.to_le_bytes());
        header[48..56].copy_from_slice(&94u64.to_le_bytes());
        header[56] = 1;
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&4u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        add_esp(&mut disk, 0);
        finish_crcs(&mut disk);
        disk
    }

    fn add_esp(disk: &mut MemoryDisk, index: usize) {
        let entry = &mut disk.0[2][index * 128..(index + 1) * 128];
        entry[..16].copy_from_slice(&ESP_TYPE);
        let mut on_disk = GUID;
        on_disk[..4].reverse();
        on_disk[4..6].reverse();
        on_disk[6..8].reverse();
        entry[16..32].copy_from_slice(&on_disk);
        entry[32..40].copy_from_slice(&34u64.to_le_bytes());
        entry[40..48].copy_from_slice(&40u64.to_le_bytes());
    }

    fn on_disk_guid(mut guid: [u8; 16]) -> [u8; 16] {
        guid[..4].reverse();
        guid[4..6].reverse();
        guid[6..8].reverse();
        guid
    }

    fn add_partition(
        disk: &mut MemoryDisk,
        index: usize,
        type_guid: [u8; 16],
        unique_guid: [u8; 16],
        first_lba: u64,
        last_lba: u64,
        name: &str,
    ) {
        let byte_offset = index * 128;
        let sector = 2 + byte_offset / 512;
        let offset = byte_offset % 512;
        let entry = &mut disk.0[sector][offset..offset + 128];
        entry[..16].copy_from_slice(&on_disk_guid(type_guid));
        entry[16..32].copy_from_slice(&on_disk_guid(unique_guid));
        entry[32..40].copy_from_slice(&first_lba.to_le_bytes());
        entry[40..48].copy_from_slice(&last_lba.to_le_bytes());
        for (index, byte) in name.bytes().enumerate() {
            entry[56 + index * 2] = byte;
        }
    }

    fn layout_disk() -> MemoryDisk {
        let mut disk = MemoryDisk(vec![[0u8; 512]; 256]);
        let header = &mut disk.0[1];
        header[..8].copy_from_slice(b"EFI PART");
        header[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        header[12..16].copy_from_slice(&92u32.to_le_bytes());
        header[24..32].copy_from_slice(&1u64.to_le_bytes());
        header[32..40].copy_from_slice(&255u64.to_le_bytes());
        header[40..48].copy_from_slice(&34u64.to_le_bytes());
        header[48..56].copy_from_slice(&222u64.to_le_bytes());
        header[56] = 1;
        header[72..80].copy_from_slice(&2u64.to_le_bytes());
        header[80..84].copy_from_slice(&8u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        let specs = [
            (ESP_TYPE_GUID, GUID, 34, 39, "mochiOS ESP"),
            (BOOT_TYPE_GUID, [1; 16], 40, 59, "mochiOS Boot A"),
            (SYSTEM_TYPE_GUID, [2; 16], 60, 89, "mochiOS System A"),
            (BOOT_TYPE_GUID, [3; 16], 90, 109, "mochiOS Boot B"),
            (SYSTEM_TYPE_GUID, [4; 16], 110, 139, "mochiOS System B"),
            (DATA_TYPE_GUID, [5; 16], 140, 199, "mochiOS Data"),
            (STATE_TYPE_GUID, [6; 16], 200, 215, "mochiOS Boot State"),
        ];
        for (index, (kind, unique, first, last, name)) in specs.into_iter().enumerate() {
            add_partition(&mut disk, index, kind, unique, first, last, name);
        }
        finish_crcs(&mut disk);
        disk
    }

    #[test]
    fn ram_boot_requires_a_stable_record_and_uses_the_surviving_copy() {
        use crate::{BootRecord, Slot, RECORD_LEN};

        let mut disk = layout_disk();
        let initial = BootRecord::initial();
        disk.0[200][..RECORD_LEN].copy_from_slice(&initial.encode());
        let (system, data, slot) = ram_boot_partitions(&mut disk, 256).unwrap();
        assert_eq!((system.first_lba, data.first_lba, slot), (60, 140, Some(Slot::A)));

        let pending = initial.stage(Slot::B).unwrap();
        disk.0[208][..RECORD_LEN].copy_from_slice(&pending.encode());
        assert!(ram_boot_partitions(&mut disk, 256).is_err());
        disk.0[208][..RECORD_LEN].copy_from_slice(&initial.encode());
        disk.0[200][0] ^= 1;
        assert_eq!(ram_boot_partitions(&mut disk, 256).unwrap().2, Some(Slot::A));
        disk.0[208][0] ^= 1;
        assert!(ram_boot_partitions(&mut disk, 256).is_err());
    }

    #[test]
    fn legacy_boot_only_admits_a_distinct_writable_data_partition() {
        let mut disk = fixture_disk();
        disk.0[2].fill(0);
        add_partition(&mut disk, 0, SYSTEM_TYPE_GUID, [1; 16], 34, 40, "System");
        add_partition(&mut disk, 1, DATA_TYPE_GUID, [2; 16], 41, 80, "Data");
        finish_crcs(&mut disk);
        assert_eq!(
            legacy_data_partition(&mut disk, 128),
            Ok(PartitionRange { partition_index: 1, first_lba: 41, last_lba: 80 }),
        );
        assert_eq!(legacy_data_partition(&mut layout_disk(), 256), Err(MatchError::InvalidGpt));

        disk.0[2][128 + 55] = 0x10; // GPT read-only attribute, bit 60.
        finish_crcs(&mut disk);
        assert_eq!(legacy_data_partition(&mut disk, 128), Err(MatchError::InvalidGpt));

        disk.0[2][128 + 55] = 0;
        add_partition(&mut disk, 1, DATA_TYPE_GUID, [2; 16], 40, 80, "Data");
        finish_crcs(&mut disk);
        assert_eq!(legacy_data_partition(&mut disk, 128), Err(MatchError::InvalidGpt));
    }

    #[test]
    fn matches_canonical_uefi_guid_only_after_crc_checks() {
        let mut disk = fixture_disk();
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Ok(Some(EspMatch {
                partition_index: 0,
                first_lba: 34,
                last_lba: 40,
            }))
        );
        assert_eq!(find_boot_esp(&mut disk, 128, [9; 16]), Ok(None));
        disk.0[2][80] ^= 1;
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Err(MatchError::InvalidGpt)
        );
    }

    #[test]
    fn rejects_corrupt_header_wrong_type_duplicate_and_out_of_range() {
        let mut disk = fixture_disk();
        disk.0[1][32] ^= 1;
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Err(MatchError::InvalidGpt)
        );

        let mut disk = fixture_disk();
        disk.0[2][0] ^= 1;
        finish_crcs(&mut disk);
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Err(MatchError::InvalidGpt)
        );

        let mut disk = fixture_disk();
        add_esp(&mut disk, 1);
        finish_crcs(&mut disk);
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Err(MatchError::Ambiguous)
        );

        let mut disk = fixture_disk();
        disk.0[2][32..40].copy_from_slice(&1u64.to_le_bytes());
        finish_crcs(&mut disk);
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Err(MatchError::InvalidGpt)
        );
    }

    #[test]
    fn rejects_missing_identity_and_truncated_disk() {
        let mut disk = fixture_disk();
        assert_eq!(
            find_boot_esp(&mut disk, 128, [0; 16]),
            Err(MatchError::InvalidGpt)
        );
        assert_eq!(
            find_boot_esp(&mut disk, 100, GUID),
            Err(MatchError::InvalidGpt)
        );
        disk.0.truncate(2);
        assert_eq!(
            find_boot_esp(&mut disk, 128, GUID),
            Err(MatchError::Read(()))
        );
    }

    #[test]
    fn resolves_only_the_complete_non_overlapping_update_layout() {
        let mut disk = layout_disk();
        let layout = find_update_layout(&mut disk, 256, GUID).unwrap().unwrap();
        assert_eq!(layout.esp.first_lba, 34);
        assert_eq!(layout.boot.map(PartitionRange::sectors), [20, 20]);
        assert_eq!(layout.system.map(PartitionRange::sectors), [30, 30]);
        assert_eq!(layout.data.first_lba, 140);
        assert_eq!(layout.state.first_lba, 200);

        assert_eq!(find_update_layout(&mut disk, 256, [9; 16]), Ok(None));
    }

    #[test]
    fn short_state_partition_cannot_address_the_adjacent_inactive_image() {
        let mut disk = layout_disk();
        let mut layout = find_update_layout(&mut disk, 256, GUID).unwrap().unwrap();
        // State occupies 200..=207. The next sector belongs to Boot B.
        add_partition(&mut disk, 6, STATE_TYPE_GUID, [6; 16], 200, 207, "mochiOS Boot State");
        add_partition(&mut disk, 3, BOOT_TYPE_GUID, [3; 16], 208, 215, "mochiOS Boot B");
        finish_crcs(&mut disk);
        assert_eq!(find_update_layout(&mut disk, 256, GUID), Err(MatchError::InvalidGpt));
        assert!(ram_boot_partitions(&mut disk, 256).is_err());

        layout.state.last_lba = 207;
        layout.boot[1].first_lba = 208;
        layout.boot[1].last_lba = 215;
        assert_eq!(UpdateLayout::from_description(&layout.describe(GUID, 256), GUID), None);
        for write in [false, true] {
            assert_eq!(layout.resolve_update(crate::Slot::A, UpdateTarget::StateCopy(1), 1, write), None);
        }
    }

    #[test]
    fn update_layout_rejects_missing_duplicate_mistyped_and_overlapping_parts() {
        let mut disk = layout_disk();
        disk.0[3][2 * 128..2 * 128 + 16].fill(0);
        finish_crcs(&mut disk);
        assert_eq!(
            find_update_layout(&mut disk, 256, GUID),
            Err(MatchError::InvalidGpt)
        );

        let mut disk = layout_disk();
        add_partition(
            &mut disk,
            7,
            BOOT_TYPE_GUID,
            [7; 16],
            216,
            219,
            "mochiOS Boot A",
        );
        finish_crcs(&mut disk);
        assert_eq!(
            find_update_layout(&mut disk, 256, GUID),
            Err(MatchError::Ambiguous)
        );

        let mut disk = layout_disk();
        add_partition(
            &mut disk,
            1,
            DATA_TYPE_GUID,
            [1; 16],
            40,
            59,
            "mochiOS Boot A",
        );
        finish_crcs(&mut disk);
        assert_eq!(
            find_update_layout(&mut disk, 256, GUID),
            Err(MatchError::InvalidGpt)
        );

        let mut disk = layout_disk();
        disk.0[2][3 * 128 + 32..3 * 128 + 40].copy_from_slice(&80u64.to_le_bytes());
        finish_crcs(&mut disk);
        assert_eq!(
            find_update_layout(&mut disk, 256, GUID),
            Err(MatchError::InvalidGpt)
        );
    }
}

#[cfg(test)]
mod update_access {
    use super::*;
    use crate::Slot;

    #[test]
    fn update_targets_are_disjoint_and_state_copies_are_single_sectors() {
        let part = |start| PartitionRange { partition_index: start as u32, first_lba: start, last_lba: start + 15 };
        let layout = UpdateLayout { esp: part(40), boot: [part(56),part(88)], system: [part(72),part(104)], data: part(120), state: part(136) };
        let bytes = layout.describe([1;16], 160);
        assert_eq!(UpdateLayout::from_description(&bytes, [1;16]), Some(layout));
        assert_eq!(UpdateLayout::from_description(&bytes, [2;16]), None);
        assert_eq!(UpdateLayout::from_description(&bytes[1..], [1;16]), None);
        let mut overlap = bytes;
        overlap[48..56].copy_from_slice(&40u64.to_le_bytes());
        assert_eq!(UpdateLayout::from_description(&overlap, [1;16]), None);
        for (slot, old, new) in [(Slot::A,56,88),(Slot::B,88,56)] {
            use UpdateTarget::{Image, StateCopy};
            let resolve = |target, n, write| layout.resolve_update(slot, target, n, write);
            assert_eq!(resolve(StateCopy(1), 1, true), Some(UpdateAccess { sector: 144, revalidate: true }));
            assert_eq!(resolve(StateCopy(2), 1, true), None);
            assert_eq!(resolve(StateCopy(0), 2, false), None);
            assert_eq!(resolve(Image(144), 1, true), None);
            assert_eq!(resolve(Image(old), 1, false), None);
            assert!(resolve(Image(new), 1, true).unwrap().revalidate);
            assert!(!resolve(Image(new + 1), 1, true).unwrap().revalidate);
            assert!(!resolve(Image(new), 1, false).unwrap().revalidate);
            for offset in [0,16] {
                assert!(layout.allows_update(slot,new+offset,16,true));
                assert!(!layout.allows_update(slot,old+offset,1,true));
                assert!(!layout.allows_update(slot,new+offset,17,true));
            }
            for (start,len) in [(0,1),(1,1),(40,1),(120,1),(136,2),(137,1),(144,2),(u64::MAX,2),(88,0)] {
                assert!(!layout.allows_update(slot,start,len,true));
            }
            assert!(!layout.allows_update(slot,1,1,false));
            for copy in [136,144] { assert!(layout.allows_update(slot,copy,1,true)); }
        }
    }
}
