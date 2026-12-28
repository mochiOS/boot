#![no_std]
#![no_main]

extern crate alloc;

mod acpi_power;
mod anti_rollback;
mod boot_state;
mod boot_ui;
mod console;
mod panic;
#[cfg(feature = "require-secure-boot")]
mod secure_boot;
mod slot_image;
mod system_image;

use core::ptr::addr_of_mut;
use mnu_abi::boot::{
    BootInfo, MemoryRegion, MemoryType, SmpHandoff, BOOT_FEATURE_BOOT_ESP_GUID,
    BOOT_FEATURE_ENTROPY, BOOT_FEATURE_FRAMEBUFFER, BOOT_FEATURE_INITFS, BOOT_FEATURE_ROOTFS_IMAGE,
    BOOT_FEATURE_SMP, BOOT_FEATURE_SYSTEM_SLOT, BOOT_SYSTEM_SLOT_A, BOOT_SYSTEM_SLOT_B,
    BOOT_SYSTEM_SLOT_LEGACY, MAX_BOOT_MEMORY_REGIONS, MAX_CPU_IDS,
};
use uefi::prelude::*;
use uefi::proto::console::gop::{GraphicsOutput, PixelFormat};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::file::{File, FileAttribute, FileInfo, FileMode, FileType, RegularFile};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::proto::pi::mp::MpServices;
use uefi::proto::rng::Rng;
use uefi::table::boot::{
    AllocateType, MemoryType as UefiMemType, OpenProtocolAttributes, OpenProtocolParams,
};

macro_rules! sprint {
    ($($arg:tt)*) => {{
        $crate::console::_serial_print(format_args!($($arg)*));
    }};
}

macro_rules! println {
    ($($arg:tt)*) => {{
        sprint!("[mBoot] {}\n", format_args!($($arg)*));
    }};
}

static mut BOOT_INFO: BootInfo = BootInfo::empty();

static mut SMP_HANDOFF: SmpHandoff = SmpHandoff::new();

static mut MEMORY_MAP: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS] = [MemoryRegion {
    start: 0,
    len: 0,
    region_type: MemoryType::Reserved,
}; MAX_BOOT_MEMORY_REGIONS];

fn firmware_entropy(bt: &BootServices) -> Option<[u8; 32]> {
    let handle = bt.get_handle_for_protocol::<Rng>().ok()?;
    let mut protocol = bt.open_protocol_exclusive::<Rng>(handle).ok()?;
    let mut seed = [0u8; 32];
    protocol.get_rng(None, &mut seed).ok()?;
    if seed.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(seed)
}

/// ELF64 ファイルヘッダ
#[repr(C)]
struct Elf64Header {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

/// ELF64 プログラムヘッダ
#[repr(C)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

/// ELF64 セクションヘッダ
#[repr(C)]
struct Elf64Shdr {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

/// ELF64 動的セクションエントリ
#[repr(C)]
struct Elf64Dyn {
    d_tag: i64,
    d_val: u64,
}

/// ELF64 RELA 再配置エントリ
#[repr(C)]
struct Elf64Rela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

const R_X86_64_RELATIVE: u32 = 8;
const DT_NULL: i64 = 0;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const READ_CHUNK_BYTES: usize = 64 * 1024;
const PAGE_SIZE: u64 = 0x1000;
const AP_TRAMPOLINE_BYTES: usize = 0x1000;
const REAL_MODE_LIMIT: u64 = 0x100000;

#[inline]
fn align_up(value: u64, align: u64) -> u64 {
    (value + align - 1) & !(align - 1)
}

unsafe fn allocate_low_page(bt: &BootServices) -> Option<u64> {
    let mmap = bt.memory_map(UefiMemType::LOADER_DATA).ok()?;
    let mut candidate = None;

    for desc in mmap.entries() {
        if desc.ty != UefiMemType::CONVENTIONAL {
            continue;
        }
        let region_start = align_up(desc.phys_start, PAGE_SIZE).max(PAGE_SIZE);
        let region_end = core::cmp::min(
            desc.phys_start + desc.page_count * PAGE_SIZE,
            REAL_MODE_LIMIT,
        );
        if region_end <= region_start || region_end - region_start < PAGE_SIZE {
            continue;
        }
        let mut addr = region_end - PAGE_SIZE;
        loop {
            if addr < region_start {
                break;
            }
            if bt
                .allocate_pages(AllocateType::Address(addr), UefiMemType::LOADER_DATA, 1)
                .is_ok()
            {
                candidate = Some(addr);
                break;
            }
            if addr < PAGE_SIZE {
                break;
            }
            addr -= PAGE_SIZE;
        }
        if candidate.is_some() {
            break;
        }
    }

    candidate
}

unsafe fn find_elf_symbol_in_file(
    file: &mut impl LoaderReader,
    hdr_buf: &[u8],
    symbol_name: &str,
) -> Option<u64> {
    if hdr_buf.len() < core::mem::size_of::<Elf64Header>() {
        return None;
    }
    let eh = &*(hdr_buf.as_ptr() as *const Elf64Header);
    if &eh.e_ident[0..4] != b"\x7fELF" || eh.e_ident[4] != 2 || eh.e_machine != 0x3E {
        return None;
    }
    let shoff = eh.e_shoff as usize;
    let shentsz = eh.e_shentsize as usize;
    let shnum = eh.e_shnum as usize;
    if shoff == 0 || shentsz == 0 || shnum == 0 {
        return None;
    }

    let mut sh_buf = [0u8; 64];
    for si in 0..shnum {
        let sh_off = shoff + si * shentsz;
        if sh_off + core::mem::size_of::<Elf64Shdr>() > hdr_buf.len() {
            let pos = sh_off as u64;
            if file.set_position(pos).is_err() {
                return None;
            }
            if file
                .read(&mut sh_buf[..core::mem::size_of::<Elf64Shdr>()])
                .ok()?
                != core::mem::size_of::<Elf64Shdr>()
            {
                return None;
            }
            let sh = &*(sh_buf.as_ptr() as *const Elf64Shdr);
            if sh.sh_type != 2 && sh.sh_type != 11 {
                continue;
            }
            let symtab_size = usize::try_from(sh.sh_size).ok()?;
            let symtab_entsize = usize::try_from(sh.sh_entsize).ok()?;
            if symtab_entsize < 24 || symtab_size == 0 {
                continue;
            }
            let symtab_offset = usize::try_from(sh.sh_offset).ok()?;
            let sh_link = sh.sh_link as usize;
            if sh_link >= shnum {
                continue;
            }

            let link_off = shoff + sh_link * shentsz;
            if file.set_position(link_off as u64).is_err() {
                return None;
            }
            if file
                .read(&mut sh_buf[..core::mem::size_of::<Elf64Shdr>()])
                .ok()?
                != core::mem::size_of::<Elf64Shdr>()
            {
                return None;
            }
            let str_sh = &*(sh_buf.as_ptr() as *const Elf64Shdr);
            let strtab_size = usize::try_from(str_sh.sh_size).ok()?;
            let strtab_offset = usize::try_from(str_sh.sh_offset).ok()?;

            let mut symtab = alloc::vec![0u8; symtab_size];
            let mut strtab = alloc::vec![0u8; strtab_size];
            file.set_position(symtab_offset as u64).ok()?;
            if file.read(&mut symtab).ok()? != symtab_size {
                return None;
            }
            file.set_position(strtab_offset as u64).ok()?;
            if file.read(&mut strtab).ok()? != strtab_size {
                return None;
            }
            let nsyms = symtab_size / symtab_entsize;
            for i_sym in 0..nsyms {
                let sym_off = i_sym * symtab_entsize;
                if sym_off + 24 > symtab.len() {
                    break;
                }
                let st_name = u32::from_le_bytes([
                    symtab[sym_off],
                    symtab[sym_off + 1],
                    symtab[sym_off + 2],
                    symtab[sym_off + 3],
                ]) as usize;
                if st_name >= strtab.len() {
                    continue;
                }
                let st_value = u64::from_le_bytes([
                    symtab[sym_off + 8],
                    symtab[sym_off + 9],
                    symtab[sym_off + 10],
                    symtab[sym_off + 11],
                    symtab[sym_off + 12],
                    symtab[sym_off + 13],
                    symtab[sym_off + 14],
                    symtab[sym_off + 15],
                ]);
                let mut end = st_name;
                while end < strtab.len() && strtab[end] != 0 {
                    end += 1;
                }
                let Ok(name_str) = core::str::from_utf8(&strtab[st_name..end]) else {
                    continue;
                };
                if name_str == symbol_name {
                    return Some(st_value);
                }
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
struct LoaderReadError;

impl LoaderReadError {
    const fn status(self) -> Status {
        Status::DEVICE_ERROR
    }
}

trait LoaderReader {
    fn set_position(&mut self, position: u64) -> Result<(), LoaderReadError>;
    fn read(&mut self, destination: &mut [u8]) -> Result<usize, LoaderReadError>;
}

impl LoaderReader for RegularFile {
    fn set_position(&mut self, position: u64) -> Result<(), LoaderReadError> {
        RegularFile::set_position(self, position).map_err(|_| LoaderReadError)
    }

    fn read(&mut self, destination: &mut [u8]) -> Result<usize, LoaderReadError> {
        RegularFile::read(self, destination).map_err(|_| LoaderReadError)
    }
}

struct SliceReader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl LoaderReader for SliceReader<'_> {
    fn set_position(&mut self, position: u64) -> Result<(), LoaderReadError> {
        let position = usize::try_from(position).map_err(|_| LoaderReadError)?;
        if position > self.bytes.len() {
            return Err(LoaderReadError);
        }
        self.position = position;
        Ok(())
    }

    fn read(&mut self, destination: &mut [u8]) -> Result<usize, LoaderReadError> {
        let available = self.bytes.len().saturating_sub(self.position);
        let length = core::cmp::min(available, destination.len());
        destination[..length].copy_from_slice(&self.bytes[self.position..self.position + length]);
        self.position += length;
        Ok(length)
    }
}

fn kernel_meta_secondary_entry(bytes: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(bytes).ok()?;
    for line in text.lines() {
        let Some(value) = line.strip_prefix("secondary_cpu_entry=0x") else {
            continue;
        };
        if let Ok(address) = u64::from_str_radix(value.trim(), 16) {
            return Some(address);
        }
    }
    None
}

unsafe fn read_kernel_meta_secondary_entry(
    root: &mut impl File,
    meta_path: &uefi::CStr16,
) -> Option<u64> {
    let fh = root
        .open(meta_path, FileMode::Read, FileAttribute::empty())
        .ok()?;
    let mut file = match fh.into_type().ok()? {
        FileType::Regular(f) => f,
        _ => return None,
    };
    let mut buf = alloc::vec![0u8; 256];
    let read = file.read(&mut buf).ok()?;
    buf.truncate(read);
    let text = core::str::from_utf8(&buf).ok()?;
    for line in text.lines() {
        let Some(value) = line.strip_prefix("secondary_cpu_entry=0x") else {
            continue;
        };
        if let Ok(addr) = u64::from_str_radix(value.trim(), 16) {
            return Some(addr);
        }
    }
    None
}

unsafe fn populate_cpu_info(bt: &BootServices) {
    let handle = match bt.get_handle_for_protocol::<MpServices>() {
        Ok(handle) => handle,
        Err(_) => {
            println!("MpServices unavailable; assuming single CPU");
            BOOT_INFO.cpu_total = 1;
            BOOT_INFO.cpu_enabled = 1;
            BOOT_INFO.bsp_hardware_id = 0;
            BOOT_INFO.cpu_id_count = 0;
            return;
        }
    };

    let mp = match bt.open_protocol_exclusive::<MpServices>(handle) {
        Ok(mp) => mp,
        Err(e) => {
            println!("MpServices open failed: {:?}", e.status());
            return;
        }
    };

    let counts = match mp.get_number_of_processors() {
        Ok(counts) => counts,
        Err(e) => {
            println!("MpServices count failed: {:?}", e.status());
            return;
        }
    };

    BOOT_INFO.cpu_total = counts.total as u32;
    BOOT_INFO.cpu_enabled = counts.enabled as u32;
    BOOT_INFO.cpu_id_count = 0;
    let cpu_total = BOOT_INFO.cpu_total;
    let cpu_enabled = BOOT_INFO.cpu_enabled;
    println!("CPU topology: total={} enabled={}", cpu_total, cpu_enabled);

    let total = core::cmp::min(counts.total, MAX_CPU_IDS);
    for index in 0..total {
        if let Ok(info) = mp.get_processor_info(index) {
            let slot = BOOT_INFO.cpu_id_count as usize;
            BOOT_INFO.cpu_hardware_ids[slot] = info.processor_id;
            BOOT_INFO.cpu_id_count += 1;
            if info.is_bsp() {
                BOOT_INFO.bsp_hardware_id = info.processor_id;
            }
        }
    }
    let bsp_hardware_id = BOOT_INFO.bsp_hardware_id;
    let cpu_id_count = BOOT_INFO.cpu_id_count;
    println!(
        "BSP hardware ID={:#x} CPU list count={}",
        bsp_hardware_id, cpu_id_count
    );
}

#[inline]
fn tick_booting_gif() {
    boot_ui::advance_loading();
}

/// `\system\initfs.img` を読み込んで物理アドレスとサイズを返す
unsafe fn load_initfs(
    bt: &BootServices,
    image_handle: Handle,
    initfs_path: &uefi::CStr16,
    allow_fallback: bool,
) -> (u64, usize) {
    // LoadedImage デバイスを優先
    let handles: alloc::vec::Vec<Handle> =
        if let Ok(li) = bt.open_protocol_exclusive::<LoadedImage>(image_handle) {
            if let Some(dev) = li.device() {
                drop(li);
                alloc::vec![dev]
            } else {
                if allow_fallback {
                    bt.find_handles::<SimpleFileSystem>().unwrap_or_default()
                } else {
                    alloc::vec::Vec::new()
                }
            }
        } else {
            if allow_fallback {
                bt.find_handles::<SimpleFileSystem>().unwrap_or_default()
            } else {
                alloc::vec::Vec::new()
            }
        };

    for handle in handles {
        tick_booting_gif();
        if let Some((addr, size)) = try_load_raw(bt, image_handle, handle, initfs_path, "initfs") {
            println!("initfs loaded at {:#x} ({} bytes)", addr, size);
            return (addr, size);
        }
    }
    println!("[WARN] initfs.img not found, initfs will be empty");
    (0, 0)
}

/// 指定ハンドルから任意ファイルをページ単位でロードし (物理アドレス, サイズ) を返す
unsafe fn try_load_raw(
    bt: &BootServices,
    agent: Handle,
    handle: Handle,
    path: &uefi::CStr16,
    label: &str,
) -> Option<(u64, usize)> {
    let mut sfs = bt
        .open_protocol::<SimpleFileSystem>(
            OpenProtocolParams {
                handle,
                agent,
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
        .ok()?;
    let mut root = sfs.open_volume().ok()?;
    let fh = root
        .open(path, FileMode::Read, FileAttribute::empty())
        .ok()?;
    let mut file = match fh.into_type().ok()? {
        FileType::Regular(f) => f,
        _ => return None,
    };
    let mut info_buf = [0u8; 512];
    let info = file.get_info::<FileInfo>(&mut info_buf).ok()?;
    let size = info.file_size() as usize;
    if size == 0 {
        return None;
    }
    println!("{} size: {} bytes, reading...", label, size);
    let pages = (size + 0xFFF) / 0x1000;
    let addr = bt
        .allocate_pages(AllocateType::AnyPages, UefiMemType::LOADER_DATA, pages)
        .ok()?;
    let buf = core::slice::from_raw_parts_mut(addr as *mut u8, size);
    // 大きなファイルは UEFI Read() の上限があるためチャンク単位で読む
    let mut read_total = 0usize;
    while read_total < size {
        tick_booting_gif();
        let read_end = core::cmp::min(read_total + READ_CHUNK_BYTES, size);
        let chunk = &mut buf[read_total..read_end];
        match file.read(chunk) {
            Ok(0) => break, // EOF
            Ok(n) => read_total += n,
            Err(_) => return None,
        }
    }
    if read_total != size {
        println!("[WARN] {}: read {} / {} bytes", label, read_total, size);
        return None;
    }
    tick_booting_gif();
    Some((addr, size))
}

/// `\system\kernel.elf` を読み込み、PT_LOAD セグメントを物理アドレスに展開してエントリアドレスを返す
unsafe fn load_kernel(
    bt: &BootServices,
    image_handle: Handle,
    kernel_path: &uefi::CStr16,
    meta_path: &uefi::CStr16,
    allow_fallback: bool,
) -> Option<(u64, u64)> {
    // LoadedImage からブートローダー自身のデバイスハンドルを取得して優先的に試みる
    match bt.open_protocol_exclusive::<LoadedImage>(image_handle) {
        Err(e) => println!("LoadedImage open failed: {:?}", e.status()),
        Ok(loaded_image) => match loaded_image.device() {
            None => println!("LoadedImage.device() = None"),
            Some(dev) => {
                drop(loaded_image);
                tick_booting_gif();
                if let Some(entry) = try_load_from(bt, image_handle, dev, kernel_path, meta_path) {
                    return Some(entry);
                }
                println!("try_load_from (device handle) failed");
            }
        },
    }

    if !allow_fallback {
        return None;
    }
    // 旧形式のみ: 全 SimpleFileSystem ハンドルをスキャンして kernel.elf を探す
    match bt.find_handles::<SimpleFileSystem>() {
        Err(e) => {
            println!("find_handles failed: {:?}", e.status());
            return None;
        }
        Ok(sfs_handles) => {
            println!("SFS handle count: {}", sfs_handles.len());
            for handle in sfs_handles {
                tick_booting_gif();
                if let Some(entry) = try_load_from(bt, image_handle, handle, kernel_path, meta_path)
                {
                    return Some(entry);
                }
            }
        }
    }

    None
}

/// 指定 SFS ハンドルから kernel.elf のロードを試みる
unsafe fn try_load_from(
    bt: &BootServices,
    agent: Handle,
    handle: Handle,
    kernel_path: &uefi::CStr16,
    meta_path: &uefi::CStr16,
) -> Option<(u64, u64)> {
    // GetProtocol で非排他的に開く（ファームウェアが既に開いていても失敗しない）
    let mut sfs = match bt.open_protocol::<SimpleFileSystem>(
        OpenProtocolParams {
            handle,
            agent,
            controller: None,
        },
        OpenProtocolAttributes::GetProtocol,
    ) {
        Ok(s) => s,
        Err(e) => {
            println!("SFS open_protocol failed: {:?}", e.status());
            return None;
        }
    };
    let mut root = match sfs.open_volume() {
        Ok(r) => r,
        Err(e) => {
            println!("open_volume failed: {:?}", e.status());
            return None;
        }
    };

    let secondary_meta = read_kernel_meta_secondary_entry(&mut root, meta_path);

    // カーネル ELF を開く
    let file_handle = match root.open(kernel_path, FileMode::Read, FileAttribute::empty()) {
        Ok(f) => f,
        Err(e) => {
            println!("file open failed: {:?}", e.status());
            return None;
        }
    };
    let mut file = match file_handle.into_type().ok()? {
        FileType::Regular(f) => f,
        _ => {
            println!("not a regular file");
            return None;
        }
    };

    // ファイルサイズを取得する
    let mut info_buf = [0u8; 512];
    let info = match file.get_info::<FileInfo>(&mut info_buf) {
        Ok(i) => i,
        Err(e) => {
            println!("get_info failed: {:?}", e.status());
            return None;
        }
    };
    let file_size = info.file_size() as usize;
    println!("kernel.elf size: {} bytes", file_size);

    load_kernel_reader(bt, &mut file, file_size, secondary_meta)
}

unsafe fn load_kernel_reader(
    bt: &BootServices,
    file: &mut impl LoaderReader,
    _file_size: usize,
    secondary_meta: Option<u64>,
) -> Option<(u64, u64)> {
    // ELF ヘッダとプログラムヘッダを小さなスタックバッファで先読みし、
    // カーネルのロードアドレス範囲を確定してからページを先に確保する。
    // (フルバッファを AnyPages で先に確保すると 0x200000 に配置される場合があり、
    //  その後の Address 指定確保が NOT_FOUND で失敗するため順序を逆にする)
    const HDR_READ: usize = 16384; // 16 KiB: ELF ヘッダ + プログラムヘッダテーブルを包含
    let mut hdr_buf = [0u8; HDR_READ];
    let hdr_n = match file.read(&mut hdr_buf) {
        Ok(n) => n,
        Err(e) => {
            println!("header read failed: {:?}", e.status());
            return None;
        }
    };

    // ELF マジック / クラス / アーキテクチャを検証
    let hdr = &*(hdr_buf.as_ptr() as *const Elf64Header);
    if &hdr.e_ident[0..4] != b"\x7fELF" || hdr.e_ident[4] != 2 || hdr.e_machine != 0x3E {
        println!(
            "ELF check failed: ident={:?} machine={:#x}",
            &hdr.e_ident[0..4],
            hdr.e_machine
        );
        return None;
    }

    // PT_LOAD セグメント全体の物理アドレス範囲を計算する
    // (セグメントは隣接・重複することがあるため、個別確保は不可)
    let mut load_min = u64::MAX;
    let mut load_max = 0u64;
    for i in 0..hdr.e_phnum as usize {
        let phdr_offset = hdr.e_phoff as usize + i * hdr.e_phentsize as usize;
        if phdr_offset + size_of::<Elf64Phdr>() > hdr_n {
            break;
        }
        let phdr = &*(hdr_buf.as_ptr().add(phdr_offset) as *const Elf64Phdr);
        if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
            continue;
        }
        load_min = load_min.min(phdr.p_paddr & !0xFFF);
        load_max = load_max.max((phdr.p_paddr + phdr.p_memsz + 0xFFF) & !0xFFF);
    }
    if load_min == u64::MAX {
        println!("no PT_LOAD segments");
        return None;
    }

    let kernel_bytes = load_max - load_min;
    let kernel_pages = align_up(kernel_bytes, PAGE_SIZE) / PAGE_SIZE;
    let chosen_base = {
        let mmap = match bt.memory_map(UefiMemType::LOADER_DATA) {
            Ok(mmap) => mmap,
            Err(e) => {
                println!("memory_map failed: {:?}", e.status());
                return None;
            }
        };
        let mut selected = None;
        for desc in mmap.entries() {
            if desc.ty != UefiMemType::CONVENTIONAL {
                continue;
            }
            let region_start = align_up(desc.phys_start, PAGE_SIZE);
            let region_end = desc.phys_start + desc.page_count * PAGE_SIZE;
            if region_end <= region_start {
                continue;
            }
            if region_end - region_start < kernel_pages * PAGE_SIZE {
                continue;
            }
            selected = Some(region_start);
            break;
        }
        match selected {
            Some(base) => base,
            None => {
                println!(
                    "no conventional region large enough for kernel: need {} bytes",
                    kernel_bytes
                );
                return None;
            }
        }
    };
    let load_delta = chosen_base as i128 - load_min as i128;
    let load_end = chosen_base + kernel_bytes;
    println!(
        "kernel range {:#x}..{:#x} -> {:#x}..{:#x} ({} pages)",
        load_min, load_max, chosen_base, load_end, kernel_pages
    );
    match bt.allocate_pages(
        AllocateType::Address(chosen_base),
        UefiMemType::LOADER_DATA,
        kernel_pages as usize,
    ) {
        Ok(_) => {}
        Err(e) => {
            println!("allocate_pages kernel failed: {:?}", e.status());
            if let Ok(mmap) = bt.memory_map(UefiMemType::LOADER_DATA) {
                println!("memory map around {:#x}:", chosen_base);
                for desc in mmap.entries() {
                    let end = desc.phys_start + desc.page_count * PAGE_SIZE;
                    if end > chosen_base.saturating_sub(0x200000)
                        && desc.phys_start < chosen_base + 0x200000
                    {
                        println!(
                            "  [{:#010x}..{:#010x}] type={:?}",
                            desc.phys_start, end, desc.ty
                        );
                    }
                }
            }
            return None;
        }
    }
    core::ptr::write_bytes(chosen_base as *mut u8, 0, kernel_bytes as usize);

    if let Err(e) = file.set_position(0) {
        println!("set_position failed: {:?}", e.status());
        return None;
    }
    let hdr = &*(hdr_buf.as_ptr() as *const Elf64Header);

    // 各 PT_LOAD セグメントのデータをコピー
    for i in 0..hdr.e_phnum as usize {
        let phdr_offset = hdr.e_phoff as usize + i * hdr.e_phentsize as usize;
        if phdr_offset + size_of::<Elf64Phdr>() > hdr_n {
            println!("phdr OOB: offset={:#x}", phdr_offset);
            return None;
        }
        let phdr = &*(hdr_buf.as_ptr().add(phdr_offset) as *const Elf64Phdr);
        if phdr.p_type != PT_LOAD || phdr.p_filesz == 0 {
            continue;
        }
        if phdr.p_filesz > phdr.p_memsz {
            println!("segment filesz>memsz: idx={}", i);
            return None;
        }
        let dst_end = match phdr.p_paddr.checked_add(phdr.p_memsz) {
            Some(v) => v,
            None => {
                println!("segment paddr overflow: idx={}", i);
                return None;
            }
        };
        let dst_start = match (phdr.p_paddr as i128)
            .checked_add(load_delta)
            .and_then(|addr| u64::try_from(addr).ok())
        {
            Some(v) => v,
            None => {
                println!("segment base relocation overflow: idx={}", i);
                return None;
            }
        };
        let dst_end = match (dst_end as i128)
            .checked_add(load_delta)
            .and_then(|addr| u64::try_from(addr).ok())
        {
            Some(v) => v,
            None => {
                println!("segment end relocation overflow: idx={}", i);
                return None;
            }
        };
        if dst_start < chosen_base || dst_end > load_end {
            println!("segment outside load range: idx={}", i);
            return None;
        }
        if let Err(e) = file.set_position(phdr.p_offset) {
            println!("segment seek failed: idx={} status={:?}", i, e.status());
            return None;
        }
        let dst = core::slice::from_raw_parts_mut(dst_start as *mut u8, phdr.p_filesz as usize);
        let mut read_total = 0usize;
        while read_total < dst.len() {
            tick_booting_gif();
            let read_end = core::cmp::min(read_total + READ_CHUNK_BYTES, dst.len());
            let chunk = &mut dst[read_total..read_end];
            match file.read(chunk) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) => {
                    println!("segment read failed: idx={} status={:?}", i, e.status());
                    return None;
                }
            }
        }
        if read_total != dst.len() {
            println!(
                "segment read short: idx={} read={} expected={}",
                i,
                read_total,
                dst.len()
            );
            return None;
        }
    }

    // PT_DYNAMIC から RELA 再配置テーブルを探して R_X86_64_RELATIVE を適用する
    let mut rela_addr = 0u64;
    let mut rela_size = 0usize;
    let mut rela_ent = size_of::<Elf64Rela>();
    for i in 0..hdr.e_phnum as usize {
        let phdr_offset = hdr.e_phoff as usize + i * hdr.e_phentsize as usize;
        let phdr = &*(hdr_buf.as_ptr().add(phdr_offset) as *const Elf64Phdr);
        if phdr.p_type != PT_DYNAMIC {
            continue;
        }
        let dyn_count = phdr.p_memsz as usize / size_of::<Elf64Dyn>();
        let dyn_ptr = (phdr.p_paddr as i128 + load_delta)
            .try_into()
            .ok()
            .map(|addr: u64| addr as *const Elf64Dyn)?;
        for j in 0..dyn_count {
            let entry = &*dyn_ptr.add(j);
            match entry.d_tag {
                DT_NULL => break,
                DT_RELA => rela_addr = (entry.d_val as i128 + load_delta).try_into().ok()?,
                DT_RELASZ => rela_size = entry.d_val as usize,
                DT_RELAENT => rela_ent = entry.d_val as usize,
                _ => {}
            }
        }
        break;
    }
    if rela_addr != 0 && rela_size > 0 && rela_ent > 0 {
        let rela_count = rela_size / rela_ent;
        println!("applying {} RELA relocations", rela_count);
        for i in 0..rela_count {
            let rela = &*((rela_addr as usize + i * rela_ent) as *const Elf64Rela);
            if (rela.r_info & 0xFFFF_FFFF) as u32 == R_X86_64_RELATIVE {
                let target_addr: u64 = match (rela.r_offset as i128 + load_delta).try_into() {
                    Ok(addr) => addr,
                    Err(_) => {
                        println!(
                            "RELA target relocation overflow: idx={} offset={:#x} addend={:#x} delta={:#x}",
                            i,
                            rela.r_offset,
                            rela.r_addend,
                            load_delta
                        );
                        return None;
                    }
                };
                let value: u64 = match (rela.r_addend as i128 + load_delta).try_into() {
                    Ok(addr) => addr,
                    Err(_) => {
                        println!(
                            "RELA value relocation overflow: idx={} offset={:#x} addend={:#x} delta={:#x}",
                            i,
                            rela.r_offset,
                            rela.r_addend,
                            load_delta
                        );
                        return None;
                    }
                };
                unsafe { *(target_addr as *mut u64) = value };
            }
        }
    }

    let entry = (hdr.e_entry as i128 + load_delta).try_into().ok()?;
    let secondary_entry = if let Some(meta_addr) = secondary_meta {
        match (meta_addr as i128 + load_delta).try_into().ok() {
            Some(addr) => addr,
            None => {
                println!("kernel.meta secondary_cpu_entry out of range; falling back to symtab");
                0
            }
        }
    } else {
        println!("kernel.meta missing or unreadable; falling back to symtab");
        match find_elf_symbol_in_file(file, &hdr_buf, "secondary_cpu_entry") {
            Some(ptr) => match (ptr as i128 + load_delta).try_into().ok() {
                Some(addr) => addr,
                None => {
                    println!("secondary_cpu_entry relocation out of range");
                    0
                }
            },
            None => {
                println!("secondary_cpu_entry symbol not found");
                0
            }
        }
    };
    Some((entry, secondary_entry))
}

unsafe fn load_kernel_slot(
    bt: &BootServices,
    image_handle: Handle,
    slot: mochios_boot_selection::Slot,
) -> Option<(u64, u64)> {
    let opened = match slot_image::open(bt, image_handle, slot) {
        Ok(opened) => opened,
        Err(error) => {
            println!("Boot {:?} unavailable: {}", slot, error);
            return None;
        }
    };
    let kernel = match slot_image::read_vec(bt, opened.handle, opened.header.kernel) {
        Ok(kernel) => kernel,
        Err(error) => {
            println!("kernel.elf read failed: {}", error);
            return None;
        }
    };
    let metadata = match slot_image::read_vec(bt, opened.handle, opened.header.kernel_meta) {
        Ok(metadata) => metadata,
        Err(error) => {
            println!("kernel.meta read failed: {}", error);
            return None;
        }
    };
    println!("kernel.elf size: {} bytes", kernel.len());
    let kernel_len = kernel.len();
    let secondary = kernel_meta_secondary_entry(&metadata);
    let mut reader = SliceReader {
        bytes: &kernel,
        position: 0,
    };
    load_kernel_reader(bt, &mut reader, kernel_len, secondary)
}

unsafe fn load_initfs_slot(
    bt: &BootServices,
    image_handle: Handle,
    slot: mochios_boot_selection::Slot,
) -> Option<(u64, usize)> {
    let opened = slot_image::open(bt, image_handle, slot).ok()?;
    let size = usize::try_from(opened.header.initfs.length).ok()?;
    let pages = size.checked_add(4095)? / 4096;
    let address = bt
        .allocate_pages(AllocateType::AnyPages, UefiMemType::LOADER_DATA, pages)
        .ok()?;
    let destination = core::slice::from_raw_parts_mut(address as *mut u8, size);
    if let Err(error) = slot_image::read_exact(bt, opened.handle, opened.header.initfs, destination)
    {
        println!("initfs read failed: {}", error);
        return None;
    }
    println!("initfs loaded at {:#x} ({} bytes)", address, size);
    Some((address, size))
}

/// UEFI エントリーポイント
#[entry]
unsafe fn main(image_handle: Handle, mut system_table: SystemTable<Boot>) -> Status {
    if console::init().is_err() {
        return Status::DEVICE_ERROR;
    }
    if uefi::helpers::init(&mut system_table).is_err() {
        return Status::UNSUPPORTED;
    }

    // BootUI が使用する GOP フレームバッファを取得
    let (fb_addr, fb_size, screen_w, screen_h, stride, pixel_format) = {
        let gop_handle = match system_table
            .boot_services()
            .get_handle_for_protocol::<GraphicsOutput>()
        {
            Ok(h) => h,
            Err(_) => return Status::UNSUPPORTED,
        };
        let mut gop = match system_table
            .boot_services()
            .open_protocol_exclusive::<GraphicsOutput>(gop_handle)
        {
            Ok(g) => g,
            Err(_) => return Status::UNSUPPORTED,
        };
        let mode_info = gop.current_mode_info();
        let mut fb = gop.frame_buffer();
        let fb_ptr = fb.as_mut_ptr() as *mut u32;
        let fb_sz = fb.size();
        let (w, h) = mode_info.resolution();
        let st = mode_info.stride();
        let pixel_format = match mode_info.pixel_format() {
            PixelFormat::Rgb => bootui::PixelFormat::Rgb,
            PixelFormat::Bgr => bootui::PixelFormat::Bgr,
            PixelFormat::Bitmask | PixelFormat::BltOnly => return Status::UNSUPPORTED,
        };
        (fb_ptr as u64, fb_sz, w, h, st, pixel_format)
    };

    if !boot_ui::initialize(
        fb_addr as usize,
        fb_size,
        screen_w,
        screen_h,
        stride,
        pixel_format,
    ) {
        return Status::UNSUPPORTED;
    }
    boot_ui::show_loading();
    let mut loading_animation = boot_ui::start_loading_animation(system_table.boot_services());

    println!("mochiOS bootloader");
    println!("Framebuffer: {}x{} stride={}", screen_w, screen_h, stride);

    #[cfg(feature = "require-secure-boot")]
    match secure_boot::require_enabled(system_table.runtime_services()) {
        Ok(()) => println!("UEFI Secure Boot verified"),
        Err(error) => {
            println!("boot rejected: {}", error);
            return Status::SECURITY_VIOLATION;
        }
    }

    let (boot_slot, stable_boot) =
        match boot_state::probe(system_table.boot_services(), image_handle) {
            boot_state::Probe::Legacy => (None, false),
            boot_state::Probe::Stable(slot) => {
                println!("A/B boot state found; booting system {:?}", slot);
                (Some(slot), true)
            }
            boot_state::Probe::Trial {
                slot,
                attempts_remaining,
            } => {
                println!(
                    "A/B trial boot: system {:?} attempts remaining={}",
                    slot, attempts_remaining
                );
                (Some(slot), false)
            }
            boot_state::Probe::WriteFailedFallback(slot) => {
                println!(
                    "A/B boot-state write failed; booting stable system {:?}",
                    slot
                );
                (Some(slot), true)
            }
            boot_state::Probe::Invalid => {
                println!("A/B boot state cannot be safely used by this loader");
                return Status::UNSUPPORTED;
            }
        };
    let ab_layout = boot_slot.is_some();
    // Legacy layouts also need an unambiguous boot medium when multiple
    // controllers expose disks containing a valid System and Data pair.
    let boot_esp_guid = boot_state::boot_esp_guid(system_table.boot_services(), image_handle);
    if ab_layout {
        println!(
            "A/B boot ESP identity: {}",
            if boot_esp_guid.is_some() {
                "available"
            } else {
                "unavailable"
            }
        );
    }
    let kernel_path = cstr16!(r"\system\kernel.elf");
    let meta_path = cstr16!(r"\system\kernel.meta");
    let initfs_path = cstr16!(r"\system\initfs.img");

    if let Some(slot) = boot_slot {
        match system_image::verify(system_table.boot_services(), image_handle, slot) {
            Ok(build) => {
                println!(
                    "System {:?} boot chain signature verified (build {})",
                    slot, build
                );
                match anti_rollback::enforce(system_table.runtime_services(), build, stable_boot) {
                    Ok(decision) => println!(
                        "rollback floor={}{}",
                        decision.floor,
                        if decision.advanced { " advanced" } else { "" }
                    ),
                    Err(error) => {
                        println!("rollback rejected: {}", error);
                        return Status::SECURITY_VIOLATION;
                    }
                }
            }
            Err(error) => {
                println!("System {:?} rejected: {}", slot, error);
                return Status::SECURITY_VIOLATION;
            }
        }
    }

    // カーネルをロード
    let kernel_entry_addrs = if let Some(slot) = boot_slot {
        let bt = system_table.boot_services();
        unsafe { load_kernel_slot(bt, image_handle, slot) }
    } else {
        let bt = system_table.boot_services();
        unsafe { load_kernel(bt, image_handle, kernel_path, meta_path, !ab_layout) }
    };
    let kernel_entry_addrs = match kernel_entry_addrs {
        Some(addrs) => addrs,
        None => {
            println!("Failed to load kernel.elf");
            return Status::NOT_FOUND;
        }
    };

    // initfsをESPから読み込む
    let (initfs_addr, initfs_size) = if let Some(slot) = boot_slot {
        match unsafe { load_initfs_slot(system_table.boot_services(), image_handle, slot) } {
            Some(value) => value,
            None => (0, 0),
        }
    } else {
        let bt = system_table.boot_services();
        unsafe { load_initfs(bt, image_handle, initfs_path, !ab_layout) }
    };
    if ab_layout && initfs_size == 0 {
        println!("A/B slot initfs is unavailable");
        return Status::NOT_FOUND;
    }
    if let Some(slot) = boot_slot {
        println!("A/B boot assets: slot {:?}", slot);
    }

    let rootfs_addr = 0u64;
    let rootfs_size = 0usize;

    let entropy_seed = firmware_entropy(system_table.boot_services());
    if entropy_seed.is_some() {
        println!("UEFI RNG seed acquired");
    } else {
        println!("[WARN] UEFI RNG protocol unavailable");
    }

    {
        let bt = system_table.boot_services();
        unsafe {
            populate_cpu_info(bt);
            let trampoline_addr = allocate_low_page(bt).unwrap_or(0);
            let trampoline_size = if trampoline_addr != 0 {
                AP_TRAMPOLINE_BYTES
            } else {
                0
            };
            BOOT_INFO.smp_trampoline_addr = trampoline_addr;
            BOOT_INFO.smp_trampoline_size = trampoline_size as u64;
            if trampoline_addr != 0 {
                println!(
                    "AP trampoline reserved at {:#x} ({} bytes)",
                    trampoline_addr, trampoline_size
                );
            } else {
                println!("AP trampoline reservation failed; SMP startup will be disabled");
            }

            println!("after AP trampoline");
        }
    }

    // Reserve independently of AP startup. Unused loader pages are reclaimed
    // by the kernel if the final ACPI map has no usable S3 handoff.
    let resume_page = unsafe { allocate_low_page(system_table.boot_services()) };

    // Boot servicesを終了してメモリマップを取得
    if let Some(animation) = loading_animation.take() {
        animation.stop();
    }
    drop(loading_animation);
    boot_ui::finish_loading();
    let rsdp = system_table
        .config_table()
        .iter()
        .find(|table| table.guid == uefi::table::cfg::ACPI2_GUID)
        .map(|table| table.address as u64);
    let (_system_table, memory_map_iter) =
        unsafe { system_table.exit_boot_services(UefiMemType::LOADER_DATA) };

    println!("boot service exit");

    let acpi_region = |address: u64, length: usize| {
        let end = address.checked_add(length as u64)?;
        if address == 0 || end > (1u64 << 47) {
            return None;
        }
        memory_map_iter.entries().find(|entry| {
            matches!(entry.ty, UefiMemType::ACPI_RECLAIM | UefiMemType::ACPI_NON_VOLATILE)
                && address >= entry.phys_start
                && entry.page_count.checked_mul(4096)
                    .and_then(|size| entry.phys_start.checked_add(size))
                    .is_some_and(|limit| end <= limit)
        }).map(|entry| entry.ty)
    };
    let power = rsdp.and_then(|root| {
        acpi_power::discover(root, |address, length| {
            acpi_region(address, length)?;
            // SAFETY: firmware still maps the checked ACPI region identically.
            Some(unsafe { core::slice::from_raw_parts(address as *const u8, length) })
        }, |address, length| acpi_region(address, length) == Some(UefiMemType::ACPI_NON_VOLATILE))
    });
    println!("ACPI firmware: S3 with FACS={} low-power S0={} resume path disabled",
        power.as_ref().is_some_and(|p| p.suspend.is_some()),
        power.as_ref().is_some_and(|p| p.low_power_s0));
    println!("ACPI power: reset={} sleep={}",
        power.as_ref().is_some_and(|p| p.reset.is_some()),
        power.as_ref().is_some_and(|p| p.sleep.is_some()));


    let map_count;
    unsafe {
        let mut count = 0usize;
        for (i, desc) in memory_map_iter.entries().enumerate() {
            if i >= MAX_BOOT_MEMORY_REGIONS {
                break;
            }
            MEMORY_MAP[i] = MemoryRegion {
                start: desc.phys_start,
                len: desc.page_count * 4096,
                region_type: match desc.ty {
                    UefiMemType::CONVENTIONAL => MemoryType::Usable,
                    UefiMemType::ACPI_RECLAIM => MemoryType::AcpiReclaimable,
                    UefiMemType::ACPI_NON_VOLATILE => MemoryType::AcpiNvs,
                    UefiMemType::UNUSABLE => MemoryType::BadMemory,
                    UefiMemType::LOADER_CODE | UefiMemType::LOADER_DATA => {
                        MemoryType::BootloaderReclaimable
                    }
                    _ => MemoryType::Reserved,
                },
            };
            count += 1;
        }
        map_count = count;
    }

    println!("memory map");

    #[allow(static_mut_refs)]
    unsafe {
        BOOT_INFO.physical_memory_offset = 0;
        BOOT_INFO.framebuffer_addr = fb_addr;
        BOOT_INFO.framebuffer_size = fb_size as u64;
        BOOT_INFO.screen_width = screen_w as u64;
        BOOT_INFO.screen_height = screen_h as u64;
        BOOT_INFO.stride = stride as u64;
        BOOT_INFO.memory_map_addr = MEMORY_MAP.as_ptr() as u64;
        BOOT_INFO.memory_map_len = map_count as u64;
        BOOT_INFO.memory_map_entry_size = size_of::<MemoryRegion>() as u32;
        // kernel_heap_addr はカーネル自身が entry.rs 内で設定する
        BOOT_INFO.kernel_heap_addr = 0;
        BOOT_INFO.initfs_addr = initfs_addr;
        BOOT_INFO.initfs_size = initfs_size as u64;
        BOOT_INFO.rootfs_addr = rootfs_addr;
        BOOT_INFO.rootfs_size = rootfs_size as u64;
        BOOT_INFO.system_slot = match boot_slot {
            Some(mochios_boot_selection::Slot::A) => BOOT_SYSTEM_SLOT_A,
            Some(mochios_boot_selection::Slot::B) => BOOT_SYSTEM_SLOT_B,
            None => BOOT_SYSTEM_SLOT_LEGACY,
        };
        BOOT_INFO.boot_esp_guid = boot_esp_guid.unwrap_or([0; 16]);
        BOOT_INFO.smp_handoff_addr = addr_of_mut!(SMP_HANDOFF) as u64;
        BOOT_INFO.smp_handoff_size = core::mem::size_of::<SmpHandoff>() as u32;
        BOOT_INFO.feature_flags = BOOT_FEATURE_SMP;
        let suspend = power.as_ref().and_then(|p| p.suspend.as_ref());
        if let Some(registers) = power.as_ref().filter(|p| p.sleep.is_some() || p.reset.is_some()) {
            let (reset_port, reset_value) = registers.reset.unwrap_or_default();
            let (sleep_port, sleep_type) = registers.sleep.unwrap_or_default();
            BOOT_INFO.power = mnu_abi::boot::PlatformPower {
                reset_port, reset_value, sleep_port, sleep_type,
            };
            BOOT_INFO.feature_flags |= mnu_abi::boot::BOOT_FEATURE_PLATFORM_POWER;
        }
        if let (Some(page), Some(s3)) = (resume_page, suspend) {
            use mnu_abi::boot::{resume::Resume, BOOT_FEATURE_RESUME_PAGE};
            let info = &mut *addr_of_mut!(BOOT_INFO);
            info._reserved2 = page as u32;
            info.feature_flags |= BOOT_FEATURE_RESUME_PAGE;
            let map = core::slice::from_raw_parts(core::ptr::addr_of!(MEMORY_MAP).cast(), map_count);
            let descriptor = Resume::new(page as u32, s3.facs, s3.sleep_type);
            if descriptor.valid(info, map) {
                // The loader owns this page. Leave the firmware wake vector untouched.
                core::ptr::write_bytes(page as *mut u8, 0, PAGE_SIZE as usize);
                core::ptr::write((page + Resume::OFFSET) as *mut Resume, descriptor);
                println!("S3 resume page reserved at {:#x}", page);
            } else {
                info.feature_flags &= !BOOT_FEATURE_RESUME_PAGE;
                info._reserved2 = 0;
            }
        }
        if ab_layout {
            BOOT_INFO.feature_flags |= BOOT_FEATURE_SYSTEM_SLOT;
        }
        if boot_esp_guid.is_some() {
            BOOT_INFO.feature_flags |= BOOT_FEATURE_BOOT_ESP_GUID;
        }
        if fb_addr != 0 && fb_size != 0 {
            BOOT_INFO.feature_flags |= BOOT_FEATURE_FRAMEBUFFER;
        }
        if initfs_addr != 0 && initfs_size != 0 {
            BOOT_INFO.feature_flags |= BOOT_FEATURE_INITFS;
        }
        if rootfs_addr != 0 && rootfs_size != 0 {
            BOOT_INFO.feature_flags |= BOOT_FEATURE_ROOTFS_IMAGE;
        }
        if let Some(seed) = entropy_seed {
            BOOT_INFO.entropy_seed = seed;
            BOOT_INFO.entropy_seed_valid = 1;
            BOOT_INFO.feature_flags |= BOOT_FEATURE_ENTROPY;
        }
    }

    // カーネルへジャンプ (system V AMD64 ABI)
    let kernel_entry: unsafe extern "sysv64" fn(*mut BootInfo) -> ! =
        core::mem::transmute(kernel_entry_addrs.0);
    unsafe { kernel_entry(addr_of_mut!(BOOT_INFO)) }
}
