#![no_std]
#![no_main]

use core::mem::size_of;
#[cfg(aux_volume)]
#[path = "../../drivers/virtio-common/auxiliary.rs"]
mod auxiliary;

use mnu::mem::allocator::HardenedKernelHeap;
use mnu::{
    BootInfo, MemoryRegion, MemoryType, BOOT_FEATURE_FRAMEBUFFER, BOOT_FEATURE_HYPERVISOR_DOMAIN,
    BOOT_FEATURE_INITFS, BOOT_FEATURE_ARM64_INTERRUPTS,
};
use mnu_abi::hypervisor::{
    DomainBootInfo, HypercallNumber, DOMAIN_FEATURE_FRAMEBUFFER, DOMAIN_ROLE_SYSTEM,
    HYPERCALL_SUCCESS, DOMAIN_FEATURE_VIRTUAL_GIC,
};

mod mdriver;
#[cfg(target_arch = "x86_64")]
mod input_page;

#[cfg(target_arch = "x86_64")]
mod domain_hypercall;
#[cfg(target_arch = "x86_64")]
mod system_code;
#[cfg(all(any(feature = "system-query", feature = "system-window", feature = "system-process"), target_arch = "x86_64"))]
mod system_query;

#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/system_domain.rs"]
mod native;

unsafe extern "C" {
    static __kernel_end: u8;
}

#[global_allocator]
static KERNEL_ALLOCATOR: HardenedKernelHeap = HardenedKernelHeap::empty();

static mut MEMORY_MAP: [MemoryRegion; 3] = [
    MemoryRegion {
        start: 0,
        len: 0,
        region_type: MemoryType::Reserved,
    },
    MemoryRegion {
        start: 0,
        len: 0,
        region_type: MemoryType::Usable,
    },
    MemoryRegion {
        start: 0,
        len: 0,
        region_type: MemoryType::Framebuffer,
    },
];

static mut KERNEL_BOOT_INFO: BootInfo = BootInfo::empty();

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.domain_entry")]
#[cfg(target_arch = "x86_64")]
pub unsafe extern "sysv64" fn domain_entry(domain_info_ptr: *const DomainBootInfo) -> ! {
    let kernel_reserved_end = core::ptr::addr_of!(__kernel_end) as u64;
    let Some(domain_info) = (unsafe { domain_info_ptr.as_ref() }) else {
        halt()
    };
    // Retain advertised platform facilities, including optional UTC, without
    // mapping their firmware controllers into this Domain. Device ownership
    // stays with the frontend that supplied the validated handoff.
    if domain_info.validate().is_err()
        || domain_info.domain_role != DOMAIN_ROLE_SYSTEM
        || domain_info.boot_module_start < kernel_reserved_end
        || domain_info.boot_module_size == 0
        || !mnu::hypervisor_guest::configure(domain_info)
    {
        halt()
    }

    let Some(usable_end) = system_code::prepare(domain_info, kernel_reserved_end) else {
        halt()
    };

    unsafe {
        MEMORY_MAP[0].len = kernel_reserved_end;
        MEMORY_MAP[1].start = kernel_reserved_end;
        MEMORY_MAP[1].len = usable_end - kernel_reserved_end;
        KERNEL_BOOT_INFO.feature_flags = BOOT_FEATURE_INITFS | BOOT_FEATURE_HYPERVISOR_DOMAIN;
        KERNEL_BOOT_INFO.physical_memory_offset = 0;
        KERNEL_BOOT_INFO.memory_map_addr = core::ptr::addr_of!(MEMORY_MAP) as u64;
        KERNEL_BOOT_INFO.memory_map_len = 2;
        KERNEL_BOOT_INFO.memory_map_entry_size = size_of::<MemoryRegion>() as u32;
        KERNEL_BOOT_INFO.kernel_heap_addr = &KERNEL_ALLOCATOR as *const HardenedKernelHeap as u64;
        KERNEL_BOOT_INFO.initfs_addr = domain_info.boot_module_start;
        KERNEL_BOOT_INFO.initfs_size = domain_info.boot_module_size;
        KERNEL_BOOT_INFO.cpu_total = 1;
        KERNEL_BOOT_INFO.cpu_enabled = 1;
        KERNEL_BOOT_INFO.cpu_hardware_ids[0] = 0;
        KERNEL_BOOT_INFO.cpu_id_count = 1;
        KERNEL_BOOT_INFO.entropy_seed = domain_info.entropy_seed;
        KERNEL_BOOT_INFO.entropy_seed_valid = domain_info.entropy_seed_valid;
        if domain_info.feature_flags & DOMAIN_FEATURE_VIRTUAL_GIC != 0 {
            KERNEL_BOOT_INFO.feature_flags |= BOOT_FEATURE_ARM64_INTERRUPTS;
            KERNEL_BOOT_INFO.arm64_interrupts = domain_info.arm64_interrupts;
        }
        // Firmware scanout addresses belong to the assigned guest device
        // window. They are GPAs, not EL1 virtual pointers or host addresses;
        // the VMM retains ownership of the physical firmware controller.
        if domain_info.feature_flags & DOMAIN_FEATURE_FRAMEBUFFER != 0 {
            let framebuffer_base = domain_info.framebuffer_addr & !0xfff;
            let framebuffer_offset = domain_info.framebuffer_addr - framebuffer_base;
            MEMORY_MAP[2].start = framebuffer_base;
            MEMORY_MAP[2].len =
                (domain_info.framebuffer_size + framebuffer_offset + 0xfff) & !0xfff;
            KERNEL_BOOT_INFO.memory_map_len = 3;
            KERNEL_BOOT_INFO.feature_flags |= BOOT_FEATURE_FRAMEBUFFER;
            KERNEL_BOOT_INFO.framebuffer_addr = domain_info.framebuffer_addr;
            KERNEL_BOOT_INFO.framebuffer_size = domain_info.framebuffer_size;
            KERNEL_BOOT_INFO.screen_width = u64::from(domain_info.framebuffer_width);
            KERNEL_BOOT_INFO.screen_height = u64::from(domain_info.framebuffer_height);
            KERNEL_BOOT_INFO.stride = u64::from(domain_info.framebuffer_stride);
        }
    }

    if mnu::hypervisor_guest::invoke(HypercallNumber::Ready, 0, 0, 0) != HYPERCALL_SUCCESS {
        halt()
    }
    #[cfg(any(feature = "system-query", feature = "system-window", feature = "system-process"))]
    if !system_query::check(domain_info.hypervisor_backend) {
        halt()
    }

    if !input_page::attach(domain_info) {
        halt()
    }

    if mnu::cext::bind_platform(mdriver::exchange).is_err()
        || mnu::platform::install(&mdriver::PLATFORM_OPS).is_err()
    {
        halt()
    }
    let boot_info = unsafe { &*core::ptr::addr_of!(KERNEL_BOOT_INFO) };
    mnu::smp::set_boot_info_addr(boot_info as *const BootInfo as u64);
    #[cfg(aux_volume)]
    if mnu::cext::bind_device(auxiliary::exchange).is_err() {
        mnu::arch::halt()
    }
    mnu::kernel_entry(boot_info)
}

fn halt() -> ! {
    mnu::arch::halt()
}
