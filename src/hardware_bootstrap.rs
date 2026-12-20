#![no_std]
#![no_main]

use core::panic::PanicInfo;

mod device_bootstrap;
mod domain_hypercall;
mod domain_interrupt;
mod virtio_block;

use domain_hypercall::{halt_forever, invoke};
use mnu_abi::hypervisor::{DomainBootInfo, HypercallNumber};

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.domain_entry")]
pub unsafe extern "sysv64" fn domain_entry(boot_info_ptr: *const DomainBootInfo) -> ! {
    let Some(boot_info) = (unsafe { boot_info_ptr.as_ref() }) else {
        halt_forever()
    };
    device_bootstrap::console_write(boot_info, b"Hardware Domain bootstrap entered\n");
    device_bootstrap::run(boot_info, false);

    loop {
        let _ = unsafe { invoke(boot_info.hypervisor_backend, HypercallNumber::Wait, 0, 0, 0) };
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    halt_forever()
}
