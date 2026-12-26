#![no_std]
#![no_main]

use core::panic::PanicInfo;

mod block_channel;
mod device_bootstrap;
mod domain_hypercall;
mod domain_interrupt;
mod virtio_block;

use block_channel::{Channel, ACK, COMPLETED, READ};
use domain_hypercall::halt_forever;
use mnu_abi::hypervisor::{DomainBootInfo, DOMAIN_ROLE_HARDWARE};

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.domain_entry")]
pub unsafe extern "sysv64" fn domain_entry(boot_info_ptr: *const DomainBootInfo) -> ! {
    let Some(boot_info) = (unsafe { boot_info_ptr.as_ref() }) else {
        halt_forever()
    };
    let channel = Channel::new(boot_info, DOMAIN_ROLE_HARDWARE, 2, 15);
    // Data の専用構成だけが、IPM の許可後にここへ入場できる。
    let mode = unsafe { domain_hypercall::invoke_raw(boot_info.hypervisor_backend, 0x4541_0122, 0, 0, 0) };
    if mode == 0 {
        device_bootstrap::run_data(boot_info);
        channel.fail()
    }
    channel.expect(READ);
    device_bootstrap::run(boot_info, true);
    channel.send(COMPLETED);
    channel.expect(ACK);

    // The requester can see the result only after release and IPM confirmation.
    channel.send_frame(16, &virtio_block::sector());
    if channel.receive::<1>(16, 5) != [ACK] {
        channel.fail()
    }
    channel.complete()
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    halt_forever()
}
