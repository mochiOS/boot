#![no_std]
#![no_main]

use core::panic::PanicInfo;

mod block_channel;
mod domain_hypercall;

use block_channel::{Channel, ACK, COMPLETED, READ};
use domain_hypercall::{halt_forever, invoke};
use mnu_abi::hypervisor::{
    DomainBootInfo, HypercallNumber, DOMAIN_ROLE_APPLICATION, HYPERCALL_UNSUPPORTED,
};

const DENIED: u8 = 3;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.domain_entry")]
pub unsafe extern "sysv64" fn domain_entry(boot_info_ptr: *const DomainBootInfo) -> ! {
    let Some(boot_info) = (unsafe { boot_info_ptr.as_ref() }) else {
        halt_forever()
    };
    let channel = Channel::new(boot_info, DOMAIN_ROLE_APPLICATION, 5, 14);
    for call in [
        HypercallNumber::DeviceQuery,
        HypercallNumber::DeviceClaim,
        HypercallNumber::DeviceActivate,
    ] {
        if unsafe { invoke(boot_info.hypervisor_backend, call, 0x18, 0, 0) }
            != HYPERCALL_UNSUPPORTED
        {
            channel.fail()
        }
    }

    // The data endpoint cannot authorize a read or acknowledge a future delivery.
    if channel.try_send(16, &[READ]) || channel.try_send(16, &[ACK]) {
        channel.fail()
    }

    channel.send(0xff);
    channel.expect(DENIED);
    channel.send(READ);
    channel.expect(COMPLETED);

    let sector = channel.receive::<512>(16, 2);
    let marker = b"mochiOS virtio-blk DMA test\n";
    if !sector.starts_with(marker) || sector[marker.len()..].iter().any(|&byte| byte != 0) {
        channel.fail()
    }
    channel.send_frame(16, &[ACK]);

    channel.send(READ);
    channel.expect(DENIED);
    channel.complete()
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    halt_forever()
}
