#![no_std]
#![no_main]

use core::panic::PanicInfo;
mod domain_hypercall;
#[cfg(any(feature = "domain-ipc", feature = "domain-share"))]
mod domain_frame;
#[cfg(any(feature = "domain-ipc", feature = "domain-share"))]
mod domain_ipc;
use domain_hypercall::{halt_forever, invoke};
use mnu_abi::hypervisor::{
    DomainBootInfo, HypercallNumber, ShutdownReason, HYPERVISOR_BACKEND_AMD_SVM,
    HYPERVISOR_BACKEND_INTEL_VMX,
};

static START_MESSAGE: &[u8] = b"Domain bootstrap entered\n";

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.domain_entry")]
pub unsafe extern "sysv64" fn domain_entry(boot_info_ptr: *const DomainBootInfo) -> ! {
    let Some(boot_info) = (unsafe { boot_info_ptr.as_ref() }) else {
        invalid_boot_info(HYPERVISOR_BACKEND_AMD_SVM)
    };
    if boot_info.validate().is_err() {
        invalid_boot_info(boot_info.hypervisor_backend)
    }

    let _ = unsafe {
        invoke(
            boot_info.hypervisor_backend,
            HypercallNumber::ConsoleWrite,
            START_MESSAGE.as_ptr() as u64,
            START_MESSAGE.len() as u64,
            0,
        )
    };
    #[cfg(any(feature = "domain-ipc", feature = "domain-share"))]
    if !domain_ipc::start(boot_info.hypervisor_backend) {
        invalid_boot_info(boot_info.hypervisor_backend);
    }
    #[cfg(feature = "domain-share-test")]
    {
        let verified = b"Application share limits verified\n";
        unsafe {
            invoke(
                boot_info.hypervisor_backend,
                HypercallNumber::ConsoleWrite,
                verified.as_ptr() as u64,
                verified.len() as u64,
                0,
            )
        };
    }
    // 受領票を保留する試験では、System が本文を受け取る機会を設ける。
    #[cfg(feature = "domain-ipc-yield")]
    {
        let turns = if cfg!(feature = "domain-share") { 256 } else { 64 };
        for _ in 0..turns {
            unsafe { invoke(boot_info.hypervisor_backend, HypercallNumber::Yield, 0, 0, 0) };
        }
    }

    // 共有時は凍結した送信元、それ以外は署名済みの入口への書き込み拒否を調べる。
    #[cfg(feature = "domain-ipc-fault")]
    unsafe {
        let target = if cfg!(feature = "domain-share") { 0x32000 } else { domain_entry as *const () as usize };
        core::arch::asm!("mov byte ptr [{target}], 0", target = in(reg) target, options(nostack));
        invalid_boot_info(boot_info.hypervisor_backend);
    }
    // 停止試験では自発的に終了せず、次の実行権を返し続ける。
    #[cfg(all(feature = "domain-resident", not(any(feature = "domain-ipc-exit", feature = "domain-ipc-fault"))))]
    loop {
        unsafe { invoke(boot_info.hypervisor_backend, HypercallNumber::Yield, 0, 0, 0) };
    }

    #[cfg(any(not(feature = "domain-resident"), feature = "domain-ipc-exit"))]
    complete(boot_info)
}

#[cfg(any(not(feature = "domain-resident"), feature = "domain-ipc-exit"))]
fn complete(boot_info: &DomainBootInfo) -> ! {
    let _ = unsafe {
        invoke(
            boot_info.hypervisor_backend,
            HypercallNumber::Yield,
            0,
            0,
            0,
        )
    };
    let _ = unsafe {
        invoke(
            boot_info.hypervisor_backend,
            HypercallNumber::Shutdown,
            ShutdownReason::Completed as u64,
            0,
            0,
        )
    };
    halt_forever()
}

fn invalid_boot_info(backend: u32) -> ! {
    if matches!(
        backend,
        HYPERVISOR_BACKEND_INTEL_VMX | HYPERVISOR_BACKEND_AMD_SVM
    ) {
        // SAFETY: The caller supplied the instruction selected by mBoot.
        let _ = unsafe {
            invoke(
                backend,
                HypercallNumber::Shutdown,
                ShutdownReason::InvalidBootInfo as u64,
                0,
                0,
            )
        };
    }
    halt_forever()
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    halt_forever()
}
