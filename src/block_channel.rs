//! Single-use sector read through the IPM's measured endpoints.
use crate::domain_hypercall::{invoke, invoke_raw, shutdown};
use mnu_abi::hypervisor::{DomainBootInfo, HypercallNumber, ShutdownReason};

pub const READ: u8 = 1;
pub const COMPLETED: u8 = 2;
pub const ACK: u8 = 4;

const SEND: u64 = 0x4541_0100;
const RECEIVE: u64 = 0x4541_0101;
const MAILBOX: *mut u8 = 0x30000 as *mut u8;

pub struct Channel {
    backend: u32,
    port: u64,
}

impl Channel {
    pub fn new(info: &DomainBootInfo, role: u32, id: u32, port: u64) -> Self {
        let channel = Self {
            backend: info.hypervisor_backend,
            port,
        };
        if info.validate().is_err() || info.domain_role != role || info.domain_id != id {
            channel.fail()
        }
        channel
    }

    pub fn send(&self, message: u8) {
        self.send_frame(self.port, &[message]);
    }

    pub fn send_frame(&self, port: u64, frame: &[u8]) {
        if !self.try_send(port, frame) {
            self.fail()
        }
    }

    pub fn try_send(&self, port: u64, frame: &[u8]) -> bool {
        if frame.is_empty() || frame.len() > 512 {
            return false;
        }

        // The fixed mailbox is private and outside the device DMA window.
        unsafe { core::ptr::copy_nonoverlapping(frame.as_ptr(), MAILBOX, frame.len()) };
        unsafe { invoke_raw(self.backend, SEND, port, frame.len() as u64, 0) == 0 }
    }

    pub fn expect(&self, message: u8) {
        if self.receive::<1>(self.port, 4) != [message] {
            self.fail()
        }
    }

    pub fn receive<const N: usize>(&self, port: u64, peer: u64) -> [u8; N] {
        for _ in 0..4096 {
            match unsafe { invoke_raw(self.backend, RECEIVE, port, 0, 0) } {
                0 => unsafe {
                    invoke(self.backend, HypercallNumber::Yield, 0, 0, 0);
                },
                size if size == N as u64 && N <= 512 => {
                    // mBoot supplies the sender and generation independently of the payload.
                    let words = MAILBOX.cast::<u64>();
                    let identity = unsafe { (words.read_volatile(), words.add(1).read_volatile()) };
                    if identity != (peer, 1) {
                        self.fail()
                    }
                    return unsafe { MAILBOX.add(16).cast::<[u8; N]>().read() };
                }
                _ => self.fail(),
            }
        }
        self.fail()
    }

    pub fn fail(&self) -> ! {
        shutdown(self.backend, ShutdownReason::InitializationFailed)
    }

    pub fn complete(&self) -> ! {
        shutdown(self.backend, ShutdownReason::Completed)
    }
}
