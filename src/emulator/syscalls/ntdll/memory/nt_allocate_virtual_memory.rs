use crate::emulator::{Emulator, syscalls::Syscall};

pub struct NtAllocateVirtualMemory;

impl Syscall for NtAllocateVirtualMemory {
    fn name(&self) -> &'static str {
        "NtAllocateVirtualMemory"
    }

    fn run(&self, emu: &mut Emulator) {
        // rcx        = ProcessHandle
        // rdx        = &BaseAddress
        // r8         = ZeroBits
        // r9  		  = &RegionSize
        // [rsp+0x28] = AllocationType
        // [rsp+0x30] = Protect

        // emu.cpu.rax = 0; // STATUS_SUCCESS
        todo!()
    }
}
