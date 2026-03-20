use crate::emulator::syscalls::Syscall;

pub struct NtFreeVirtualMemory;

impl Syscall for NtFreeVirtualMemory {
	fn name(&self) -> &'static str {
		"NtFreeVirtualMemory"
	}

	fn run(&self, emu: &mut crate::emulator::Emulator) {
		todo!()
	}
}
