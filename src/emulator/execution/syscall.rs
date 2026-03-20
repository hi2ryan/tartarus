use crate::emulator::{Emulator, error::Result, syscalls::Syscall};
use iced_x86::Instruction;

impl Emulator {
    pub fn exec_syscall(&mut self, _instruction: Instruction) -> Result<()> {
        let id = self.cpu().rax as u32;

        // get syscall handler
        let handler = self
            .syscalls
            .handlers
            .get(&id)
            .map(|h| h.as_ref() as *const dyn Syscall)
            .unwrap_or_else(|| panic!("unknown syscall: {:#x}", id));

        // log syscall
        let name = unsafe { &*handler }.name();
        println!("[syscall] {} ({:#x})", name, id);

        // dispatch syscall
        unsafe { &*handler }.run(self);

		self.dispatch_instrumentation_callback()
    }
}
