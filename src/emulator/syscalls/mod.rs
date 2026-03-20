pub mod ntdll;

use std::collections::HashMap;
use crate::emulator::Emulator;

pub type SyscallId = u32;
pub trait Syscall {
    fn name(&self) -> &'static str;

    fn run(&self, emu: &mut Emulator);
}

#[derive(Default)]
pub struct SyscallProvider {
    pub handlers: HashMap<SyscallId, Box<dyn Syscall>>,
}

impl SyscallProvider {
    pub fn register(&mut self, id: SyscallId, handler: Box<dyn Syscall>) {
        self.handlers.insert(id, handler);
    }
}
