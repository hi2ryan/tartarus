pub mod state;

use std::mem::offset_of;

use crate::emulator::{
    constants::{PEB_ADDRESS, TEB_BASE_ADDRESS},
    cpu::Cpu,
    error::Result,
    memory::{VirtualMemory, page::PageKind},
    thread::state::ThreadState,
    windows::{
        flags::MemoryProtection,
        structs::teb::{NtTIB, TEB},
    },
};

/// Represents a thread.
pub struct Thread {
    /// The identifier of the thread.
    pub id: u32,

    /// The CPU of the thread.
    pub cpu: Cpu,

    /// The address of the thread's TEB
    pub teb: u64,

    /// The start address of the thread.
    pub start_address: u64,

    /// The base (top) of the thread's stack, i.e. the highest address.
    /// `rsp` starts here and grows downward toward `stack_limit`.
    pub stack_base: u64,

    /// The limit (bottom) of the thread's stack, i.e. the lowest address.
    /// Accessing memory below this address is a stack overflow.
    pub stack_limit: u64,

    /// The current state of the thread.
    pub state: ThreadState,
}

impl Thread {
    /// Creates a new [`Thread`]
    pub fn new(
        id: u32,
        mut cpu: Cpu,
        start_address: u64,
        stack_base: u64,
        stack_limit: u64,
        mem: &mut VirtualMemory,
    ) -> Self {
        // map TEB
        let teb = map_teb(mem, stack_base, stack_limit);

        // setup registers
        cpu.rip = start_address;
        cpu.rsp = (stack_base - 8) & !0xF; // 16-byte alignment
        cpu.gs_base = teb;

        Self {
            id,
            cpu,
            teb,
            start_address,
            stack_base,
            stack_limit,
            state: ThreadState::Suspended,
        }
    }

	/// Sets the instrumentation callback field of the thread's [`TEB`].
    pub fn set_instrumentation_callback(
        &self,
        mem: &mut VirtualMemory,
        callback: Option<u64>,
    ) -> Result<()> {
        let callback_addr = callback.unwrap_or(0u64);

        Ok(mem.write_raw(
            self.teb + offset_of!(TEB, instrumentation_callback_sp) as u64,
            callback_addr,
        )?)
    }
}

/// Maps the Thread Environment Block ([`TEB`]) of a thread to virtual memory.
///
/// # Returns
/// The address of the mapped [`TEB`].
fn map_teb(mem: &mut VirtualMemory, stack_base: u64, stack_limit: u64) -> u64 {
    // allocate TEB
    let teb_addr = mem.alloc_after(
        TEB_BASE_ADDRESS,
        size_of::<TEB>(),
        MemoryProtection::READWRITE,
        PageKind::Private,
    );

    // build TEB
    let teb = TEB {
        nt_tib: NtTIB {
            stack_base: stack_base as *mut _,
            stack_limit: stack_limit as *mut _,
            self0: teb_addr as *mut _,
            ..Default::default()
        },

        process_environment_block: PEB_ADDRESS as *mut _,
        ..Default::default()
    };

    // write TEB
    mem.write_raw(teb_addr, teb).expect("failed to write TEB");

    teb_addr
}
