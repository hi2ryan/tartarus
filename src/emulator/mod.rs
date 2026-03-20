pub mod constants;
pub mod cpu;
pub mod error;
pub mod execution;
pub mod loader;
pub mod memory;
pub mod module;
pub mod pe;
pub mod syscalls;
pub mod thread;
pub mod utils;
pub mod windows;

use crate::emulator::{
    constants::{PAGE_SIZE, SENTINEL_RETURN_ADDRESS},
    cpu::Cpu,
    error::{EmulatorError, Result},
    memory::{VirtualMemory, page::PageKind},
    module::Module,
    syscalls::{SyscallProvider, ntdll},
    thread::{Thread, state::ThreadState},
    utils::{allocate_thread_stack, map_kuser_shared_data, map_peb},
    windows::{flags::MemoryProtection, structs::teb::TEB},
};
use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic};
use std::mem::offset_of;

// pub struct EmulationContext<'a> {
//     pub thread: &'a Thread,
//     pub mem: &'a VirtualMemory,
//     pub syscalls: &'a SyscallProvider,
// }

pub struct Emulator {
    pub mem: VirtualMemory,
    pub syscalls: SyscallProvider,

    pub images: Vec<Module>,
    executable_idx: Option<usize>,

    pub threads: Vec<Thread>,
    current_thread_idx: Option<usize>,

    pub instrumentation_callback: Option<u64>,
}

impl Emulator {
    /// Creates a new [`Emulator`]
    pub fn new() -> Self {
        // create memory
        let mut mem = VirtualMemory::new();

        // map KUSER_SHARED_DATA
        map_kuser_shared_data(&mut mem);

        // map PEB
        map_peb(&mut mem);

        // map the sentinel return address so memory can read at that address
        mem.alloc(
            SENTINEL_RETURN_ADDRESS & !0xFFF,
            PAGE_SIZE,
            MemoryProtection::READONLY,
            PageKind::Private,
        );

        // initialize syscalls
        let mut syscalls = SyscallProvider::default();
        ntdll::register_syscalls(&mut syscalls);

        Self {
            mem,
            syscalls,

            images: vec![],
            executable_idx: None,

            threads: vec![],
            current_thread_idx: None,

            instrumentation_callback: None,
        }
    }

    /// Creates a new [`Thread`].
    ///
    /// # Arguments
    /// - `start_addr` Where the thread will start (RIP).
    /// - `stack_size` The size of the thread's stack.
    pub fn create_thread(&mut self, start_addr: u64, stack_size: usize) -> Result<&Thread> {
        // create thread stack
        let (stack_base, stack_limit) = allocate_thread_stack(&mut self.mem, stack_size)?;

        // add one to the most recently created thread's id
        let id = self.threads.last().map(|t| t.id).unwrap_or(0) + 1;

        // create thread
        let thread = Thread::new(
            id,
            Cpu::default(),
            start_addr,
            stack_base,
            stack_limit,
            &mut self.mem,
        );
        thread.set_instrumentation_callback(&mut self.mem, self.instrumentation_callback)?;

        // push thread
        let idx = self.threads.len();
        self.threads.push(thread);

        Ok(&self.threads[idx])
    }

    /// Returns a reference to the executable image ([`Module`])
    pub fn executable(&self) -> &Module {
        &self.images[self.executable_idx.expect("no executable loaded")]
    }

    /// Returns a reference to the current [`Thread`]
    pub fn current_thread(&self) -> &Thread {
        &self.threads[self.current_thread_idx.expect("no threads")]
    }

    /// Returns a mutable reference to the current [`Thread`]
    pub fn current_thread_mut(&mut self) -> &mut Thread {
        &mut self.threads[self.current_thread_idx.expect("no threads")]
    }

    /// Returns a reference to the current thread's [`Cpu`]
    pub fn cpu(&self) -> &Cpu {
        &self.current_thread().cpu
    }

    /// Returns a mutable reference to the current thread's [`Cpu`]
    pub fn cpu_mut(&mut self) -> &mut Cpu {
        &mut self.current_thread_mut().cpu
    }

    /// Starts emulating execution.
    pub fn start(&mut self) -> Result<()> {
        // setup
        // - TLS callbacks
        // - DllMain's
        self.run_tls_callbacks()?;
        self.run_dll_entry_points()?;

        // get entry point
        let (base, entry) = {
            let executable = self.executable();
            (
                executable.base,
                executable.entry_point.expect("no executable entry point"),
            )
        };

        println!("[main] running entry point at {:#x}", entry);

        // setup registers
        let cpu = self.cpu_mut();
        cpu.rip = entry;
        cpu.rcx = base; // module_base
        cpu.rdx = 1; // DLL_PROCESS_ATTACH
        cpu.r8 = 0; // reserved

        // start emulating instructions
        self.run()
    }

    /// Dispatches an instrumentation callback to the currently running thread.
    fn dispatch_instrumentation_callback(&mut self) -> Result<()> {
        let teb_addr = self.current_thread().teb;
        let callback: u64 = self
            .mem
            .read(teb_addr + offset_of!(TEB, instrumentation_callback_sp) as u64)?;

        if callback == 0 {
            return Ok(());
        }

        let rip = self.cpu().rip;
        let rsp = self.cpu().rsp;

        // save previous pc and sp into TEB
        self.mem.write(
            teb_addr + offset_of!(TEB, instrumentation_callback_previous_pc) as u64,
            rip,
        )?;
        self.mem.write(
            teb_addr + offset_of!(TEB, instrumentation_callback_previous_sp) as u64,
            rsp,
        )?;

        // r10 = origin (where syscall was called from i.e. current rip)
        // rcx = callback address
        // rax = already set by syscall handler (return value)
        let cpu = self.cpu_mut();
        cpu.r10 = rip;
        cpu.rcx = callback;
        cpu.rip = callback;

        Ok(())
    }

    /// Runs the entry point (DllMain, etc...) of all loaded Portable Executables that are not
    /// from the main executable image.
    fn run_dll_entry_points(&mut self) -> Result<()> {
        let executable_idx = self.executable_idx.expect("no executable loaded");

        for i in 0..self.images.len() {
            if i == executable_idx {
                // skip executable
                continue;
            }

            let base = self.images[i].base;
            let Some(entry_point) = self.images[i].entry_point else {
                // no entry point
                continue;
            };

            println!(
                "[dll] running entry point at {:#x} ({})",
                entry_point, self.images[i].name
            );

            // setup registers
            let cpu = self.cpu_mut();
            cpu.rip = entry_point;
            cpu.rcx = base; // module_base
            cpu.rdx = 1; // DLL_PROCESS_ATTACH
            cpu.r8 = 0; // reserved

            self.run_until_ret()?;
        }

        Ok(())
    }

    /// Runs the TLS callbacks of all loaded Portable Executables.
    fn run_tls_callbacks(&mut self) -> Result<()> {
        for i in 0..self.images.len() {
            let callbacks = self.images[i].tls_callbacks();
            let base = self.images[i].base;

            for addr in callbacks {
                println!(
                    "[tls] running callback at {:#x} ({})",
                    addr, self.images[i].name
                );

                // setup registers
                let cpu = self.cpu_mut();
                cpu.rip = addr;
                cpu.rcx = base; // module_base
                cpu.rdx = 1; // DLL_PROCESS_ATTACH
                cpu.r8 = 0; // reserved

                self.run_until_ret()?;
            }
        }

        Ok(())
    }

    /// Starts emulating instructions.
    fn run(&mut self) -> Result<()> {
        loop {
            let thread_count = self.threads.len();

            for i in 0..thread_count {
                // make sure the thread is running
                if !matches!(self.threads[i].state, ThreadState::Running) {
                    continue;
                }

                // swap to this thread
                self.current_thread_idx = Some(i);

                // read instruction
                let rip = self.threads[i].cpu.rip;
                let bytes = self.mem.read_bytes(rip, 15)?;
                let instruction = self.decode(rip, &bytes)?;

                // ensure the instruction is executable
                match self.mem.is_executable(rip, instruction.len()) {
                    Ok(executable) if !executable => {
                        eprintln!(
                            "[main] execution failed at {:#x}: invalid access/protection",
                            rip
                        );
                        break;
                    }
                    Err(err) => {
                        eprintln!("[main] execution failed at {:#x}: {}", rip, err);
                        break;
                    }

                    _ => self.execute(instruction)?,
                };
            }

            // check if all threads are done
            if self
                .threads
                .iter()
                .all(|t| matches!(t.state, ThreadState::Terminated))
            {
                break;
            }
        }

        Ok(())
    }

    /// Emulates instructions on the current thread until a return is detected
    /// (until our sentinel return address is hit).
    fn run_until_ret(&mut self) -> Result<()> {
        // push sentinel return address onto stack
        let cpu = self.cpu_mut();
        cpu.rsp -= 8;
        let rsp = cpu.rsp;
        self.mem.write(rsp, SENTINEL_RETURN_ADDRESS)?;

        loop {
            let rip = self.cpu().rip;
            if rip == SENTINEL_RETURN_ADDRESS {
                // returned
                break;
            }

            // read instruction
            let bytes = self.mem.read_bytes(rip, 15)?;
            let instruction = self.decode(rip, &bytes)?;

            // ensure the instruction is executable
            match self.mem.is_executable(rip, instruction.len()) {
                Ok(executable) if !executable => {
                    eprintln!(
                        "[main] execution failed at {:#x}: invalid access/protection",
                        rip
                    );
                    break;
                }
                Err(err) => {
                    eprintln!("[main] execution failed at {:#x}: {}", rip, err);
                    break;
                }

                // executable
                _ => self.execute(instruction)?,
            };
        }

        Ok(())
    }

    /// Decodes bytes into an [`Instruction`], returning an
    /// `Err(EmulatorError::InvalidInstruction)` if it is an invalid instruction.
    fn decode(&self, rip: u64, bytes: &[u8]) -> Result<Instruction> {
        let mut decoder = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE);

        let instruction = decoder.decode();
        if instruction.is_invalid() {
            return Err(EmulatorError::InvalidInstruction(rip));
        }

        Ok(instruction)
    }

    /// Emulates the execution of an [`Instruction`].
    fn execute(&mut self, instruction: Instruction) -> Result<()> {
        match instruction.mnemonic() {
            Mnemonic::Syscall => self.exec_syscall(instruction),

            m => Err(EmulatorError::UnimplementedInstruction(m)),
        }
    }
}
