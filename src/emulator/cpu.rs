use crate::emulator::windows::{flags::RFlags, structs::context::{ThreadContext, XmmSaveArea}};

#[derive(Debug, Default)]
pub struct Cpu {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,

    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,

    pub rip: u64,
    pub rflags: RFlags,

    pub xmm: [u128; 16],

    pub gs_base: u64,
    pub fs_base: u64,
}

impl Cpu {
    pub fn ctx(&self) -> ThreadContext {
		let eflags = self.rflags.bits() as u32;
        ThreadContext {
			eflags,

            rax: self.rax,
            rbx: self.rbx,
            rcx: self.rcx,
            rdx: self.rdx,
            rsi: self.rsi,
            rdi: self.rdi,
            rbp: self.rbp,
            rsp: self.rsp,

            r8: self.r8,
            r9: self.r9,
            r10: self.r10,
            r11: self.r11,
            r12: self.r12,
            r13: self.r13,
            r14: self.r14,
            r15: self.r15,

            rip: self.rip,
            float_save: XmmSaveArea {
                xmm_registers: self.xmm,
                ..Default::default()
            },

            ..Default::default()
        }
    }

    pub fn set_ctx(&mut self, ctx: ThreadContext) {
		let rflags = RFlags::from_bits_truncate(ctx.eflags as u64);
		self.rflags = rflags;
    }
}
