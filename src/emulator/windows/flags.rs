use bitflags::bitflags;

bitflags! {
	/// Memory protection flags.
	#[derive(Clone, Copy)]
    pub struct MemoryProtection: u32 {
        const NOACCESS          = 0x01;
        const READONLY          = 0x02;
        const READWRITE         = 0x04;
        const WRITECOPY         = 0x08;

        const EXECUTE           = 0x10;
        const EXECUTE_READ      = 0x20;
        const EXECUTE_READWRITE = 0x40;
        const EXECUTE_WRITECOPY = 0x80;

        const GUARD             = 0x100;
        const NOCACHE           = 0x200;
        const WRITECOMBINE      = 0x400;
    }
}

impl MemoryProtection {
    pub fn is_readable(&self) -> bool {
        self.intersects(
            MemoryProtection::READONLY
                | MemoryProtection::READWRITE
                | MemoryProtection::WRITECOPY
                | MemoryProtection::EXECUTE_READ
                | MemoryProtection::EXECUTE_READWRITE
                | MemoryProtection::EXECUTE_WRITECOPY,
        )
    }

    pub fn is_writable(&self) -> bool {
        self.intersects(
            MemoryProtection::READWRITE
                | MemoryProtection::WRITECOPY
                | MemoryProtection::EXECUTE_READWRITE
                | MemoryProtection::EXECUTE_WRITECOPY,
        )
    }

    pub fn is_executable(&self) -> bool {
        self.intersects(
            MemoryProtection::EXECUTE
                | MemoryProtection::EXECUTE_READ
                | MemoryProtection::EXECUTE_READWRITE
                | MemoryProtection::EXECUTE_WRITECOPY,
        )
    }

    pub fn is_accessible(&self) -> bool {
        !self.intersects(MemoryProtection::NOACCESS | MemoryProtection::GUARD)
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, Default)]
    pub struct RFlags: u64 {
        /// Set if the last operation produced a carry out of the MSB (unsigned overflow).
        const CF = 1 << 0;

        /// Set if the low byte of the result has an even number of set bits.
        const PF = 1 << 2;

        /// Set if there was a carry from bit 3 to bit 4 in the last operation.
        const AF = 1 << 4;

        /// Set if the result of the last operation was zero.
        const ZF = 1 << 6;

        /// Set if the MSB (sign bit) of the result is set (result is negative).
        const SF = 1 << 7;

        /// Enables single-step debugging — raises #DB after every instruction.
        const TF = 1 << 8;

        /// Enables hardware interrupts when set.
        const IF = 1 << 9;

        /// Controls string operation direction: 0 = increment, 1 = decrement.
        const DF = 1 << 10;

        /// Set if the last operation produced a signed overflow.
        const OF = 1 << 11;

        /// I/O privilege level — controls access to I/O ports (2 bits).
        const IOPL = 3 << 12;

        /// Nested task flag — controls chaining of interrupted tasks.
        const NT = 1 << 14;

        /// Resume flag — suppresses debug exceptions on the next instruction.
        const RF = 1 << 16;

        /// Virtual 8086 mode.
        const VM = 1 << 17;

        /// Alignment check — raises #AC on unaligned memory access in ring 3.
        const AC = 1 << 18;

        /// Virtual interrupt flag — virtual image of IF for virtual 8086 mode.
        const VIF = 1 << 19;

        /// Virtual interrupt pending — indicates a virtual interrupt is pending.
        const VIP = 1 << 20;

        /// ID flag — if software can toggle this, CPUID is supported.
        const ID = 1 << 21;
    }
}
