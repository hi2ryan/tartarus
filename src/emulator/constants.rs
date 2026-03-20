/// The virtual memory page size.
pub const PAGE_SIZE: usize = 0x1000;

/// Address specifying where to allocate KUSER_SHARED_DATA.
pub const KUSER_SHARED_DATA_ADDRESS: u64 = 0x7FFE0000;

/// Address specifying where to allocate the PEB.
pub const PEB_ADDRESS: u64 = 0x7FFFFFFF0000;

/// Address specifying where to allocate PEB_LDR_DATA.
pub const PEB_LDR_ADDRESS: u64 = 0x7FFFFFFFB000;

/// Base address specifying where to start allocating TEB's.
pub const TEB_BASE_ADDRESS: u64 = 0x7FFFFFFFE000;

/// Address specifying where to allocate the heap.
pub const HEAP_ADDRESS: u64 = 0x7FFFFFFFA000;

/// Base address specifying where to start allocating threads' stacks.
pub const STACK_BASE_ADDRESS: u64 = 0x7FFFFF0000;

/// The default stack size of a thread.
pub const DEFAULT_STACK_SIZE: usize = 0x100000; // 1MB

/// Address used for detecting returns.
pub const SENTINEL_RETURN_ADDRESS: u64 = 0xDEADBEEFDEADBEEF;
