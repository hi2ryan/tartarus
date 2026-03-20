use crate::emulator::constants::PAGE_SIZE;

/// Aligns an address down to the nearest page boundary.
pub const fn align_page(addr: u64) -> u64 {
    addr & !(PAGE_SIZE as u64 - 1)
}

/// Aligns an address up to the next page boundary.
pub const fn align_page_up(addr: u64) -> u64 {
    (addr + (PAGE_SIZE as u64 - 1)) & !(PAGE_SIZE as u64 - 1)
}
