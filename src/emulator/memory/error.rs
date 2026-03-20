use thiserror::Error;
use crate::emulator::memory::MemoryOperation;

pub type Result<T> = std::result::Result<T, MemoryError>;

#[derive(Debug, Error)]
pub enum MemoryError {
    #[error("address {addr:#x} is not mapped")]
    UnmappedAddress { addr: u64 },

    #[error("page at {addr:#x} is not committed")]
    PageNotCommitted { addr: u64 },

    #[error("page at {addr:#x} does not allow {operation:?}")]
    ProtectionViolation {
        addr: u64,
        operation: MemoryOperation,
    },
}
