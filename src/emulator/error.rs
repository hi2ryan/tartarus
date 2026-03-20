use iced_x86::Mnemonic;
use thiserror::Error;
use crate::emulator::{memory::error::MemoryError, pe::error::PEError};

pub type Result<T> = std::result::Result<T, EmulatorError>;

#[derive(Debug, Error)]
pub enum EmulatorError {
	#[error(transparent)]
	MemoryError(#[from] MemoryError),

	#[error(transparent)]
	PEError(#[from] PEError),

	#[error("invalid instruction @ {0:#x}")]
	InvalidInstruction(u64),

	#[error("unimplemented instruction: {0:?}")]
	UnimplementedInstruction(Mnemonic),
}
