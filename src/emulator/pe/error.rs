use thiserror::Error;

pub type Result<T> = std::result::Result<T, PEError>;

#[derive(Debug, Error)]
pub enum PEError {
    #[error("unknown relocation type: {0:#x}")]
    UnknownRelocationType(u16),

    #[error("missing dll dependency: {0}")]
    MissingDependency(String),

    #[error("no export directory")]
    NoExportDirectory,

    #[error("export not found")]
    ExportNotFound,
}
