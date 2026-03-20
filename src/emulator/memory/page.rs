use crate::emulator::{constants::PAGE_SIZE, windows::flags::MemoryProtection};

#[derive(Clone, Copy)]
pub enum PageState {
    Reserved,
    Committed,
}

#[derive(Clone, Copy)]
pub enum PageKind {
    Private,
    Image,
    Mapped,
}

pub struct Page {
    pub data: Option<Box<[u8; PAGE_SIZE]>>,
    pub protection: MemoryProtection,
    pub state: PageState,
    pub kind: PageKind,
}
