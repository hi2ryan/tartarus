pub mod context;
pub mod kuser;
pub mod pe;
pub mod peb;
pub mod teb;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ListEntry {
    pub f_link: *mut ListEntry,
    pub b_link: *mut ListEntry,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ClientId {
    pub unique_process: u64,
    pub unique_thread: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct UnicodeString {
    pub len: u16,
    pub max_len: u16,
    pub buf: *mut u16,
}
