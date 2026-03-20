pub mod error;
pub mod page;
pub mod utils;

use crate::emulator::{
    constants::PAGE_SIZE,
    memory::{
        error::{MemoryError, Result},
        page::{Page, PageKind, PageState},
        utils::{align_page, align_page_up},
    },
    windows::flags::MemoryProtection,
};
use std::{collections::HashMap, fmt::Debug, mem, ptr, slice};

/// Represents a memory operation.
#[derive(Clone, Copy, Debug)]
pub enum MemoryOperation {
    Read,
    Write,
    Execute,
}

/// Represents the virtual memory of a process.
pub struct VirtualMemory {
    pages: HashMap<u64, Page>,
}

impl VirtualMemory {
    /// Creates a new [`VirtualMemory`], initialized with no pages allocated.
    pub fn new() -> Self {
        Self {
            pages: HashMap::new(),
        }
    }

    /// Returns the virtual memory [`Page`] at the given address, if mapped.
    pub fn page_at(&self, addr: u64) -> Option<&Page> {
        let aligned_addr = align_page(addr);
        self.pages.get(&aligned_addr)
    }

    /// Reserves pages of virtual memory starting at `addr` rounded down
    /// and ending at `addr + size` rounded up.
    ///
    /// # Returns
    /// The start address of the first [`Page`] reserved.
    pub fn reserve(
        &mut self,
        addr: u64,
        size: usize,
        protection: MemoryProtection,
        kind: PageKind,
    ) -> u64 {
        let start = align_page(addr);
        let end = align_page_up(addr + size as u64);

        for page_addr in (start..end).step_by(PAGE_SIZE) {
            self.pages.insert(
                page_addr,
                Page {
                    data: None,
                    protection,
                    state: PageState::Reserved,
                    kind,
                },
            );
        }

        start
    }

    /// Commits pages of already reserved virtual memory starting at `addr` rounded down
    /// and ending at `addr + size` rounded up.
    ///
    /// # Returns
    /// - `Ok(())` if the operation was successful.
    /// - `Err(MemoryError::UnmappedAddress)` if one of the addresses were not mapped.
    pub fn commit(&mut self, addr: u64, size: usize, protection: MemoryProtection) -> Result<()> {
        let start = align_page(addr);
        let end = align_page_up(addr + size as u64);

        for page_addr in (start..end).step_by(PAGE_SIZE) {
            let page = self
                .pages
                .get_mut(&page_addr)
                .ok_or(MemoryError::UnmappedAddress { addr: page_addr })?;

            if matches!(page.state, PageState::Committed) {
                continue;
            }

            page.data = Some(Box::new([0u8; PAGE_SIZE]));
            page.state = PageState::Committed;
            page.protection = protection;
        }

        Ok(())
    }

    /// Reserves and commits pages of virtual memory starting at `addr` rounded down
    /// and ending at `addr + size` rounded up.
    ///
    /// # Returns
    /// The start address of the first [`Page`] allocated.
    pub fn alloc(
        &mut self,
        addr: u64,
        size: usize,
        protection: MemoryProtection,
        kind: PageKind,
    ) -> u64 {
        let start = align_page(addr);
        let end = align_page_up(addr + size as u64);

        for page_addr in (start..end).step_by(PAGE_SIZE) {
            self.pages.insert(
                page_addr,
                Page {
                    data: Some(Box::new([0u8; PAGE_SIZE])),
                    protection,
                    state: PageState::Committed,
                    kind,
                },
            );
        }

        start
    }

    /// Allocates virtual memory by looking for available pages from a predetermined base address.
    pub fn alloc_anywhere(
        &mut self,
        size: usize,
        protection: MemoryProtection,
        kind: PageKind,
    ) -> u64 {
        const MEM_ALLOC_BASE: u64 = 0x10000;

        let page_count = align_page_up(size as u64) / PAGE_SIZE as u64;
        let mut curr_addr = MEM_ALLOC_BASE;
        loop {
            let end = curr_addr + page_count * PAGE_SIZE as u64;

            // check if all pages within curr_addr + size are free
            let free = (curr_addr..end)
                .step_by(PAGE_SIZE)
                .all(|page_addr| !self.pages.contains_key(&page_addr));

            if free {
                // all pages are free so allocate here
                return self.alloc(curr_addr, size, protection, kind);
            }

            curr_addr += PAGE_SIZE as u64;
        }
    }

	/// Locates a gap in virtual memory by looking for available pages starting from `base_addr`
    pub fn gap_after(
        &mut self,
		base_addr: u64,
        size: usize,
    ) -> u64 {
        let page_count = align_page_up(size as u64) / PAGE_SIZE as u64;
        let mut curr_addr = base_addr;

        loop {
            let end = curr_addr + page_count * PAGE_SIZE as u64;

            // check if all pages within curr_addr + size are free
            let free = (curr_addr..end)
                .step_by(PAGE_SIZE)
                .all(|page_addr| !self.pages.contains_key(&page_addr));

            if free {
                // all pages are free so allocate here
                return curr_addr;
            }

            curr_addr += PAGE_SIZE as u64;
        }
    }

	/// Allocates virtual memory by looking for available pages starting from `base_addr`
    pub fn alloc_after(
        &mut self,
		base_addr: u64,
        size: usize,
        protection: MemoryProtection,
        kind: PageKind,
    ) -> u64 {
        let page_count = align_page_up(size as u64) / PAGE_SIZE as u64;
        let mut curr_addr = base_addr;

        loop {
            let end = curr_addr + page_count * PAGE_SIZE as u64;

            // check if all pages within curr_addr + size are free
            let free = (curr_addr..end)
                .step_by(PAGE_SIZE)
                .all(|page_addr| !self.pages.contains_key(&page_addr));

            if free {
                // all pages are free so allocate here
                return self.alloc(curr_addr, size, protection, kind);
            }

            curr_addr += PAGE_SIZE as u64;
        }
    }

    /// Frees virtual memory pages starting from `addr` and ending at `addr + size`.
    ///
    /// # Returns
    /// Whether the pages were all successfully freed.
    pub fn free(&mut self, addr: u64, size: usize) -> bool {
        let start = align_page(addr);
        let end = align_page_up(addr + size as u64);

        let mut all_freed = true;
        for page_addr in (start..end).step_by(PAGE_SIZE) {
            all_freed &= self.pages.remove(&page_addr).is_some();
        }

        all_freed
    }

	/// Reads bytes from virtual memory starting from `addr` and ending at `addr + size`,
	/// ignoring the protection of the pages it encompasses.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
    pub fn read_bytes_raw(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        let mut result = Vec::with_capacity(size);
        let mut remaining = size;
        let mut current = addr;

        while remaining > 0 {
			// align offset to page
            let aligned = align_page(current);
            let offset = (current - aligned) as usize;

			// get page
            let page = self
                .pages
                .get(&aligned)
                .ok_or(MemoryError::UnmappedAddress { addr: current })?;

			// check if the page is committed
            if !matches!(page.state, PageState::Committed) {
				// page not committed
                return Err(MemoryError::PageNotCommitted { addr: current });
            }

			// read bytes in page
            let chunk = (PAGE_SIZE - offset).min(remaining);
			let data = page.data.as_ref().unwrap();
            result.extend_from_slice(&data[offset..offset + chunk]);
            remaining -= chunk;
            current += chunk as u64;
        }

        Ok(result)
    }

	/// Writes bytes to virtual memory starting from `addr` and ending at `addr + size`,
	/// ignoring the protection of the pages it encompasses.
	///
	/// # Returns
	/// - `Ok(())` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
    pub fn write_bytes_raw(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        let mut remaining = bytes.len();
        let mut current = addr;
        let mut src_offset = 0;

        while remaining > 0 {
			// align offset to page
            let aligned = align_page(current);
            let offset = (current - aligned) as usize;

			// get page
            let page = self
                .pages
                .get_mut(&aligned)
                .ok_or(MemoryError::UnmappedAddress { addr: current })?;

			// check if the page is committed
            if !matches!(page.state, PageState::Committed) {
				// page not committed
                return Err(MemoryError::PageNotCommitted { addr: current });
            }

			// write bytes in page
            let chunk = (PAGE_SIZE - offset).min(remaining);
			let data = page.data.as_mut().unwrap();
            data[offset..offset + chunk]
                .copy_from_slice(&bytes[src_offset..src_offset + chunk]);
            remaining -= chunk;
            current += chunk as u64;
            src_offset += chunk;
        }

        Ok(())
    }

	/// Reads `T` from virtual memory starting from `addr`, ignoring the
	/// protection of the pages it encompasses.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
    pub fn read_raw<T>(&self, addr: u64) -> Result<T> {
        let bytes = self.read_bytes_raw(addr, size_of::<T>())?;
        let mut value = mem::MaybeUninit::<T>::uninit();
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                value.as_mut_ptr() as *mut u8,
                size_of::<T>(),
            );
            Ok(value.assume_init())
        }
    }

	/// Writes a given `T` to virtual memory starting from `addr`, ignoring the
	/// protection of the pages it encompasses.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
    pub fn write_raw<T>(&mut self, addr: u64, value: T) -> Result<()> {
        let bytes =
            unsafe { slice::from_raw_parts(&value as *const T as *const u8, size_of::<T>()) };
        self.write_bytes_raw(addr, bytes)
    }

	/// Reads bytes from virtual memory starting from `addr` and ending at `addr + size`.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
	/// - `Err(MemoryError::ProtectionViolation)` if one or more of the pages did not allow reading.
    pub fn read_bytes(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        let mut result = Vec::with_capacity(size);
        let mut remaining = size;
        let mut current = addr;

        while remaining > 0 {
			// calculate page offset
            let aligned = align_page(current);
            let offset = (current - aligned) as usize;

			// get page
            let page = self
                .pages
                .get(&aligned)
                .ok_or(MemoryError::UnmappedAddress { addr: current })?;

			// check if the page is committed
            if !matches!(page.state, PageState::Committed) {
				// page not committed
                return Err(MemoryError::PageNotCommitted { addr: current });
            }

			// check if the page is readable
            if !page.protection.is_accessible() || !page.protection.is_readable() {
				// protection violation
                return Err(MemoryError::ProtectionViolation {
                    addr: current,
                    operation: MemoryOperation::Read,
                });
            }

			// read bytes in page
            let chunk = (PAGE_SIZE - offset).min(remaining);
			let data = page.data.as_ref().unwrap();
            result.extend_from_slice(&data[offset..offset + chunk]);
            remaining -= chunk;
            current += chunk as u64;
        }

        Ok(result)
    }

	/// Writes bytes to virtual memory starting from `addr` and ending at `addr + size`.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
	/// - `Err(MemoryError::ProtectionViolation)` if one or more of the pages did not allow writing.
    pub fn write_bytes(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        let mut remaining = bytes.len();
        let mut current = addr;
        let mut src_offset = 0;

        while remaining > 0 {
			// calculate page offset
            let aligned = align_page(current);
            let offset = (current - aligned) as usize;

			// get page
            let page = self
                .pages
                .get_mut(&aligned)
                .ok_or(MemoryError::UnmappedAddress { addr: current })?;

			// check if the page is committed
            if !matches!(page.state, PageState::Committed) {
				// page not committed
                return Err(MemoryError::PageNotCommitted { addr: current });
            }

			// check if the page is readable
            if !page.protection.is_accessible() || !page.protection.is_writable() {
				// protection violation
                return Err(MemoryError::ProtectionViolation {
                    addr: current,
                    operation: MemoryOperation::Write,
                });
            }

			// write bytes in page
            let chunk = (PAGE_SIZE - offset).min(remaining);
			let data = page.data.as_mut().unwrap();
            data[offset..offset + chunk]
                .copy_from_slice(&bytes[src_offset..src_offset + chunk]);
            remaining -= chunk;
            current += chunk as u64;
            src_offset += chunk;
        }

        Ok(())
    }

	/// Reads a `T` from virtual memory starting from `addr`.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
	/// - `Err(MemoryError::ProtectionViolation)` if one or more of the pages did not allow reading.
    pub fn read<T>(&self, addr: u64) -> Result<T> {
        let size = size_of::<T>();
        let bytes = self.read_bytes(addr, size)?;

        let mut value = mem::MaybeUninit::<T>::uninit();
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), value.as_mut_ptr() as *mut u8, size);
            Ok(value.assume_init())
        }
    }

	/// Writes a `T` to virtual memory starting from `addr`.
	///
	/// # Returns
	/// - `Ok(Vec<u8>)` if the operation was successful.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
	/// - `Err(MemoryError::ProtectionViolation)` if one or more of the pages did not allow writing.
    pub fn write<T>(&mut self, addr: u64, value: T) -> Result<()> {
        let size = size_of::<T>();
        let bytes = unsafe { slice::from_raw_parts(&value as *const T as *const u8, size) };
        self.write_bytes(addr, bytes)
    }

	/// Sets the protection of the virtual memory pages encompassing `addr` through `addr + size`
	/// to `protection`.
	pub fn set_protection(&mut self, addr: u64, size: usize, protection: MemoryProtection) -> Result<()> {
		let start = align_page(addr);
        let end = align_page_up(addr + size as u64);

        for page_addr in (start..end).step_by(PAGE_SIZE) {
            let page = self
                .pages
                .get_mut(&page_addr)
                .ok_or(MemoryError::UnmappedAddress { addr: page_addr })?;

            // check if the page is committed
            if !matches!(page.state, PageState::Committed) {
				// page not committed
                return Err(MemoryError::PageNotCommitted { addr: page_addr });
            }

			page.protection = protection;
        }

        Ok(())
	}

	/// Checks whether virtual memory pages encompassing `addr` to `addr + size` are executable.
	///
	/// # Returns
	/// - `Ok(true)` if the pages are all executable.
	/// - `Ok(false)` if the pages are not accessible or executable.
	/// - `Err(MemoryError::UnmappedAddress)` if one or more of the pages were not mapped (reserved).
	/// - `Err(MemoryError::PageNotCommitted)` if one or more of the pages were not pages.
	pub fn is_executable(&self, addr: u64, size: usize) -> Result<bool> {
		// align start & end
		let start = align_page(addr);
        let end = align_page_up(addr + size as u64);

		// iterate all pages encompassing addr & size
        for page_addr in (start..end).step_by(PAGE_SIZE) {
            let page = self
                .pages
                .get(&page_addr)
                .ok_or(MemoryError::UnmappedAddress { addr: page_addr })?;

            // check if the page is committed
            if !matches!(page.state, PageState::Committed) {
				// page not committed
                return Err(MemoryError::PageNotCommitted { addr: page_addr });
            }

			if !page.protection.is_accessible() || !page.protection.is_executable() {
				return Ok(false);
			}
        }

        Ok(true)
	}
}
