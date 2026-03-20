use crate::emulator::windows::structs::pe::{ImageDosHeader, ImageNtHeaders, ImageSectionHeader};
use std::slice;

/// Represents a Portable Executable image
pub struct PEImage {
    pub data: Vec<u8>,
}

impl PEImage {
    /// Creates a new [`PEImage`] from the raw bytes.
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Returns the PE's [`ImageDosHeader`]
    #[inline]
    pub fn dos_header(&self) -> &ImageDosHeader {
        unsafe { &*self.data.as_ptr().cast() }
    }

    /// Returns the PE's [`ImageNtHeaders`]
    pub fn nt_headers(&self) -> &ImageNtHeaders {
        unsafe {
            let dos_header = self.dos_header();
            let nt_offset = dos_header.e_lfanew as usize;

            &*self.data.as_ptr().add(nt_offset).cast()
        }
    }

    /// Returns an iterator over all of the image's sections.
    pub fn sections(&self) -> impl Iterator<Item = &ImageSectionHeader> {
        let nt_headers = self.nt_headers();
        let section_count = nt_headers.file_header.number_of_sections as usize;

        let first_section = unsafe {
            let nt_ptr = nt_headers as *const ImageNtHeaders;
            let section_ptr = nt_ptr.add(1).cast::<ImageSectionHeader>();
            slice::from_raw_parts(section_ptr, section_count)
        };

        first_section.iter()
    }
}
