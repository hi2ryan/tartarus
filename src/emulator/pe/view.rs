use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::emulator::{
    error::Result as EmulatorResult,
    memory::{VirtualMemory, page::PageKind},
    module::Module,
    pe::image::PEImage,
    windows::flags::MemoryProtection,
};

/// Represents a PE file containing information regarding the path as well as
/// the raw data.
pub struct PEView {
    pub path: PathBuf,
    pub image: PEImage,
}

impl PEView {
    /// Parses a [`PEView`] from a file path.
    ///
    /// # Arguments
    /// - `path` The file path.
    ///
    /// # Returns
    /// - `Ok(PEView)` if the file was read successfully.
    /// - `Err(std::io::Error)` if the file failed to be read.
    pub fn from_file<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let data = fs::read(&path)?;

        let path = path.as_ref().to_path_buf();
        let image = PEImage::new(data);

        Ok(Self { path, image })
    }

    /// Maps the PE image into virtual memory
    ///
    /// # Arguments
    /// - `mem` The [`VirtualMemory`] to map to.
    /// - `images` The already existing loaded images, used to resolve imports.
    ///
    /// # Returns
    /// - `Ok(EmulatedPE)` if it was mapped successfully.
    pub fn map(self, mem: &mut VirtualMemory) -> EmulatorResult<Module> {
        let nt = self.image.nt_headers();
        let base = nt.optional_header.image_base;
        let size = nt.optional_header.size_of_image;

        let entry_point_offset = nt.optional_header.address_of_entry_point as u64;
        let entry_point = if entry_point_offset == 0 {
            None
        } else {
            Some(base + entry_point_offset)
        };

        let header_size = nt.optional_header.size_of_headers as usize;

        // allocate image
        mem.alloc(
            base,
            size as usize,
            MemoryProtection::READWRITE,
            PageKind::Image,
        );

        // copy headers
        mem.write_bytes(base, &self.image.data[..header_size])?;

        // map sections
        for section in self.image.sections() {
            let raw_size = section.size_of_raw_data as usize;
            if raw_size == 0 {
                continue;
            }

            let dest = base + section.virtual_address as u64;
            let raw_offset = section.pointer_to_raw_data as usize;

            mem.write_bytes(dest, &self.image.data[raw_offset..raw_offset + raw_size])?;
            mem.set_protection(dest, raw_size, section.protection())?;
        }

        // copy file path & name
        let path = self.path;
        let name = path
            .file_name()
            .expect("failed to get file name")
            .to_string_lossy()
            .to_string();

        Ok(Module {
            name,
            path,
            base,
            size,
            entry_point,
            image: self.image,
        })
    }
}
