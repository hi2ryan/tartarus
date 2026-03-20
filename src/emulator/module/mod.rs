use std::{ffi::CStr, mem::offset_of, path::PathBuf, slice};

use crate::emulator::{
    constants::PEB_LDR_ADDRESS,
    error::Result as EmulatorResult,
    memory::{VirtualMemory, page::PageKind},
    pe::{
        error::{PEError, Result},
        image::PEImage,
        utils::{read_cstr, resolve_apiset},
    },
    windows::{
        flags::MemoryProtection,
        structs::{
            ListEntry, UnicodeString,
            pe::{
                ImageBaseRelocation, ImageExportDirectory, ImageImportDescriptor, ImageNtHeaders,
                ImageTLSDirectory,
            },
            peb::{LoaderDataTableEntry, PEBLoaderData},
        },
    },
};

/// Represents a PE image that has been mapped into emulated virtual memory
pub struct Module {
    /// The name of the module.
    pub name: String,

    /// The path of the module.
    pub path: PathBuf,

    /// The base address of the module.
    pub base: u64,

    /// The size of the module.
    pub size: u32,

    /// The entry point address of the module.
    pub entry_point: Option<u64>,

    /// The raw [`PEImage`] of the module.
    pub image: PEImage,
}

impl Module {
    /// Creates the [`LoaderDataTableEntry`] for the module and add its
    /// links in the [`PEBLoaderData`].
    pub fn add_loader_entry(&self, mem: &mut VirtualMemory) -> EmulatorResult<()> {
        // convert the module name & path to bytes
        let base_name_bytes: Vec<u8> = self
            .name
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();

        let full_path_bytes: Vec<u8> = self
            .path
            .to_string_lossy()
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();

        // allocate module name & path
        let base_name_addr = mem.alloc_anywhere(
            base_name_bytes.len(),
            MemoryProtection::READWRITE,
            PageKind::Private,
        );
        let full_path_addr = mem.alloc_anywhere(
            full_path_bytes.len(),
            MemoryProtection::READWRITE,
            PageKind::Private,
        );

        // write module name & path
        mem.write_bytes_raw(base_name_addr, &base_name_bytes)?;
        mem.write_bytes_raw(full_path_addr, &full_path_bytes)?;

        let ldr: PEBLoaderData = mem.read(PEB_LDR_ADDRESS)?;

        // read the current list tails from ldr
        let load_order_tail = ldr.in_load_order_module_list.b_link as u64;
        let memory_order_tail = ldr.in_memory_order_module_list.b_link as u64;
        let init_order_tail = ldr.in_initialization_order_module_list.b_link as u64;

        // offsets of each list entry within LoaderDataTableEntry
        let load_order_offset = offset_of!(LoaderDataTableEntry, in_load_order_links) as u64;
        let memory_order_offset = offset_of!(LoaderDataTableEntry, in_memory_order_links) as u64;
        let init_order_offset =
            offset_of!(LoaderDataTableEntry, in_initialization_order_links) as u64;

        // build entry
        let entry = LoaderDataTableEntry {
            // put module at the back of all the links
            in_load_order_links: ListEntry {
                f_link: (PEB_LDR_ADDRESS
                    + offset_of!(PEBLoaderData, in_load_order_module_list) as u64)
                    as _,
                b_link: load_order_tail as _,
            },
            in_memory_order_links: ListEntry {
                f_link: (PEB_LDR_ADDRESS
                    + offset_of!(PEBLoaderData, in_memory_order_module_list) as u64)
                    as _,
                b_link: memory_order_tail as _,
            },
            in_initialization_order_links: ListEntry {
                f_link: (PEB_LDR_ADDRESS
                    + offset_of!(PEBLoaderData, in_initialization_order_module_list) as u64)
                    as _,
                b_link: init_order_tail as _,
            },

            dll_base: self.base as _,
            entry_point: self.entry_point.unwrap_or(0u64) as _,
            size_of_image: self.size,

            base_dll_name: UnicodeString {
                len: base_name_bytes.len() as u16,
                max_len: base_name_bytes.len() as u16,
                buf: base_name_addr as _,
            },
            full_dll_name: UnicodeString {
                len: full_path_bytes.len() as u16,
                max_len: full_path_bytes.len() as u16,
                buf: full_path_addr as _,
            },

            ..Default::default()
        };

        // allocate the entry in emulated memory
        let entry_addr = mem.alloc_anywhere(
            size_of::<LoaderDataTableEntry>(),
            MemoryProtection::READWRITE,
            PageKind::Private,
        );

        // write the entry
        mem.write_raw(entry_addr, entry)?;

        // patch the old tail's flink to point to new entry (for each list)
        mem.write_raw(
            load_order_tail + load_order_offset,
            entry_addr + load_order_offset,
        )?;
        mem.write_raw(
            memory_order_tail + memory_order_offset,
            entry_addr + memory_order_offset,
        )?;
        mem.write_raw(
            init_order_tail + init_order_offset,
            entry_addr + init_order_offset,
        )?;

        // patch ldr list heads' blink to point to new entry
        mem.write_raw(
            PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_load_order_module_list) as u64
                + size_of::<u64>() as u64,
            entry_addr + load_order_offset,
        )?;
        mem.write_raw(
            PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_memory_order_module_list) as u64
                + size_of::<u64>() as u64,
            entry_addr + memory_order_offset,
        )?;
        mem.write_raw(
            PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_initialization_order_module_list) as u64
                + size_of::<u64>() as u64,
            entry_addr + init_order_offset,
        )?;

        Ok(())
    }

    pub fn apply_relocations(&self, mem: &mut VirtualMemory) -> EmulatorResult<()> {
        let nt = self.nt_headers();
        let preferred_base = nt.optional_header.image_base;
        let delta = self.base as i64 - preferred_base as i64;

        if delta == 0 {
            // already loaded at preferred base, nothing to do
            return Ok(());
        }

        let reloc_dir = &nt.optional_header.data_directory[5];
        if reloc_dir.virtual_address == 0 {
            return Ok(()); // no reloc table
        }

        let mut offset = reloc_dir.virtual_address as usize;
        let end = offset + reloc_dir.size as usize;

        while offset < end {
            let block: &ImageBaseRelocation =
                unsafe { &*self.image.data.as_ptr().add(offset).cast() };
            if block.size_of_block == 0 {
                break;
            }

            let entry_count = (block.size_of_block as usize - size_of::<ImageBaseRelocation>()) / 2;
            let entries = unsafe {
                let ptr = self
                    .image
                    .data
                    .as_ptr()
                    .add(offset + size_of::<ImageBaseRelocation>())
                    .cast::<u16>();
                slice::from_raw_parts(ptr, entry_count)
            };

            for &entry in entries {
                let reloc_type = entry >> 12;
                let reloc_offset = (entry & 0xFFF) as u64;

                match reloc_type {
                    0 => {} // IMAGE_REL_BASED_ABSOLUTE, padding, skip
                    10 => {
                        // IMAGE_REL_BASED_DIR64
                        let addr = self.base + block.virtual_address as u64 + reloc_offset;
                        let val: u64 = mem.read(addr)?;
                        mem.write(addr, (val as i64 + delta) as u64)?;
                    }
                    _ => return Err(PEError::UnknownRelocationType(reloc_type).into()),
                }
            }

            offset += block.size_of_block as usize;
        }

        Ok(())
    }

    pub fn resolve_imports(
        &self,
        mem: &mut VirtualMemory,
        images: &[Module],
    ) -> EmulatorResult<()> {
        let nt = self.nt_headers();
        let import_dir = &nt.optional_header.data_directory[1];
        if import_dir.virtual_address == 0 {
            // no import directory
            return Ok(());
        }

        let mut desc_offset = import_dir.virtual_address as usize;
        loop {
            let desc: &ImageImportDescriptor =
                unsafe { &*self.image.data.as_ptr().add(desc_offset).cast() };

            // null terminator descriptor
            if desc.original_first_thunk == 0 && desc.first_thunk == 0 {
                break;
            }

            // read dll name
            let dll_name = read_cstr(&self.image.data, desc.name as usize);

            // resolve apisets
            let resolved_name = resolve_apiset(&dll_name.to_ascii_lowercase()).unwrap_or(&dll_name);

            // find the loaded image for this dll
            let Some(dependency) = images
                .iter()
                .find(|m| m.name.eq_ignore_ascii_case(&resolved_name))
            else {
                return Err(PEError::MissingDependency(dll_name.clone()).into());
            };

            let mut int_offset = desc.original_first_thunk as usize;
            let mut iat_addr = self.base + desc.first_thunk as u64;

            loop {
                let thunk: u64 = unsafe { *self.image.data.as_ptr().add(int_offset).cast() };
                if thunk == 0 {
                    break;
                }

                let resolved_addr = if thunk & (1 << 63) != 0 {
                    // import by ordinal
                    let ordinal = (thunk & 0xFFFF) as u16;

                    dependency.get_export_by_ordinal(ordinal)?
                } else {
                    // import by name (skip u16 hint)
                    let name_offset = thunk as usize + 2;
                    let fn_name = read_cstr(&self.image.data, name_offset);

                    dependency.get_export_by_name(&fn_name)?
                };

                // write resolved import address
                mem.write_raw::<u64>(iat_addr, resolved_addr)?;

                int_offset += size_of::<u64>();
                iat_addr += size_of::<u64>() as u64;
            }

            desc_offset += size_of::<ImageImportDescriptor>();
        }

        Ok(())
    }

    /// Looks up an exported procedure by its ordinal via the PE
    /// [`ImageExportDirectory`] and returns its address if present.
    ///
    /// # Arguments
    /// - `ordinal` The ordinal of the export.
    ///
    /// # Returns
    /// - `Ok(u64)` If the export was found.
    /// - `Err(PEError::ExportNotFound)` If the export was not found.
    /// - `Err(PEError::NoExportDirectory)` If the PE image has no export directory.
    pub fn get_export_by_ordinal(&self, ordinal: u16) -> Result<u64> {
        let dir = self.export_directory().ok_or(PEError::NoExportDirectory)?;

        let index = ordinal as usize - dir.base as usize;
        if index >= dir.number_of_functions as usize {
            return Err(PEError::ExportNotFound);
        }

        let functions = unsafe {
            let ptr = self
                .image
                .data
                .as_ptr()
                .add(dir.address_of_functions as usize)
                .cast::<u32>();
            slice::from_raw_parts(ptr, dir.number_of_functions as usize)
        };

        let rva = functions[index];
        if rva == 0 {
            return Err(PEError::ExportNotFound);
        }

        Ok(self.base + rva as u64)
    }

    /// Looks up an exported procedure by its name via the PE
    /// [`ImageExportDirectory`] and returns its address if existent.
    ///
    /// # Arguments
    /// - `name` The name of the export.
    ///
    /// # Returns
    /// - `Ok(u64)` If the export was found.
    /// - `Err(PEError::ExportNotFound)` If the export was not found.
    /// - `Err(PEError::NoExportDirectory)` If the PE image has no export directory.
    pub fn get_export_by_name(&self, name: &str) -> Result<u64> {
        let dir = self.export_directory().ok_or(PEError::NoExportDirectory)?;

        let names = unsafe {
            let ptr = self
                .image
                .data
                .as_ptr()
                .add(dir.address_of_names as usize)
                .cast::<u32>();
            slice::from_raw_parts(ptr, dir.number_of_names as usize)
        };

        let ordinals = unsafe {
            let ptr = self
                .image
                .data
                .as_ptr()
                .add(dir.address_of_name_ordinals as usize)
                .cast::<u16>();
            slice::from_raw_parts(ptr, dir.number_of_names as usize)
        };

        let functions = unsafe {
            let ptr = self
                .image
                .data
                .as_ptr()
                .add(dir.address_of_functions as usize)
                .cast::<u32>();
            slice::from_raw_parts(ptr, dir.number_of_functions as usize)
        };

        for (i, &name_rva) in names.iter().enumerate() {
            let export_name = unsafe {
                CStr::from_ptr(self.image.data.as_ptr().add(name_rva as usize).cast())
                    .to_str()
                    .unwrap_or("")
            };

            if export_name == name {
                let ordinal = ordinals[i] as usize;
                let rva = functions[ordinal];
                return Ok(self.base + rva as u64);
            }
        }

        Err(PEError::ExportNotFound)
    }

    /// Returns a [`Vec<u64>`] containing the virtual addresses of all of the module's
    /// TLS callbacks.
    pub fn tls_callbacks(&self) -> Vec<u64> {
        let Some(tls) = self.tls_directory() else {
            return vec![];
        };

        let nt = self.image.nt_headers();
        let preferred_base = nt.optional_header.image_base;

        if tls.address_of_call_backs == 0 {
            // no tls callbacks
            return vec![];
        }

        // convert VA -> file offset using preferred image base
        let mut offset = (tls.address_of_call_backs - preferred_base) as usize;
        let mut callbacks = vec![];

        loop {
            // read callback VA (relative to preferred_base)
            let callback_va = unsafe { *self.image.data.as_ptr().add(offset).cast::<u64>() };
            if callback_va == 0 {
                break;
            }

            // rebase callback VA to where the emulated PE is
            let rebased = callback_va - preferred_base + self.base;
            callbacks.push(rebased);

            offset += size_of::<u64>();
        }

        callbacks
    }

    /// Returns whether the PE image is a DLL.
    pub fn is_dll(&self) -> bool {
        self.image.nt_headers().file_header.characteristics & 0x2000 != 0
    }

    /// Returns whether the PE image is an executable.
    #[inline]
    pub fn is_executable(&self) -> bool {
        !self.is_dll()
    }

    /// Returns the imported symbols.
    pub fn import_names(&self) -> Vec<String> {
        let nt = self.nt_headers();
        let import_dir = &nt.optional_header.data_directory[1];

        if import_dir.virtual_address == 0 {
            return vec![];
        }

        let mut names = vec![];
        let mut offset = import_dir.virtual_address as usize;

        loop {
            let desc: &ImageImportDescriptor =
                unsafe { &*self.image.data.as_ptr().add(offset).cast() };

            if desc.original_first_thunk == 0 && desc.first_thunk == 0 {
                break;
            }

            names.push(read_cstr(&self.image.data, desc.name as usize));
            offset += size_of::<ImageImportDescriptor>();
        }

        names
    }

    #[inline]
    pub fn nt_headers(&self) -> &ImageNtHeaders {
        self.image.nt_headers()
    }

    /// Returns the [`ImageExportDirectory`] of the PE image if present.
    fn export_directory(&self) -> Option<&ImageExportDirectory> {
        let nt = self.image.nt_headers();

        let export_dir = &nt.optional_header.data_directory[0];
        if export_dir.virtual_address == 0 {
            // no export directory
            return None;
        }

        Some(unsafe {
            &*self
                .image
                .data
                .as_ptr()
                .add(export_dir.virtual_address as usize)
                .cast()
        })
    }

    /// Returns the [`ImageTLSDirectory`] of the PE image if present.
    fn tls_directory(&self) -> Option<&ImageTLSDirectory> {
        let nt = self.image.nt_headers();

        let export_dir = &nt.optional_header.data_directory[9];
        if export_dir.virtual_address == 0 {
            // no tls directory
            return None;
        }

        Some(unsafe {
            &*self
                .image
                .data
                .as_ptr()
                .add(export_dir.virtual_address as usize)
                .cast()
        })
    }
}
