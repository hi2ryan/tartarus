mod memory;

use std::{collections::HashMap, ffi::CStr, mem::offset_of};

use crate::emulator::{
    syscalls::{Syscall, SyscallProvider},
    windows::structs::{
        pe::{ImageDosHeader, ImageExportDirectory, ImageNtHeaders},
        peb::{LoaderDataTableEntry, PEB},
    },
};

/// Returns a [`Vec`] of all implemented syscalls from ntdll.dll
pub fn all_syscalls() -> Vec<Box<dyn Syscall>> {
    use memory::*;

    vec![
        Box::new(NtAllocateVirtualMemory),
        Box::new(NtFreeVirtualMemory),
        Box::new(NtCreateThreadEx),
    ]
}

/// Registers all implemented syscalls from ntdll.dll
pub fn register_syscalls(provider: &mut SyscallProvider) {
    let mut implemented: HashMap<&str, Box<dyn Syscall>> =
        all_syscalls().into_iter().map(|s| (s.name(), s)).collect();

    unsafe {
        let ntdll_base = get_ntdll_base();
        let dos_header = &*ntdll_base.cast::<ImageDosHeader>();
        let nt_headers = &*ntdll_base
            .add(dos_header.e_lfanew as usize)
            .cast::<ImageNtHeaders>();

        let export_directory_data = nt_headers.optional_header.data_directory[0];
        let export_directory = &*ntdll_base
            .add(export_directory_data.virtual_address as usize)
            .cast::<ImageExportDirectory>();

        let names = ntdll_base
            .add(export_directory.address_of_names as usize)
            .cast::<u32>();
        let ordinals = ntdll_base
            .add(export_directory.address_of_name_ordinals as usize)
            .cast::<u16>();
        let functions = ntdll_base
            .add(export_directory.address_of_functions as usize)
            .cast::<u32>();

        for i in 0..export_directory.number_of_names {
            let name_rva = *names.add(i as usize);
            let name = CStr::from_ptr(ntdll_base.add(name_rva as usize).cast())
                .to_str()
                .unwrap_or("");

            if let Some(handler) = implemented.remove(name) {
                let ordinal = *ordinals.add(i as usize) as usize;
                let fn_rva = *functions.add(ordinal) as usize;
                let stub = ntdll_base.add(fn_rva).cast::<u8>();

                // mov eax, <syscall_id> (B8 xx xx xx xx)
                if *stub == 0xB8 {
                    let syscall_id = *stub.add(1).cast::<u32>();

                    provider.register(syscall_id, handler);
                    println!("[syscall] registered {} -> {:#x}", name, syscall_id);
                }
            }
        }
    }
}

/// Retrieves the base address of ntdll.dll by
/// traversing the PEB's InInitializationOrderModuleList,
/// which is guaranteed to have ntdll.dll as the first entry.
pub fn get_ntdll_base() -> *const u8 {
    let peb = PEB::current();
    let ldr = peb.loader_data();

    let head = ldr.in_initialization_order_module_list;
    let ntdll_entry = head.f_link;

    let entry = (ntdll_entry as usize
        - offset_of!(LoaderDataTableEntry, in_initialization_order_links))
        as *const LoaderDataTableEntry;

    unsafe { (*entry).dll_base.cast() }
}
