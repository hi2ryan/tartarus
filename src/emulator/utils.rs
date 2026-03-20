use std::mem::offset_of;

use crate::emulator::{
    constants::{
        HEAP_ADDRESS, KUSER_SHARED_DATA_ADDRESS, PAGE_SIZE, PEB_ADDRESS, PEB_LDR_ADDRESS,
        STACK_BASE_ADDRESS,
    },
    error::Result,
    memory::{VirtualMemory, page::PageKind},
    windows::{
        flags::MemoryProtection,
        structs::{
            ListEntry,
            kuser::KUserSharedData,
            peb::{PEB, PEBLoaderData},
        },
    },
};

/// Allocates and writes [`KUserSharedData`] to its constant address.
pub fn map_kuser_shared_data(mem: &mut VirtualMemory) {
    let data = KUserSharedData {
        nt_major_version: 10,
        nt_minor_version: 0,
        nt_build_number: 22621, // Win11 23H2
        nt_product_type: 1,     // NtProductWinNt
        product_type_is_valid: 1,
        native_processor_architecture: 9, // PROCESSOR_ARCHITECTURE_AMD64
        kd_debugger_enabled: 0,
        ..Default::default()
    };

    mem.alloc(
        KUSER_SHARED_DATA_ADDRESS,
        size_of::<KUserSharedData>(),
        MemoryProtection::READONLY,
        PageKind::Private,
    );

    mem.write_raw(KUSER_SHARED_DATA_ADDRESS, data)
        .expect("failed to write KUserSharedData");
}

/// Allocates a heap region into virtual memory.
pub fn allocate_heap(
    mem: &mut VirtualMemory,
    mut reserve_size: usize,
    commit_size: usize,
) -> Result<u64> {
    if commit_size > reserve_size {
        reserve_size = commit_size;
    }

    let heap_addr = mem.gap_after(HEAP_ADDRESS, reserve_size);

    mem.reserve(
        heap_addr,
        reserve_size,
        MemoryProtection::READWRITE,
        PageKind::Private,
    );
    mem.commit(heap_addr, commit_size, MemoryProtection::READWRITE)?;

    Ok(heap_addr)
}

/// Allocates the main thread's stack to virtual memory, returning the stack's base and limit.
///
/// # Returns
/// - `Ok(u64, u64)` if allocating memory was successful.
pub fn allocate_main_stack(
    mem: &mut VirtualMemory,
    mut reserve_size: usize,
    commit_size: usize,
) -> Result<(u64, u64)> {
    if commit_size > reserve_size {
        reserve_size = commit_size;
    }

    // reserve memory
    let addr = mem.gap_after(STACK_BASE_ADDRESS, reserve_size);
    mem.reserve(
        addr,
        reserve_size,
        MemoryProtection::READWRITE,
        PageKind::Private,
    );

    let stack_base = addr + reserve_size as u64;
    let stack_limit = addr;

    // commit from the top down since stack grows downward
    let commit_start = stack_base - commit_size as u64;
    mem.commit(commit_start, commit_size, MemoryProtection::READWRITE)?;

    Ok((stack_base, stack_limit))
}

/// Allocates the stack of a thread to virtual memory, returning the stack's base and limit.
///
/// # Returns
/// - `Ok(u64, u64)` if allocating memory was successful.
pub fn allocate_thread_stack(mem: &mut VirtualMemory, size: usize) -> Result<(u64, u64)> {
    // reserve memory
    let addr = mem.alloc_after(
        STACK_BASE_ADDRESS,
        size,
        MemoryProtection::READWRITE,
        PageKind::Private,
    );

    let stack_base = addr + size as u64;
    let stack_limit = addr;

    Ok((stack_base, stack_limit))
}

/// Allocates and writes the PEB, PEB Loader Data, and TEB into virtual memory.
pub fn map_peb(mem: &mut VirtualMemory) {
    // build PEB_LDR_DATA
    let loader_data = PEBLoaderData {
        length: size_of::<PEBLoaderData>() as u32,
        initialized: true,
        in_load_order_module_list: ListEntry {
            f_link: (PEB_LDR_ADDRESS + offset_of!(PEBLoaderData, in_load_order_module_list) as u64)
                as _,
            b_link: (PEB_LDR_ADDRESS + offset_of!(PEBLoaderData, in_load_order_module_list) as u64)
                as _,
        },
        in_memory_order_module_list: ListEntry {
            f_link: (PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_memory_order_module_list) as u64)
                as _,
            b_link: (PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_memory_order_module_list) as u64)
                as _,
        },
        in_initialization_order_module_list: ListEntry {
            f_link: (PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_initialization_order_module_list) as u64)
                as _,
            b_link: (PEB_LDR_ADDRESS
                + offset_of!(PEBLoaderData, in_initialization_order_module_list) as u64)
                as _,
        },
        ..Default::default()
    };

    // write PEB_LDR_DATA
    mem.alloc(
        PEB_LDR_ADDRESS,
        PAGE_SIZE,
        MemoryProtection::READWRITE,
        PageKind::Private,
    );
    mem.write_raw(PEB_LDR_ADDRESS, loader_data)
        .expect("failed to write PebLdrData");

    // build PEB
    let peb = PEB {
        being_debugged: false,
        ldr: PEB_LDR_ADDRESS as *mut _,
        process_heap: HEAP_ADDRESS as *mut _,
        nt_global_flag: 0,
        os_major_version: 10,
        os_minor_version: 0,
        os_build_number: 22621,
        os_platform_id: 2, // VER_PLATFORM_WIN32_NT
        number_of_processors: 1,
        ..Default::default()
    };

    // write PEB
    mem.alloc(
        PEB_ADDRESS,
        0x1000,
        MemoryProtection::READWRITE,
        PageKind::Private,
    );
    mem.write_raw(PEB_ADDRESS, peb)
        .expect("failed to write PEB");
}
