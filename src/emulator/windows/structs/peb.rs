use std::ffi::c_void;

use crate::emulator::windows::{
    RawHandle,
    structs::{ListEntry, UnicodeString},
};

#[repr(C)]
#[allow(clippy::upper_case_acronyms)]
pub struct PEB {
    /// Whether the process was cloned with an inherited address space.
    pub inherited_address_space: bool,

    /// Determines if the process has image file execution options (IFEO).
    pub read_image_file_exec_options: bool,

    /// Whether the the process has a debugger attached or not.
    pub being_debugged: bool,

    pub bitfield: u8,

    /// Handle to a mutex for synchronization.
    pub mutant: RawHandle,

    /// Pointer to the base address of the process image.
    pub image_base_address: *mut c_void,

    /// Pointer to the process loader data.
    pub ldr: *mut PEBLoaderData,

    /// Pointer to the process parameters.
    pub process_parameters: *const RtlUserProcessParameters,

    /// Reserved.
    pub subsystem_data: *mut (),

    /// Pointer to the process default heap.
    pub process_heap: *mut (),

    /// Pointer to a critical section used to synchronize access to the PEB.
    pub fast_peb_lock: *mut RtlCriticalSection,

    /// Pointer to a singly linked list used by the Active Template Library (ATL).
    pub atl_thunk_slist_ptr: *mut SingleListHeader,

    /// Handle to the Image File Execution Options key.
    pub ifeo_key: RawHandle,

    /// Cross process flags.
    pub cross_process_flags: u32,

    /// User32 kernel callback table
    pub kernel_callback_table: *mut (),

    /// Reserved.
    pub system_reserved: u32,

    /// Pointer to the Active Template Library (ATL) singly linked list (32-bit)
    pub atl_thunk_slist_ptr32: u32,

    /// Pointer to the API Set Schema.
    pub api_set_map: *mut ApiSetNamespace,

    /// Counter for TLS expansion.
    pub tls_expansion_counter: u32,

    /// Pointer to the TLS bitmap.
    pub tls_bitmap: *mut RtlBitmap,

    /// Bits for the TLS bitmap.
    pub tls_bitmap_bits: [u32; 2],

    /// Reserved for CSRSS.
    pub read_only_shared_memory_base: *mut (),

    /// Pointer to the USER_SHARED_DATA for the current SILO.
    pub shared_data: *mut (),

    /// Reserved for CSRSS.
    pub read_only_static_server_data: *mut *mut (),

    /// Pointer to the ANSI code page data.
    pub ansi_code_page_data: *mut (),

    /// Pointer to the OEM code page data.
    pub oem_code_page_data: *mut (),

    /// Pointer to the Unicode case table data.
    pub unicode_case_table_data: *mut (),

    /// The total number of system processors.
    pub number_of_processors: u32,

    /// Global flags for the system.
    pub nt_global_flag: u32,

    /// Timeout for critical sections.
    pub critical_section_timeout: i64,

    /// Reserved size for heap segments.
    pub heap_segment_reserve: usize,

    /// Committed size for heap segments.
    pub heap_segment_commit: usize,

    /// Threshold for decommitting total free heap.
    pub heap_de_commit_total_free_threshold: usize,

    /// Threshold for decommitting free heap blocks.
    pub heap_de_commit_free_block_threshold: usize,

    /// Number of process heaps.
    pub number_of_heaps: u32,

    /// Maximum number of process heaps.
    pub maximum_number_of_heaps: u32,

    /// Pointer to an array of process heaps. `process_heaps` is initialized
    /// to point to the first free byte after the PEB and `maximum_number_of_heaps`
    /// is computed from the page size used to hold the PEB, less the fixed
    /// size of this data structure.
    pub process_heaps: *mut *mut (),

    /// Pointer to the system GDI shared handle table.
    pub gdi_shared_handle_table: *mut (),

    /// Pointer to the process starter helper.
    pub process_starter_helper: *mut (),

    /// The maximum number of GDI function calls during batch operations (GdiSetBatchLimit)
    pub gdi_dcattribute_list: u32,

    /// Pointer to the loader lock critical section.
    pub loader_lock: *mut RtlCriticalSection,

    /// Major version of the operating system.
    pub os_major_version: u32,

    /// Minor version of the operating system.
    pub os_minor_version: u32,

    /// Build number of the operating system.
    pub os_build_number: u16,

    /// CSD version of the operating system.
    pub os_csd_version: u16,

    /// Platform ID of the operating system.
    pub os_platform_id: u32,

    /// Subsystem version of the current process image (PE Headers).
    pub image_subsystem: u32,

    /// Major version of the current process image subsystem (PE Headers).
    pub image_subsystem_major_version: u32,

    /// Minor version of the current process image subsystem (PE Headers).
    pub image_subsystem_minor_version: u32,

    /// Affinity mask for the current process.
    pub active_process_affinity_mask: usize,

    /// Temporary buffer for GDI handles accumulated in the current batch.
    pub gdi_handle_buffer: [u32; 60],

    /// Pointer to the post-process initialization routine available for use by the application.
    pub post_process_init_routine: Option<PostProcessInitRoutine>,

    /// Pointer to the TLS expansion bitmap.
    pub tls_expansion_bitmap: *mut RtlBitmap,

    /// Bits for the TLS expansion bitmap.
    pub tls_expansion_bitmap_bits: [u32; 32],

    /// Session ID of the current process.
    pub session_id: u32,

    /// Application compatibility flags (KACF_*).
    pub app_compat_flags: u64,

    /// Application compatibility flags user (KACF_*).
    pub app_compat_flags_user: u64,

    /// Pointer to the Application SwitchBack Compatibility Engine.
    pub shim_data: *mut (),

    /// Pointer to the Application Compatibility Engine.
    pub app_compat_info: *mut (),

    /// CSD version string of the operating system.
    pub csd_version: UnicodeString,

    /// Pointer to the process activation context.
    pub activation_context_data: *mut ActivationContextData,

    /// Pointer to the process assembly storage map.
    pub process_assembly_storage_map: *mut AssemblyStorageMap,

    /// Pointer to the system default activation context.
    pub system_default_activation_context_data: *mut ActivationContextData,

    /// Pointer to the system assembly storage map.
    pub system_assembly_storage_map: *mut AssemblyStorageMap,

    /// Minimum stack commit size.
    pub minimum_stack_commit: usize,

    /// Since 19H1 (previously FlsCallback to FlsHighIndex).
    pub spare_pointers: [*mut (); 2],

    /// Pointer to the patch loader data.
    pub patch_loader_data: *mut (),

    /// Pointer to the CHPE V2 process information (CHPEV2_PROCESS_INFO).
    pub chpe_v2_process_info: *mut (),

    /// Packaged process feature state.
    pub app_model_feature_state: u32,

    /// Spare ulongs (`u32`'s).
    pub spare_ulongs: [u32; 2],

    /// Active code page.
    pub active_code_page: u16,

    /// OEM code page.
    pub oem_code_page: u16,

    /// Code page case mapping.
    pub use_case_mapping: u16,

    /// Unused NLS field.
    pub unused_nls_field: u16,

    /// Pointer to the application WER registration data.
    pub wer_registration_data: *mut (),

    /// Pointer to the application WER assert pointer.
    pub wer_ship_assert_ptr: *mut (),

    /// Pointer to the EC bitmap on ARM64 / switchback compatibility engine (Win7 and below).
    pub ec_code_bitmap: *mut (),

    /// Reserved.
    pub image_header_hash: *mut (),

    /// ETW tracing flags.
    pub tracing_flags: u32,

    /// Reserved for CSRSS.
    pub csr_server_read_only_shared_memory_base: u64,

    /// Pointer to the thread pool worker list lock.
    pub tpp_workerp_list_lock: *mut RtlCriticalSection,

    /// Pointer to the thread pool worker list.
    pub tpp_workerp_list: ListEntry,

    /// Wait on address hash table (`RtlWaitOnAddress`).
    pub wait_on_address_hash_table: [*mut (); 128],

    /// Pointer to the telemetry coverage header. Since RS3.
    pub telemetry_coverage_header: *mut (),

    /// Cloud file flags (ProjFs and Cloud Files). Since RS4.
    pub cloud_file_flags: u32,

    /// Cloud file diagnostic flags.
    pub cloud_file_diag_flags: u32,

    /// Placeholder compatibility mode (ProjFs and Cloud Files).
    pub placeholder_compatibility_mode: i8,

    /// Reserved for placeholder compatibility mode.
    pub placeholder_compatibility_mode_reserved: [i8; 7],

    /// Pointer to leap second data. Since RS5.
    pub leap_second_data: *mut (),

    /// Leap second flags.
    pub leap_second_flags: u32,

    /// Global flags for the process.
    pub nt_global_flag2: u32,

    /// Extended feature disable mask (AVX). Since Win11.
    pub extended_feature_disable_mask: u64,
}

impl Default for PEB {
	fn default() -> Self {
		unsafe { std::mem::zeroed() }
	}
}

impl PEB {
    /// Returns a reference to the current process' Process Environment Block (PEB)
    pub fn current() -> &'static mut PEB {
        // Safety:
        // gs:[0x60] is always a valid, aligned pointer to the
        // current process PEB on Windows x86_64.
        unsafe {
            let peb: *mut PEB;
            std::arch::asm!(
                "mov {}, gs:[0x60]",
                out(reg) peb,
                options(nostack, preserves_flags)
            );
            &mut *peb
        }
    }

    pub fn loader_data(&self) -> &'static mut PEBLoaderData {
        unsafe { &mut *self.ldr }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PEBLoaderData {
    pub length: u32,
    pub initialized: bool,
    pub ss_handle: RawHandle,
    pub in_load_order_module_list: ListEntry,
    pub in_memory_order_module_list: ListEntry,
    pub in_initialization_order_module_list: ListEntry,
    pub entry_in_progress: *mut c_void,
    pub shutdown_in_progress: bool,
    pub shutdown_thread_id: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LoaderDataTableEntry {
    pub in_load_order_links: ListEntry,
    pub in_memory_order_links: ListEntry,
    pub in_initialization_order_links: ListEntry,
    pub dll_base: *mut c_void,
    pub entry_point: *mut c_void,
    pub size_of_image: u32,
    pub full_dll_name: UnicodeString,
    pub base_dll_name: UnicodeString,
    pub flags: u32,
    pub obsolete_load_count: u16,
    pub tls_index: u16,
    pub hash_links: ListEntry,
    pub time_date_stamp: u32,
    pub entry_point_activation_context: *mut c_void,
    pub lock: *mut c_void,
    pub ddag_node: *mut c_void, // LDR_DDAG_NODE*
    pub node_module_link: ListEntry,
    pub load_context: *mut c_void, // LDRP_LOAD_CONTEXT*
    pub parent_dll_base: *mut c_void,
    pub switch_back_context: *mut c_void,
    pub base_address_index_node: RtlBalancedNode,
    pub mapping_info_index_node: RtlBalancedNode,
    pub original_base: *mut c_void,
    pub load_time: i64,
    pub base_name_hash_value: u32,
    pub load_reason: LoaderDllLoadReason,
    pub implicit_path_options: u32,
    pub reference_count: u32,
    pub dependent_load_flags: u32,
    pub signing_level: u8,
    pub check_sum: u32,
    pub active_patch_image_base: *mut c_void,
    pub hot_patch_state: LoaderHotPatchState,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RtlUserProcessParameters {
    pub max_length: u32,
    pub length: u32,

    pub flags: u32,
    pub debug_flags: u32,

    pub console_handle: RawHandle,
    pub console_flags: u32,
    pub standard_input: RawHandle,
    pub standard_output: RawHandle,
    pub standard_error: RawHandle,

    pub current_directory: CurrentDirectory,
    pub dll_path: UnicodeString,
    pub image_path_name: UnicodeString,
    pub command_line: UnicodeString,
    pub environment: *mut (),

    pub starting_x: u32,
    pub starting_y: u32,
    pub count_x: u32,
    pub count_y: u32,
    pub count_chars_x: u32,
    pub count_chars_y: u32,
    pub fill_attribute: u32,

    pub window_flags: u32,
    pub show_window_flags: u32,
    pub window_title: UnicodeString,
    pub desktop_info: UnicodeString,
    pub shell_info: UnicodeString,
    pub runtime_data: UnicodeString,
    pub current_directories: [DriveLetterCurrentDirectory; 32],

    pub environment_size: usize,
    pub environment_version: usize,

    pub package_dependency_data: *mut (),
    pub process_group_id: u32,
    pub loader_threads: u32,
    pub redirection_dll_name: UnicodeString,
    pub heap_partition_name: UnicodeString,
    pub default_threadpool_cpu_set_masks: *mut u64,
    pub default_threadpool_cpu_set_mask_count: u32,
    pub default_threadpool_thread_max: u32,
    pub heap_memory_type_mask: u32, // win11 22h2
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct RtlCriticalSection {
    pub synchronization: RtlCriticalSectionSynchronization,
    pub lock_count: i32,
    pub recursion_count: i32,
    pub owning_thread: *mut (),
}

#[repr(C)]
#[derive(Copy, Clone)]
pub union RtlCriticalSectionSynchronization {
    pub event: RtlCriticalSectionSynchronizationEvent,
    pub raw_event: [u32; 4usize],
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct RtlCriticalSectionSynchronizationEvent {
    pub r#type: u8,
    pub absolute: u8,
    pub size: u8,
    pub inserted: u8,
    pub signal_state: i32,
    pub wait_list_head: ListEntry,
}

pub type PostProcessInitRoutine = unsafe extern "system" fn();

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub union SingleListHeader {
    pub alignment: u64,
    pub region: u64,
    pub _padding: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtlBitmap {
    pub size: u32,
    pub buffer: *mut u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ApiSetNamespace {
    pub version: u32,
    pub size: u32,
    pub flags: u32,
    pub count: u32,
    pub entry_offset: u32,
    pub hash_offset: u32,
    pub hash_factor: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RtlBalancedNode {
    pub left: *mut RtlBalancedNode,
    pub right: *mut RtlBalancedNode,
    pub parent_value: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CurrentDirectory {
    pub dos_path: UnicodeString,
    pub handle: RawHandle,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct DriveLetterCurrentDirectory {
    pub flags: u16,
    pub length: u16,
    pub timestamp: u32,
    pub dos_path: AnsiString,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct AnsiString {
    pub length: u16,
    pub max_length: u16,
    pub buffer: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ActivationContext {
    pub ref_count: i32,
    pub flags: u32,
    pub activation_context_data: *mut ActivationContextData,
    pub notification_routine: Option<ActivationContextNotifyRoutine>,
    pub notification_context: *mut (),
    pub sent_notifications: [u32; 8],
    pub disabled_notifications: [u32; 8],
    pub storage_map: AssemblyStorageMap,
    pub inline_storage_map_entries: [*mut AssemblyStorageMapEntry; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ActivationContextData {
    pub magic: u32,
    pub header_size: u32,
    pub format_version: u32,
    pub total_size: u32,
    pub default_toc_offset: u32,
    pub extended_toc_offset: u32,
    pub assembly_roster_offset: u32,
    pub flags: u32,
}

pub type ActivationContextNotifyRoutine = unsafe extern "system" fn(
    notification_type: u32,
    activation_context: *mut ActivationContext,
    activation_context_data: *mut ActivationContextData,
    notification_context: *mut (),
    notification_data: *mut (),
    disable_this_notification: *mut bool,
);

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AssemblyStorageMap {
    pub flags: u32,
    pub assembly_count: u32,
    pub assembly_array: *mut *mut AssemblyStorageMapEntry,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AssemblyStorageMapEntry {
    pub flags: u32,
    pub dos_path: UnicodeString,
    pub handle: *mut (),
}

#[repr(u32)]
#[derive(Clone, Copy, Default)]
pub enum LoaderDllLoadReason {
    Unknown = -1i32 as u32,
    #[default]
    StaticDependency = 0,
    StaticForwarderDependency = 1,
    DynamicForwarderDependency = 2,
    DelayloadDependency = 3,
    DynamicLoad = 4,
    AsImageLoad = 5,
    AsDataLoad = 6,
    EnclavePrimary = 7,
    EnclaveDependency = 8,
    PatchImage = 9,
}

#[repr(u32)]
#[derive(Clone, Copy, Default)]
pub enum LoaderHotPatchState {
    #[default]
    BaseImage = 0,
    NotApplied = 1,
    AppliedReverse = 2,
    AppliedForward = 3,
    FailedToPatch = 4,
    RollbackFailed = 5,
    SxsVariantNotNeeded = 6,
}
