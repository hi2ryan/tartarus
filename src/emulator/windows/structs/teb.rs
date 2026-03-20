use std::ffi::c_void;

use crate::emulator::windows::{NtStatus, RawHandle, structs::{ClientId, ListEntry, UnicodeString, peb::{ActivationContextNotifyRoutine, AssemblyStorageMap, AssemblyStorageMapEntry, PEB}}};

#[repr(C)]
#[allow(clippy::upper_case_acronyms)]
pub struct TEB {
	/// Thread Information Block (TIB) contains the thread's stack,
    /// base and limit addresses, the current stack pointer, and the exception list.
    pub nt_tib: NtTIB,

	/// Reserved.
    pub environment_pointer: *mut c_void,

	/// Client ID for this thread.
    pub client_id: ClientId,

	/// A handle to an active Remote Procedure Call (RPC) if the thread is currently involved in an RPC operation.
    pub active_rpc_handle: *mut c_void,

	/// A pointer to the __declspec(thread) local storage array.
    pub thread_local_storage_pointer: *mut c_void,

	/// A pointer to the Process Environment Block (PEB).
    pub process_environment_block: *mut PEB,

	/// The previous Win32 error value for this thread.
    pub last_error_value: u32,

	/// The number of critical sections currently owned by this thread.
    pub count_of_owned_critical_sections: u32,

	/// Reserved.
    pub csr_client_thread: *mut (),

    /// Reserved for win32k.sys.
    pub win32_thread_info: *mut (),

    /// Reserved for user32.dll.
    pub user32_reserved: [u32; 26],

    /// Reserved for winsrv.dll.
    pub user_reserved: [u32; 5],

    /// Reserved.
    pub wow32_reserved: *mut (),

    /// The LCID of the current thread.
    pub current_locale: u32,

    /// Reserved.
    pub fp_software_status_register: u32,

    /// Reserved.
    pub reserved_for_debugger_instrumentation: [*mut (); 16],

    /// Reserved.
    pub system_reserved1: [*mut (); 25],

    /// Per-thread fiber local storage.
    pub heap_fls_data: *mut (),

    /// Reserved.
    pub rng_state: [usize; 4],

    /// Placeholder compatibility mode (ProjFs and Cloud Files).
    pub placeholder_compatibility_mode: i8,

    /// Indicates whether placeholder hydration is always explicit.
    pub placeholder_hydration_always_explicit: u8,

    /// ProjFs and Cloud Files (reparse point) file virtualization.
    pub placeholder_reserved: [i8; 10],

    /// The process ID (PID) that the current COM server thread is acting on behalf of.
    pub proxied_process_id: u32,

    /// Pointer to the activation context stack for the current thread.
    pub activation_stack: ActivationContextStack,

    /// Opaque operation on behalf of another user or process.
    pub working_on_behalf_ticket: [u8; 8],

    /// The last exception status for the current thread.
    pub exception_code: NtStatus,

    /// Pointer to the activation context stack for the current thread.
    pub activation_context_stack_pointer: *mut ActivationContextStack,

    /// The stack pointer (SP) of the current system call or exception during instrumentation.
    pub instrumentation_callback_sp: usize,

    /// The program counter (PC) of the previous system call or exception during instrumentation.
    pub instrumentation_callback_previous_pc: usize,

    /// The stack pointer (SP) of the previous system call or exception during instrumentation.
    pub instrumentation_callback_previous_sp: usize,

    /// The miniversion ID of the current transacted file operation.
    pub tx_fs_context: u32,

    /// Indicates the state of the system call or exception instrumentation callback.
    pub instrumentation_callback_disabled: u8,

    /// Indicates the state of alignment exceptions for unaligned load/store operations.
    pub unaligned_load_store_exceptions: u8,

    /// Reserved for GDI (Win32k).
    pub gdi_teb_batch: GdiTebBatch,

    /// Real client ID.
    pub real_client_id: ClientId,

    /// GDI cached process handle.
    pub gdi_cached_process_handle: RawHandle,

    /// GDI client PID.
    pub gdi_client_pid: u32,

    /// GDI client TID.
    pub gdi_client_tid: u32,

    /// GDI thread local info.
    pub gdi_thread_local_info: *mut (),

    /// User32 (Win32k) thread information.
    pub win32_client_info: [usize; 62],

    /// Reserved for opengl32.dll.
    pub gl_dispatch_table: [*mut (); 233],

    /// Reserved.
    pub gl_reserved1: [usize; 29],

    /// Reserved.
    pub gl_reserved2: *mut (),

    /// Reserved.
    pub gl_section_info: *mut (),

    /// Reserved.
    pub gl_section: *mut (),

    /// Reserved.
    pub gl_table: *mut (),

    /// Reserved.
    pub gl_current_rc: *mut (),

    /// Reserved.
    pub gl_context: *mut (),

    /// The previous status value for this thread.
    pub last_status_value: NtStatus,

    /// A static string for use by the application.
    pub static_unicode_string: UnicodeString,

    /// A static buffer for use by the application.
    pub static_unicode_buffer: [u16; 261],

    /// The maximum stack size and indicates the base of the stack.
    pub deallocation_stack: *mut (),

    /// Data for Thread Local Storage.
    pub tls_slots: [*mut (); 64],

    /// Reserved for TLS.
    pub tls_links: ListEntry,

    /// Reserved for NTVDM.
    pub vdm: *mut (),

    /// Reserved for RPC. The pointer is XOR'd with RPC_THREAD_POINTER_KEY.
    pub reserved_for_nt_rpc: *mut (),

    /// Reserved for Debugging (DebugActiveProcess).
    pub dbg_ss_reserved: [*mut (); 2],

    /// The error mode for the current thread.
    pub hard_error_mode: u32,

    /// Reserved.
    pub instrumentation: [*mut (); 11],

    /// Reserved.
    pub activity_id: Guid,

    /// The identifier of the service that created the thread.
    pub sub_process_tag: *mut (),

    /// Reserved.
    pub perflib_data: *mut (),

    /// Reserved.
    pub etw_trace_data: *mut (),

    /// The address of a socket handle during a blocking socket operation.
    pub win_sock_data: RawHandle,

    /// The number of function calls accumulated in the current GDI batch.
    pub gdi_batch_count: u32,

    /// The preferred processor for the current thread.
    pub ideal_processor_value: u32,

    /// The minimum size of the stack available during any stack overflow exceptions.
    pub guaranteed_stack_bytes: u32,

    /// Reserved.
    pub reserved_for_perf: *mut (),

    /// Reserved for Object Linking and Embedding (OLE).
    pub reserved_for_ole: *mut (),

    /// Indicates whether the thread is waiting on the loader lock.
    pub waiting_on_loader_lock: u32,

    /// The saved priority state for the thread.
    pub saved_priority_state: *mut (),

    /// Reserved.
    pub reserved_for_code_coverage: usize,

    /// Reserved.
    pub thread_pool_data: *mut (),

    /// Pointer to the TLS expansion slots for the thread.
    pub tls_expansion_slots: *mut *mut (),

    /// CHPE V2 CPU area info.
    pub chpe_v2_cpu_area_info: *mut (),

    /// Unused.
    pub unused: *mut (),

    /// The generation of the MUI data.
    pub mui_generation: u32,

    /// Indicates whether the thread is impersonating another security context.
    pub is_impersonating: u32,

    /// Pointer to the NLS cache.
    pub nls_cache: *mut (),

    /// Pointer to the AppCompat/Shim Engine data.
    pub shim_data: *mut (),

    /// Reserved.
    pub heap_data: u32,

    /// Handle to the current transaction associated with the thread.
    pub current_transaction_handle: RawHandle,

    /// Pointer to the active frame for the thread.
    pub active_frame: *mut TebActiveFrame,

    /// Reserved for FLS.
    pub fls_data: *mut (),

    /// Pointer to the preferred languages for the current thread.
    pub preferred_languages: *mut (),

    /// Pointer to the user-preferred languages for the current thread.
    pub user_pref_languages: *mut (),

    /// Pointer to the merged preferred languages for the current thread.
    pub merged_pref_languages: *mut (),

    /// Indicates whether the thread is impersonating another user's language settings.
    pub mui_impersonation: u32,

    /// Reserved.
    pub cross_teb_flags: u16,

    /// Modifies the state and behavior of the current thread.
    pub same_teb_flags: u16,

    /// Pointer to the callback function called when a KTM transaction scope is entered.
    pub txn_scope_enter_callback: *mut (),

    /// Pointer to the callback function called when a KTM transaction scope is exited.
    pub txn_scope_exit_callback: *mut (),

    /// Pointer to optional context data for KTM transaction scope callbacks.
    pub txn_scope_context: *mut (),

    /// The lock count of critical sections for the current thread.
    pub lock_count: u32,

    /// The offset to the WOW64 TEB for the current thread.
    pub wow_teb_offset: i32,

    /// Pointer to the DLL containing the resource.
    pub resource_ret_value: *mut (),

    /// Reserved for Windows Driver Framework (WDF).
    pub reserved_for_wdf: *mut (),

    /// Reserved for the Microsoft C runtime (CRT).
    pub reserved_for_crt: u64,

    /// The Host Compute Service (HCS) container identifier.
    pub effective_container_id: Guid,

    /// Reserved for Kernel32!Sleep (SpinWait). Since Win11.
    pub last_sleep_counter: u64,

    /// Reserved for Kernel32!Sleep (SpinWait).
    pub spin_call_count: u32,

    /// Extended feature disable mask (AVX).
    pub extended_feature_disable_mask: u64,

    /// Reserved. Since 24H2.
    pub scheduler_shared_data_slot: *mut (),

    /// Reserved.
    pub heap_walk_context: *mut (),

    /// The primary processor group affinity of the thread.
    pub primary_group_affinity: GroupAffinity,

    /// Read-copy-update (RCU) synchronization context.
    pub rcu: [u32; 2],
}

impl Default for TEB {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GroupAffinity {
    pub mask: usize,
    pub group: u16,
    pub reserved: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct TebActiveFrame {
    pub flags: u32,
    pub prev: *mut TebActiveFrame,
    pub context: *mut RtlActiveFrameContext,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtlActiveFrameContext {
    pub flags: u32,
    pub frame_name: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GdiTebBatch {
    pub offset: u32,
    pub hdc: usize,
    pub buffer: [u32; 310],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ActivationContextStack {
    pub active_frame: *mut RtlActivationContextStackFrame,
    pub frame_list_cache: ListEntry,
    pub flags: u32,
    pub next_cookie_sequence_number: u32,
    pub stack_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RtlActivationContextStackFrame {
    pub prev: *mut RtlActivationContextStackFrame,
    pub activation_context: *mut ActivationContext,
    pub flags: u32,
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

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct NtTIB {
    pub exception_list: *mut c_void,
    pub stack_base: *mut c_void,
    pub stack_limit: *mut c_void,
    pub sub_system_tib: *mut c_void,
    pub fiber_data_or_version: FiberDataOrVersion,
    pub arbitrary_user_pointer: *mut c_void,
    pub self0: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union FiberDataOrVersion {
    pub fiber_data: *mut c_void,
    pub version: u32,
}

impl Default for FiberDataOrVersion {
    fn default() -> Self {
        Self { version: 0 }
    }
}
