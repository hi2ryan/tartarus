use crate::emulator::syscalls::Syscall;

/// NtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, PCOBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle, PUSER_THREAD_START_ROUTINE StartRoutine, PVOID Argument, ULONG CreateFlags, SIZE_T ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PPS_ATTRIBUTE_LIST AttributeList);
pub struct NtCreateThreadEx;

impl Syscall for NtCreateThreadEx {
    fn name(&self) -> &'static str {
        "NtCreateThreadEx"
    }

    fn run(&self, emu: &mut crate::emulator::Emulator) {
        todo!()
    }
}
