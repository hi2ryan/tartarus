/// Reads a C (null terminated) string from a byte slice at a provided offset.
pub fn read_cstr(data: &[u8], offset: usize) -> String {
    let end = data[offset..].iter().position(|&b| b == 0).unwrap_or(0);
    String::from_utf8_lossy(&data[offset..offset + end]).into_owned()
}

/// Resolves an API set name to its actual DLL.
pub fn resolve_apiset(name: &str) -> Option<&'static str> {
    if name.starts_with("api-ms-win-core-rtlsupport") { return Some("ntdll.dll"); }
	if name.starts_with("api-ms-win-eventing") { return Some("ntdll.dll"); }
	if name.starts_with("api-ms-win-core-apiquery") { return Some("ntdll.dll"); }
    if name.starts_with("api-ms-win-core-processthreads") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-memory") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-handle") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-heap") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-io") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-libraryloader") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-localization") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-synch") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-sysinfo") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-profile") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-string") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-errorhandling") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-fibers") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-datetime") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-console") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-debug") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-timezone") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-file") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-namedpipe") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-util") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-core-interlocked") { return Some("kernel32.dll"); }
    if name.starts_with("api-ms-win-security") { return Some("advapi32.dll"); }
    if name.starts_with("api-ms-win-core-registry") { return Some("advapi32.dll"); }
    None
}

