//! Read-only macOS host metadata. None of these values authorizes a request.
use core_foundation::{
    base::{CFAllocatorRef, CFGetTypeID, CFRelease, CFTypeRef, TCFType},
    dictionary::{CFDictionaryRef, CFMutableDictionaryRef},
    string::{CFString, CFStringGetTypeID, CFStringRef},
};

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IOServiceMatching(name: *const libc::c_char) -> CFMutableDictionaryRef;
    fn IOServiceGetMatchingService(port: u32, matching: CFDictionaryRef) -> u32;
    fn IORegistryEntryCreateCFProperty(entry: u32, key: CFStringRef, allocator: CFAllocatorRef, options: u32) -> CFTypeRef;
    fn IOObjectRelease(object: u32) -> libc::c_int;
}

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCDynamicStoreCopyConsoleUser(store: SCDynamicStoreRef, uid: *mut libc::uid_t, gid: *mut libc::gid_t) -> CFStringRef;
}

// SystemConfiguration's CF opaque object; a null store requests a temporary
// session. It is distinct from a CoreFoundation allocator.
type SCDynamicStoreRef = *const std::ffi::c_void;

/// The registry property belongs to the physical/virtual platform, unlike a file
/// copied with the agent's state. VM clone identity still needs native qualification.
pub(crate) fn platform_uuid() -> Option<String> {
    let matching = unsafe { IOServiceMatching(c"IOPlatformExpertDevice".as_ptr()) };
    if matching.is_null() { return None; }
    // GetMatchingService consumes the matching dictionary, even on failure.
    let service = unsafe { IOServiceGetMatchingService(0, matching) };
    if service == 0 { return None; }
    let key = CFString::new("IOPlatformUUID");
    let value = unsafe { IORegistryEntryCreateCFProperty(service, key.as_concrete_TypeRef(), std::ptr::null(), 0) };
    unsafe { IOObjectRelease(service); }
    if value.is_null() { return None; }
    if unsafe { CFGetTypeID(value) } != unsafe { CFStringGetTypeID() } {
        unsafe { CFRelease(value); }
        return None;
    }
    let value = unsafe { CFString::wrap_under_create_rule(value.cast()) };
    crate::bootstrap::canonical_hardware_uuid(&value.to_string())
}

pub(crate) fn hostname() -> Option<String> {
    let mut buffer = [0u8; 1024];
    if unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } != 0 { return None; }
    let length = buffer.iter().position(|&value| value == 0)?;
    std::str::from_utf8(&buffer[..length]).ok().map(str::to_owned)
}

/// Console session attribution only. The IPC peer credential remains the source
/// for the caller's identity, including while fast user switching is active.
pub(crate) fn console_user() -> Option<String> {
    let (mut uid, mut gid) = (u32::MAX, u32::MAX);
    let value = unsafe { SCDynamicStoreCopyConsoleUser(std::ptr::null(), &mut uid, &mut gid) };
    if value.is_null() { return None; }
    let user = unsafe { CFString::wrap_under_create_rule(value) };
    if uid == 0 || uid == u32::MAX { return None; }
    let name = user.to_string();
    (!name.is_empty() && name != "loginwindow" && name != "_mbsetupuser").then_some(name)
}

#[cfg(test)]
mod tests {
    #[test]
    fn macos_metadata_is_bounded_or_absent() {
        if let Some(host) = super::hostname() { assert!(host.len() < 1024); assert!(!host.contains('\0')); }
        if let Some(uuid) = super::platform_uuid() { assert_eq!(uuid.len(), 36); assert!(uuid.parse::<uuid::Uuid>().is_ok()); }
        let user = crate::session_user::current();
        assert!(user.len() <= 128); assert!(!user.chars().any(char::is_control));
    }
}
