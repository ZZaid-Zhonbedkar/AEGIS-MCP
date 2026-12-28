#[cfg(feature = "sandbox-ffi")]
use std::ffi::CString;
#[cfg(feature = "sandbox-ffi")]
#[link(name = "aegis_sandbox", kind = "static")]
extern "C" {
    fn aegis_red_button_kill() -> i32;
    fn aegis_workspace_validate(path: *const std::os::raw::c_char) -> i32;
}
#[cfg(feature = "sandbox-ffi")]
pub fn emergency_kill() -> bool {
    unsafe { aegis_red_button_kill() == 0 }
}
#[cfg(not(feature = "sandbox-ffi"))]
pub fn emergency_kill() -> bool {
    false
}
#[cfg(feature = "sandbox-ffi")]
pub fn validate_path(path: &str) -> bool {
    let Ok(p) = CString::new(path) else {
        return false;
    };
    unsafe { aegis_workspace_validate(p.as_ptr()) == 0 }
}
#[cfg(not(feature = "sandbox-ffi"))]
pub fn validate_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.split('/').any(|part| part == "..")
        && !path.contains(".ssh")
        && !path.contains(".env")
        && !path.contains("docker.sock")
}
