use std::ffi::{c_char, c_int, c_void, CString};
use std::io::{self, Write};
use std::{env, fs, ptr};

// Only the subset of xray_ffi.h used by this example.
type Core = *mut c_void;
type Error = *mut c_void;
const OK: c_int = 0;
const BUFFER_TOO_SMALL: c_int = 7;

#[link(name = "xray_ffi", kind = "dylib")]
unsafe extern "C" {
    fn xray_ffi_version_major() -> u32;
    fn xray_ffi_version_minor() -> u32;
    fn xray_core_new(error: *mut Error) -> Core;
    fn xray_core_load_config_json(core: Core, json: *const c_char, error: *mut Error) -> c_int;
    fn xray_core_start(core: Core, error: *mut Error) -> c_int;
    fn xray_core_outbound_accounting_snapshot_json(
        core: *const c_void,
        buffer: *mut c_char,
        len: usize,
        written: *mut usize,
        error: *mut Error,
    ) -> c_int;
    fn xray_core_stop(core: Core, error: *mut Error) -> c_int;
    fn xray_core_free(core: Core);
    fn xray_error_code(error: *const c_void) -> c_int;
    fn xray_error_free(error: Error);
}

struct Client {
    core: Core,
    error: Error,
}

impl Drop for Client {
    fn drop(&mut self) {
        // Both functions accept null. Free also stops the core after an early return.
        unsafe {
            xray_core_free(self.core);
            xray_error_free(self.error);
        }
    }
}

impl Client {
    fn failure(&self) -> String {
        // Full diagnostics can contain values from the user's configuration.
        format!("Xray status {}", unsafe { xray_error_code(self.error) })
    }

    fn accounting(&mut self) -> Result<Vec<u8>, String> {
        let mut json = Vec::<u8>::new();
        let mut written = 0;
        loop {
            // First query the size with NULL/0, then retry if the counters grow.
            let buffer = if json.is_empty() {
                ptr::null_mut()
            } else {
                json.as_mut_ptr().cast()
            };
            let status = unsafe {
                xray_core_outbound_accounting_snapshot_json(
                    self.core,
                    buffer,
                    json.len(),
                    &mut written,
                    &mut self.error,
                )
            };
            match status {
                OK if !json.is_empty() => {
                    json.truncate(written);
                    return Ok(json);
                }
                OK | BUFFER_TOO_SMALL => json.resize(written + 1, 0),
                _ => return Err(self.failure()),
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let (Some(path), None) = (args.next(), args.next()) else {
        return Err("Usage: client CONFIG.json".into());
    };
    if unsafe { xray_ffi_version_major() != 1 || xray_ffi_version_minor() < 21 } {
        return Err("Requires Xray ABI 1.21 or a newer 1.x".into());
    }
    let config =
        CString::new(fs::read_to_string(path)?).map_err(|_| "Configuration contains a NUL byte")?;
    let mut client = Client {
        core: ptr::null_mut(),
        error: ptr::null_mut(),
    };
    unsafe {
        client.core = xray_core_new(&mut client.error);
        if client.core.is_null()
            || xray_core_load_config_json(client.core, config.as_ptr(), &mut client.error) != OK
            || xray_core_start(client.core, &mut client.error) != OK
        {
            return Err(client.failure().into());
        }
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&client.accounting()?)?;
    stdout.write_all(b"\n")?;
    stdout.flush()?;
    if unsafe { xray_core_stop(client.core, &mut client.error) } != OK {
        return Err(client.failure().into());
    }
    Ok(())
}
