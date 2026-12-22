//! Host-side wrapper around the macOS Network Extension lifecycle bridge.
//!
//! The Swift static library is built only for macOS by `build.rs`; other targets return
//! explicit unsupported errors and never compile or link Swift.

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int};

    unsafe extern "C" {
        fn ordonnanz_ne_start(
            socket_path: *const c_char,
            profile_name: *const c_char,
            mtu: u16,
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_observe(attach: extern "C" fn());
        fn ordonnanz_ne_session_state(tracked_only: c_int) -> c_int;
        fn ordonnanz_ne_stop(error_buffer: *mut c_char, error_buffer_length: usize) -> c_int;
        fn ordonnanz_pick_provisioning_profile(
            prompt: *const c_char,
            output: *mut c_char,
            output_capacity: usize,
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_pick_icon_image(
            prompt: *const c_char,
            output: *mut c_char,
            output_capacity: usize,
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_open_system_settings(
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_activate_extension(
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_deactivate_extension(
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_extension_status(
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_install_profile(
            socket_path: *const c_char,
            profile_name: *const c_char,
            mtu: u16,
            wifi_on_demand: c_int,
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
        fn ordonnanz_ne_remove_profile(
            profile_name: *const c_char,
            error_buffer: *mut c_char,
            error_buffer_length: usize,
        ) -> c_int;
    }

    fn decode_error(buffer: &[c_char]) -> String {
        let bytes: Vec<u8> = buffer
            .iter()
            .take_while(|&&byte| byte != 0)
            .map(|&byte| byte as u8)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn c_string(value: &str, label: &str) -> Result<CString, String> {
        CString::new(value).map_err(|_| format!("{label} contains a NUL byte"))
    }

    /// Configure and start the macOS Network Extension provider session.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when configuration/start fails or input contains NUL.
    pub fn start(socket_path: &str, profile: Option<&str>, mtu: u16) -> Result<(), String> {
        let socket = c_string(socket_path, "IPC socket path")?;
        let profile = c_string(profile.unwrap_or(""), "profile name")?;
        let mut error = [0 as c_char; 512];
        // SAFETY: both C strings are NUL-terminated for the call; the error buffer is valid
        // for its declared length and is written only within that bound by the Swift bridge.
        let result = unsafe {
            ordonnanz_ne_start(
                socket.as_ptr(),
                profile.as_ptr(),
                mtu,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Subscribe to provider starts from System Settings and on-demand rules.
    pub fn observe(attach: extern "C" fn()) {
        // SAFETY: the C callback has static lifetime and takes no pointers or arguments.
        unsafe { ordonnanz_ne_observe(attach) }
    }

    /// Read the managed session independently of daemon readiness.
    pub fn session_state(tracked_only: bool) -> i32 {
        // SAFETY: Swift takes and returns fixed-width Int32 values with no pointers.
        unsafe { ordonnanz_ne_session_state(i32::from(tracked_only)) }
    }

    /// Stop the active macOS Network Extension provider session.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when the stop call fails.
    pub fn stop() -> Result<(), String> {
        let mut error = [0 as c_char; 512];
        // SAFETY: the error buffer is valid for its declared length and bounded by Swift.
        let result = unsafe { ordonnanz_ne_stop(error.as_mut_ptr(), error.len()) };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Show a native file chooser for a provisioning profile; `Ok(None)` means cancelled.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when the file chooser cannot be opened.
    pub fn pick_provisioning_profile(prompt: &str) -> Result<Option<String>, String> {
        let prompt = CString::new(prompt).map_err(|_| "prompt contains a NUL byte".to_string())?;
        let mut output = [0 as c_char; 4096];
        let mut error = [0 as c_char; 512];
        // SAFETY: prompt is NUL-terminated, output/error buffers are valid for their
        // declared lengths and written within bounds by the Swift bridge.
        let result = unsafe {
            ordonnanz_pick_provisioning_profile(
                prompt.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        match result {
            0 => Ok(Some(decode_error(&output))),
            2 => Ok(None),
            _ => Err(decode_error(&error)),
        }
    }

    /// Show a native image chooser for a custom widget background; `Ok(None)` means cancelled.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when the image chooser cannot be opened.
    pub fn pick_image_file(prompt: &str) -> Result<Option<String>, String> {
        let prompt = CString::new(prompt).map_err(|_| "prompt contains a NUL byte".to_string())?;
        let mut output = [0 as c_char; 4096];
        let mut error = [0 as c_char; 512];
        // SAFETY: prompt is NUL-terminated, output/error buffers are valid for their
        // declared lengths and written within bounds by the Swift bridge.
        let result = unsafe {
            ordonnanz_pick_icon_image(
                prompt.as_ptr(),
                output.as_mut_ptr(),
                output.len(),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        match result {
            0 => Ok(Some(decode_error(&output))),
            2 => Ok(None),
            _ => Err(decode_error(&error)),
        }
    }

    /// Open the macOS Login Items & Extensions settings pane for Network Extensions approval.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when the request cannot be submitted.
    pub fn open_system_settings() -> Result<(), String> {
        let mut error = [0 as c_char; 512];
        // SAFETY: the error buffer is valid for its declared length and bounded by Swift.
        let result = unsafe { ordonnanz_ne_open_system_settings(error.as_mut_ptr(), error.len()) };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Request activation of the embedded Network Extension system extension.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when the request cannot be submitted.
    pub fn extension_activate() -> Result<(), String> {
        let mut error = [0 as c_char; 512];
        // SAFETY: the error buffer is valid for its declared length and bounded by Swift.
        let result = unsafe { ordonnanz_ne_activate_extension(error.as_mut_ptr(), error.len()) };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Request deactivation of the embedded Network Extension system extension.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when the request cannot be submitted.
    pub fn extension_deactivate() -> Result<(), String> {
        let mut error = [0 as c_char; 512];
        // SAFETY: the error buffer is valid for its declared length and bounded by Swift.
        let result = unsafe { ordonnanz_ne_deactivate_extension(error.as_mut_ptr(), error.len()) };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Read the latest activation state and bounded status message.
    pub fn extension_status() -> (i32, String) {
        let mut error = [0 as c_char; 512];
        // SAFETY: the error buffer is valid for its declared length and bounded by Swift.
        let state = unsafe { ordonnanz_ne_extension_status(error.as_mut_ptr(), error.len()) };
        (state, decode_error(&error))
    }

    /// Save or update a native VPN profile configuration without starting it.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when saving preferences fails.
    pub fn install_profile(
        socket_path: &str,
        profile: Option<&str>,
        mtu: u16,
        wifi_on_demand: bool,
    ) -> Result<(), String> {
        let socket = c_string(socket_path, "IPC socket path")?;
        let profile = c_string(profile.unwrap_or(""), "profile name")?;
        let mut error = [0 as c_char; 512];
        // SAFETY: both C strings are NUL-terminated and the error buffer is bounded.
        let result = unsafe {
            ordonnanz_ne_install_profile(
                socket.as_ptr(),
                profile.as_ptr(),
                mtu,
                i32::from(wifi_on_demand),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }

    /// Remove a native VPN profile configuration.
    ///
    /// # Errors
    ///
    /// Returns the bridge error text when removal fails.
    pub fn remove_profile(profile: Option<&str>) -> Result<(), String> {
        // Only an explicit None requests removal of every managed configuration.
        if profile.is_some_and(|name| name.trim().is_empty()) {
            return Err("Choose a native VPN profile to remove".to_string());
        }
        let profile = c_string(profile.unwrap_or(""), "profile name")?;
        let mut error = [0 as c_char; 512];
        // SAFETY: the C string is NUL-terminated and the error buffer is bounded.
        let result = unsafe {
            ordonnanz_ne_remove_profile(profile.as_ptr(), error.as_mut_ptr(), error.len())
        };
        if result == 0 {
            Ok(())
        } else {
            Err(decode_error(&error))
        }
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    /// No macOS session exists on this platform.
    pub fn session_state(tracked_only: bool) -> i32 {
        if tracked_only { -2 } else { 0 }
    }

    /// Native Network Extension startup is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn start(_socket_path: &str, _profile: Option<&str>, _mtu: u16) -> Result<(), String> {
        Err("native Network Extension is only available on macOS".to_string())
    }

    /// Stopping is a no-op where no native Network Extension exists.
    ///
    /// # Errors
    ///
    /// Never fails on non-macOS targets.
    pub fn stop() -> Result<(), String> {
        Ok(())
    }

    /// Provisioning profile picker is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn pick_provisioning_profile(_prompt: &str) -> Result<Option<String>, String> {
        Err("provisioning profile selection is only available on macOS".to_string())
    }

    /// Opening System Settings is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn open_system_settings() -> Result<(), String> {
        Err("native Network Extension settings are only available on macOS".to_string())
    }

    /// Extension activation is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn extension_activate() -> Result<(), String> {
        Err("native Network Extension is only available on macOS".to_string())
    }

    /// Extension deactivation is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn extension_deactivate() -> Result<(), String> {
        Err("native Network Extension is only available on macOS".to_string())
    }

    /// Extension status is unavailable on non-macOS targets.
    pub fn extension_status() -> (i32, String) {
        (
            0,
            "native Network Extension is only available on macOS".to_string(),
        )
    }

    /// Profile installation is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn install_profile(
        _socket_path: &str,
        _profile: Option<&str>,
        _mtu: u16,
        _wifi_on_demand: bool,
    ) -> Result<(), String> {
        Err("native Network Extension is only available on macOS".to_string())
    }

    /// Profile removal is only implemented on macOS.
    ///
    /// # Errors
    ///
    /// Always returns an unsupported-platform error.
    pub fn remove_profile(_profile: Option<&str>) -> Result<(), String> {
        Err("native Network Extension is only available on macOS".to_string())
    }
}

#[cfg(target_os = "macos")]
pub use imp::{observe, pick_image_file};

#[allow(unused_imports)]
pub use imp::{
    extension_activate, extension_deactivate, extension_status, install_profile,
    open_system_settings, pick_provisioning_profile, remove_profile, session_state, start, stop,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_without_an_active_extension_is_safe() {
        assert!(stop().is_ok());
        assert_eq!(session_state(false), 0);
        assert_eq!(session_state(true), -2);
    }

    #[test]
    fn start_rejects_nul_bytes_before_native_calls() {
        #[cfg(target_os = "macos")]
        {
            assert!(start("bad\0path", None, 1420).is_err());
        }
        #[cfg(not(target_os = "macos"))]
        {
            assert!(start("/tmp/ne.sock", None, 1420).is_err());
        }
    }
}
