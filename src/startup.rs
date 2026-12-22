//! "Start with Windows": a Task Scheduler logon task (v1.0.2) that
//! starts the exe with highest privileges for the current user. The
//! old HKCU Run key (up to v1.0.1) is removed, since Windows skips Run
//! entries for exes that require administrator rights.
//!
//! The task is only created/deleted when the user flips the toggle.

#[allow(dead_code)] // only used by the Windows registry functions
pub const RUN_KEY_NAME: &str = "InternetControl";
#[allow(dead_code)] // only used by the Windows registry functions
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// The exe path the Run key should point at.
#[allow(dead_code)] // only used by the Windows registry functions
pub fn current_exe_path() -> Option<String> {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Scheduled-task name used for "Start with Windows" (v1.0.2).
#[allow(dead_code)]
pub const TASK_NAME: &str = "InternetControl";

/// Run `schtasks.exe` without flashing a console window.
#[cfg(windows)]
fn schtasks(raw_args: &str) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("schtasks.exe")
        .raw_arg(raw_args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

/// Is "Start with Windows" on, i.e. does our logon task exist and
/// point at this exe?
#[cfg(windows)]
pub fn is_run_on_startup() -> bool {
    let Ok(out) = schtasks(&format!("/Query /TN \"{TASK_NAME}\" /XML")) else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let xml = String::from_utf8_lossy(&out.stdout).to_lowercase();
    match current_exe_path() {
        Some(exe) => xml.contains(&exe.to_lowercase()),
        None => false,
    }
}

#[cfg(not(windows))]
#[allow(dead_code)] // called only from Windows UI code
pub fn is_run_on_startup() -> bool {
    false
}

/// Turn "Start with Windows" on or off.
///
/// Up to v1.0.1 this wrote an HKCU Run key, but Windows silently skips
/// Run entries whose exe requires administrator rights, so the app
/// never started. v1.0.2 uses a Task Scheduler logon task with
/// "highest privileges" for the current user instead: it starts
/// elevated at logon with no UAC prompt. Creating it needs admin,
/// which the app already has.
#[cfg(windows)]
pub fn set_run_on_startup(enable: bool) -> Result<(), String> {
    // Always clean up the old (non-working) Run key from v1.0.1.
    remove_legacy_run_key();
    if enable {
        let exe = current_exe_path().ok_or_else(|| "could not determine the exe path".to_string())?;
        let user = match (std::env::var("USERDOMAIN"), std::env::var("USERNAME")) {
            (Ok(d), Ok(u)) if !d.is_empty() => format!("{d}\\{u}"),
            (_, Ok(u)) => u,
            _ => return Err("could not determine the current user".to_string()),
        };
        let args = format!(
            "/Create /F /TN \"{TASK_NAME}\" /SC ONLOGON /RL HIGHEST /IT /RU \"{user}\" /TR \"\\\"{exe}\\\"\""
        );
        let out = schtasks(&args).map_err(|e| format!("could not run schtasks: {e}"))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("could not create the startup task: {msg}"));
        }
    } else {
        // Deleting a missing task is not an error.
        let _ = schtasks(&format!("/Delete /F /TN \"{TASK_NAME}\""));
    }
    Ok(())
}

/// Delete the v1.0.1 HKCU Run value if it is still there.
#[cfg(windows)]
fn remove_legacy_run_key() {
    use windows::core::HSTRING;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY_CURRENT_USER, KEY_SET_VALUE,
    };
    unsafe {
        let mut key = windows::Win32::System::Registry::HKEY::default();
        if RegOpenKeyExW(HKEY_CURRENT_USER, &HSTRING::from(RUN_SUBKEY), None, KEY_SET_VALUE, &mut key).is_ok() {
            let _ = RegDeleteValueW(key, &HSTRING::from(RUN_KEY_NAME));
            let _ = RegCloseKey(key);
        }
    }
}

#[cfg(not(windows))]
#[allow(dead_code)] // called only from Windows UI code
pub fn set_run_on_startup(_enable: bool) -> Result<(), String> {
    Err("Run on startup is only available on Windows.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_key_name_is_stable() {
        assert_eq!(RUN_KEY_NAME, "InternetControl");
    }

}
