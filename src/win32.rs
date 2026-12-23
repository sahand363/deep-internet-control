//! Small Win32 helpers for the borderless Slint window (v1.0):
//! drag to move, edge resize, rounded corners (Windows 11) and the
//! clipboard. All best-effort; no-ops on other platforms.

/// The window's HWND as an integer, once the window exists.
#[cfg(windows)]
pub fn hwnd_of(window: &slint::Window) -> Option<isize> {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let handle = window.window_handle();
    let wh = handle.window_handle().ok()?;
    match wh.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}

#[cfg(not(windows))]
pub fn hwnd_of(_window: &slint::Window) -> Option<isize> {
    None
}

/// Hit-test code for an edge id from the UI:
/// 0 caption, 1 left, 2 right, 3 top, 4 bottom, 5 top-left,
/// 6 top-right, 7 bottom-left, 8 bottom-right. Pure — unit-tested.
pub fn hit_test_for(edge: i32) -> u32 {
    match edge {
        1 => 10, // HTLEFT
        2 => 11, // HTRIGHT
        3 => 12, // HTTOP
        4 => 15, // HTBOTTOM
        5 => 13, // HTTOPLEFT
        6 => 14, // HTTOPRIGHT
        7 => 16, // HTBOTTOMLEFT
        8 => 17, // HTBOTTOMRIGHT
        _ => 2,  // HTCAPTION
    }
}

/// Start a native move (edge 0) or resize, as if the user grabbed the
/// title bar / border. Same technique winit's drag_window uses.
#[cfg(windows)]
pub fn begin_drag(hwnd: isize, edge: i32) {
    use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
    use windows::Win32::UI::Input::KeyboardAndMouse::ReleaseCapture;
    use windows::Win32::UI::WindowsAndMessaging::{GetCursorPos, PostMessageW, WM_NCLBUTTONDOWN};
    unsafe {
        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = ReleaseCapture();
        let lparam = ((pt.y as u32 & 0xFFFF) << 16) | (pt.x as u32 & 0xFFFF);
        let _ = PostMessageW(
            Some(HWND(hwnd as *mut core::ffi::c_void)),
            WM_NCLBUTTONDOWN,
            WPARAM(hit_test_for(edge) as usize),
            LPARAM(lparam as isize),
        );
    }
}

#[cfg(not(windows))]
pub fn begin_drag(_hwnd: isize, _edge: i32) {}

/// Rounded corners + DWM shadow on Windows 11 (ignored on Windows 10).
#[cfg(windows)]
pub fn round_corners(hwnd: isize) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_WINDOW_CORNER_PREFERENCE};
    let pref: i32 = 2; // DWMWCP_ROUND
    unsafe {
        let _ = DwmSetWindowAttribute(
            HWND(hwnd as *mut core::ffi::c_void),
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &pref as *const i32 as *const core::ffi::c_void,
            4,
        );
    }
}

#[cfg(not(windows))]
pub fn round_corners(_hwnd: isize) {}

/// Put text on the clipboard (CF_UNICODETEXT).
#[cfg(windows)]
pub fn copy_to_clipboard(text: &str) {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    const CF_UNICODETEXT: u32 = 13;
    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        if OpenClipboard(None).is_err() {
            return;
        }
        let _ = EmptyClipboard();
        if let Ok(mem) = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2) {
            let ptr = GlobalLock(mem) as *mut u16;
            if !ptr.is_null() {
                std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
                let _ = GlobalUnlock(mem);
                let _ = SetClipboardData(CF_UNICODETEXT, Some(HANDLE(mem.0)));
            } else {
                let _ = windows::Win32::Foundation::GlobalFree(Some(HGLOBAL(mem.0)));
            }
        }
        let _ = CloseClipboard();
    }
}

#[cfg(not(windows))]
pub fn copy_to_clipboard(_text: &str) {}

/// Open Explorer with the file selected.
pub fn show_in_folder(path: &str) {
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{path}"))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = path;
    }
}

/// A screen rectangle in physical pixels: left, top, right, bottom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Area {
    pub l: i32,
    pub t: i32,
    pub r: i32,
    pub b: i32,
}

/// Top-left that keeps a `w`x`h` window fully inside `area` (or at
/// its top-left when it is bigger than the area). Pure.
pub fn fit_rect(x: i32, y: i32, w: i32, h: i32, area: Area) -> (i32, i32) {
    let fx = if w >= area.r - area.l { area.l } else { x.clamp(area.l, area.r - w) };
    let fy = if h >= area.b - area.t { area.t } else { y.clamp(area.t, area.b - h) };
    (fx, fy)
}

/// Where a window that changes size from `old` (x, y, w, h) to
/// `new_w`x`new_h` should go: it grows away from the screen edge it
/// sits closest to (a window on the right half keeps its right edge,
/// one on the bottom half keeps its bottom edge), then is fitted into
/// the work area. Pure.
pub fn anchored_pos(old: (i32, i32, i32, i32), new_w: i32, new_h: i32, area: Area) -> (i32, i32) {
    let (x, y, w, h) = old;
    let mid_x = (area.l + area.r) / 2;
    let mid_y = (area.t + area.b) / 2;
    let nx = if x + w / 2 > mid_x { x + w - new_w } else { x };
    let ny = if y + h / 2 > mid_y { y + h - new_h } else { y };
    fit_rect(nx, ny, new_w, new_h, area)
}

/// The window's screen rectangle (x, y, w, h) in physical pixels.
#[cfg(windows)]
pub fn window_rect(hwnd: isize) -> Option<(i32, i32, i32, i32)> {
    use windows::Win32::Foundation::{HWND, RECT};
    use windows::Win32::UI::WindowsAndMessaging::GetWindowRect;
    let mut r = RECT::default();
    unsafe { GetWindowRect(HWND(hwnd as *mut core::ffi::c_void), &mut r).ok()? };
    Some((r.left, r.top, r.right - r.left, r.bottom - r.top))
}

#[cfg(not(windows))]
pub fn window_rect(_hwnd: isize) -> Option<(i32, i32, i32, i32)> {
    None
}

/// Work area (screen minus taskbar) of the monitor nearest to the
/// given rectangle. A monitor that was unplugged falls back to the
/// nearest one that is still there.
#[cfg(windows)]
pub fn work_area(x: i32, y: i32, w: i32, h: i32) -> Option<Area> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::Graphics::Gdi::{GetMonitorInfoW, MonitorFromRect, MONITORINFO, MONITOR_DEFAULTTONEAREST};
    let rect = RECT { left: x, top: y, right: x + w, bottom: y + h };
    unsafe {
        let mon = MonitorFromRect(&rect, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !GetMonitorInfoW(mon, &mut mi).as_bool() {
            return None;
        }
        let r = mi.rcWork;
        Some(Area { l: r.left, t: r.top, r: r.right, b: r.bottom })
    }
}

#[cfg(not(windows))]
pub fn work_area(_x: i32, _y: i32, _w: i32, _h: i32) -> Option<Area> {
    None
}

/// Move the window (size and z-order unchanged).
#[cfg(windows)]
pub fn move_window(hwnd: isize, x: i32, y: i32) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{SetWindowPos, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER};
    unsafe {
        let _ = SetWindowPos(
            HWND(hwnd as *mut core::ffi::c_void),
            None,
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        );
    }
}

#[cfg(not(windows))]
pub fn move_window(_hwnd: isize, _x: i32, _y: i32) {}

/// Keep the window fully on a monitor that exists: moves it only
/// when part of it is off-screen.
pub fn keep_on_screen(hwnd: isize) {
    if let Some((x, y, w, h)) = window_rect(hwnd) {
        if let Some(area) = work_area(x, y, w, h) {
            let (nx, ny) = fit_rect(x, y, w, h, area);
            if (nx, ny) != (x, y) {
                move_window(hwnd, nx, ny);
            }
        }
    }
}

/// Show the window (restore it if minimized), try to bring it to the
/// front and flash its taskbar button. Windows may refuse the focus
/// change; the flash still gets attention.
#[cfg(windows)]
pub fn attention(hwnd: isize) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{
        FlashWindowEx, IsIconic, SetForegroundWindow, ShowWindow, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, SW_RESTORE,
    };
    let h = HWND(hwnd as *mut core::ffi::c_void);
    unsafe {
        if IsIconic(h).as_bool() {
            let _ = ShowWindow(h, SW_RESTORE);
        }
        let _ = SetForegroundWindow(h);
        let fi = FLASHWINFO {
            cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
            hwnd: h,
            dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
            uCount: 3,
            dwTimeout: 0,
        };
        let _ = FlashWindowEx(&fi);
    }
}

#[cfg(not(windows))]
pub fn attention(_hwnd: isize) {}

#[cfg(test)]
mod tests {
    use super::*;

    const SCREEN: Area = Area { l: 0, t: 0, r: 1920, b: 1040 };

    #[test]
    fn fit_pulls_an_off_screen_window_back() {
        assert_eq!(fit_rect(1800, 100, 960, 660, SCREEN), (960, 100));
        assert_eq!(fit_rect(-50, -20, 300, 150, SCREEN), (0, 0));
        assert_eq!(fit_rect(100, 100, 300, 150, SCREEN), (100, 100));
        assert_eq!(fit_rect(100, 100, 3000, 150, SCREEN), (0, 100));
    }

    #[test]
    fn expanding_from_the_right_edge_grows_to_the_left() {
        // Minimal window parked at the bottom-right corner.
        let old = (1920 - 340, 1040 - 150, 340, 150);
        assert_eq!(anchored_pos(old, 960, 660, SCREEN), (960, 380));
        // Top-left stays top-left.
        assert_eq!(anchored_pos((10, 10, 340, 150), 960, 660, SCREEN), (10, 10));
    }

    #[test]
    fn edges_map_to_win32_hit_tests() {
        assert_eq!(hit_test_for(0), 2);
        assert_eq!(hit_test_for(1), 10);
        assert_eq!(hit_test_for(8), 17);
        assert_eq!(hit_test_for(99), 2);
    }
}
