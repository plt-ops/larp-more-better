//! The monitor the game is shown on (`LARP_MONITOR`, the launcher's
//! *Monitor*): Windows' device name of a display (`\\.\DISPLAY2`), or its
//! number in Windows' order (1, 2, ...); unset or `primary`: the primary
//! monitor. The window opens in its middle (borderless then covers it), and
//! the frame cap's `auto` takes its refresh.

use std::sync::OnceLock;

use windows::Win32::Foundation::{LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO, MONITORINFOEXW};
use windows::core::BOOL;

/// A monitor: its device name and its area on the desktop.
#[derive(Clone, Debug)]
pub(crate) struct Monitor {
    pub(crate) device: String,
    pub(crate) area: RECT,
    pub(crate) primary: bool,
}

/// Every monitor, in Windows' order.
fn all() -> Vec<Monitor> {
    unsafe extern "system" fn each(monitor: HMONITOR, _: HDC, _: *mut RECT, list: LPARAM) -> BOOL {
        // SAFETY: `list` is the Vec passed below, alive for the call.
        let list = unsafe { &mut *(list.0 as *mut Vec<Monitor>) };
        let mut info = MONITORINFOEXW::default();
        info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
        // SAFETY: a structure of the size it names.
        if unsafe { GetMonitorInfoW(monitor, std::ptr::from_mut(&mut info).cast::<MONITORINFO>()) }.as_bool() {
            let len = info.szDevice.iter().position(|&c| c == 0).unwrap_or(info.szDevice.len());
            list.push(Monitor {
                device: String::from_utf16_lossy(&info.szDevice[..len]),
                area: info.monitorInfo.rcMonitor,
                primary: info.monitorInfo.dwFlags & 1 != 0,
            });
        }
        BOOL(1)
    }
    let mut list: Vec<Monitor> = Vec::new();
    // SAFETY: the callback writes only into `list`, which outlives the call.
    unsafe {
        let _ = EnumDisplayMonitors(None, None, Some(each), LPARAM(std::ptr::from_mut(&mut list) as isize));
    }
    list
}

/// The monitor asked for ([`LARP_MONITOR`]); `None`: the primary one (or
/// one asked for that is not there, said once).
pub(crate) fn chosen() -> Option<&'static Monitor> {
    static CHOSEN: OnceLock<Option<Monitor>> = OnceLock::new();
    CHOSEN
        .get_or_init(|| {
            let asked = std::env::var("LARP_MONITOR").unwrap_or_default();
            let asked = asked.trim();
            if asked.is_empty() || asked.eq_ignore_ascii_case("primary") {
                return None;
            }
            let monitors = all();
            let found = match asked.parse::<usize>() {
                Ok(n) if n >= 1 => monitors.get(n - 1).cloned(),
                _ => monitors.iter().find(|m| m.device.eq_ignore_ascii_case(asked)).cloned(),
            };
            match &found {
                Some(m) => tracing::info!(
                    asked,
                    device = %m.device,
                    area = format_args!("{}x{} at {},{}", m.area.right - m.area.left, m.area.bottom - m.area.top, m.area.left, m.area.top),
                    primary = m.primary,
                    "monitor: the game is shown on this one (LARP_MONITOR)"
                ),
                None => tracing::warn!(
                    asked,
                    there = ?monitors.iter().map(|m| m.device.as_str()).collect::<Vec<_>>(),
                    "monitor: no such monitor (LARP_MONITOR); the primary one is used"
                ),
            }
            found
        })
        .as_ref()
}

/// The GDI device of the monitor the game shows on (`\\.\DISPLAY1`): the one asked for, else the primary.
pub(crate) fn device_for_hdr() -> String {
    if let Some(m) = chosen() {
        return m.device.clone();
    }
    all().into_iter().find(|m| m.primary).map(|m| m.device).unwrap_or_default()
}

fn rect_size(area: RECT) -> Option<(u32, u32)> {
    let w = area.right.saturating_sub(area.left);
    let h = area.bottom.saturating_sub(area.top);
    (w > 0 && h > 0).then_some((w as u32, h as u32))
}

/// Queries the physical pixel size of a GDI display device (e.g. `\\.\DISPLAY1`)
/// via `EnumDisplaySettingsW(ENUM_CURRENT_SETTINGS)`, which reports physical pixels
/// regardless of Windows DPI scaling.
fn display_mode_size(device: &str) -> Option<(u32, u32)> {
    use windows_sys::Win32::Graphics::Gdi::{DEVMODEW, ENUM_CURRENT_SETTINGS, EnumDisplaySettingsW};
    let wide: Vec<u16> = device.encode_utf16().chain(std::iter::once(0)).collect();
    let ptr = if device.is_empty() { std::ptr::null() } else { wide.as_ptr() };
    let mut mode = DEVMODEW { dmSize: size_of::<DEVMODEW>() as u16, ..Default::default() };
    // SAFETY: `ptr` is null or NUL-terminated UTF-16; `mode.dmSize` is initialized.
    let read = unsafe { EnumDisplaySettingsW(ptr, ENUM_CURRENT_SETTINGS, &mut mode) };
    (read != 0 && mode.dmPelsWidth > 0 && mode.dmPelsHeight > 0)
        .then_some((mode.dmPelsWidth, mode.dmPelsHeight))
}

/// Runs `f` under `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` so `rcMonitor`
/// reports physical pixels even when the process manifest is DPI-unaware.
fn with_per_monitor_dpi<T>(f: impl FnOnce() -> T) -> T {
    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetThreadDpiAwarenessContext(context: isize) -> isize;
    }
    const PER_MONITOR_V2: isize = -4;
    // SAFETY: standard Win32 thread-scoped DPI context switch; restored before return.
    let prev = unsafe { SetThreadDpiAwarenessContext(PER_MONITOR_V2) };
    let out = f();
    if prev != 0 {
        // SAFETY: `prev` is the context returned by the matching call above.
        unsafe {
            SetThreadDpiAwarenessContext(prev);
        }
    }
    out
}

/// Physical size in pixels of the monitor the game shows on (`LARP_MONITOR`,
/// else the primary monitor), unaffected by Windows DPI scaling.
pub fn selected_size() -> Option<(u32, u32)> {
    with_per_monitor_dpi(|| {
        let monitors = all();
        let target = chosen()
            .and_then(|c| monitors.iter().find(|m| m.device.eq_ignore_ascii_case(&c.device)))
            .or_else(|| monitors.iter().find(|m| m.primary))
            .or_else(|| monitors.first());
        let dev = target.map(|m| m.device.as_str()).or_else(|| chosen().map(|c| c.device.as_str()));
        if let Some(dev) = dev
            && let Some(size) = display_mode_size(dev)
        {
            return Some(size);
        }
        target.and_then(|m| rect_size(m.area))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rect_size_handles_primary_negative_origin_and_degenerate_rects() {
        assert_eq!(rect_size(RECT { left: 0, top: 0, right: 3440, bottom: 1440 }), Some((3440, 1440)));
        assert_eq!(rect_size(RECT { left: -2560, top: 0, right: 0, bottom: 1440 }), Some((2560, 1440)));
        assert_eq!(rect_size(RECT { left: 100, top: 100, right: 100, bottom: 500 }), None);
        assert_eq!(rect_size(RECT { left: 500, top: 0, right: 100, bottom: 500 }), None);
    }
}
