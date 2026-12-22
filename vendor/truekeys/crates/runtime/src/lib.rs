//! truekeys-runtime: the keyboard & mouse plug-in's code, linked into the user's own copy of the game
//! by truekeys-patch. The copy's entry point runs [`truekeys_start`] first, then the game's own entry, so
//! everything here is in place before any game code runs (the boot-time UI included).
//!
//! - keycaps in prompts and our icon library, from start-up ([`glyphs`]);
//! - the controls (truekeys-controls, built on truekeys-host), started on the game's first UI file lookup:
//!   a game thread, after the game's own start-up code has filled its tables.
//!
//! Written from the public PE / Win32 documentation; no third-party code.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(feature = "embedded")]
pub use truekeys_host::profiling;

#[path = "../../controls/src/config.rs"]
#[allow(dead_code)]
mod config;
mod glyphs;
mod icons;
#[cfg(all(any(feature = "standin", feature = "pengvin"), not(test)))]
mod standin;

use truekeys_host::{fs, hook, hooks, lock, log, win};

#[cfg(all(not(test), not(feature = "embedded")))]
#[global_allocator]
static HEAP: truekeys_host::heap::Heap = truekeys_host::heap::Heap;

/// The game's import directory as the original exe's header had it; truekeys-patch writes it here.
#[no_mangle]
pub static mut TRUEKEYS_IMPORT_DIR: [u32; 2] = [0, 0];

/// Called by the entry stub truekeys-patch adds, with the image's base address, before the game's own
/// entry point.
#[no_mangle]
pub extern "system" fn truekeys_start(image_base: usize) {
    if !hooks::set_game_base(image_base) {
        return;
    }
    // SAFETY: the image is mapped and its imports bound (the entry runs after both); the patcher
    // wrote the import directory before the image was ever loaded.
    unsafe {
        let dir = core::ptr::read_volatile(&raw const TRUEKEYS_IMPORT_DIR);
        win::init(image_base, (dir[0], dir[1]));
    }
    // Read the startup option before creating either ordinary log. Suppress directory-probe
    // messages too. Missing/invalid configuration retains the existing logging default.
    log::set_enabled(false);
    let mut path = truekeys_host::sys::exe_dir();
    path.extend("truekeys.ini".encode_utf16());
    path.push(0);
    let enabled = fs::read_path(path.as_ptr(), 1 << 20)
        .map(|bytes| config::Config::parse(&alloc::string::String::from_utf8_lossy(&bytes)).0.logging)
        .unwrap_or(false);
    log::set_enabled(enabled);
    log::open();
    log::line(format_args!("truekeys-runtime {} started, image at {image_base:#x}", env!("CARGO_PKG_VERSION")));
    if !win::report() {
        log::line(format_args!("windows functions missing; the runtime stays off"));
        return;
    }
    if truekeys_host::native::on() {
        // SAFETY: the mapped supported image.
        let (keyboard, prompts) = unsafe { host_keyboard_mode(image_base) };
        if keyboard {
            log::line(format_args!("PengVIn's own keyboard and mouse mode is on and works on the same game code; truekeys stays off."));
            log::line(format_args!("To use truekeys, put keyboard_mouse = false under [input] in ~/.config/PengVIn/config.toml (the truekeys installer does it)"));
            return;
        }
        if prompts {
            log::line(format_args!("PengVIn draws its own key prompts too: put key_prompts = false under [dev.rico] in ~/.config/PengVIn/config.toml"));
        }
        log::line(format_args!("native host (PengVIn): no Windows underneath; the mouse comes from the display server"));
    }
    fs::init();
    // SAFETY: the mapped supported image; every site's bytes are checked first.
    unsafe { glyphs::install(image_base) };
}

/// Whether PengVIn's own keyboard mode and its key prompts are in the game's code: it puts both in
/// before truekeys starts. Two places it changes, against the stock bytes: the start of the
/// function that binds an action's keys, and of the one that gives a button's icon.
unsafe fn host_keyboard_mode(base: usize) -> (bool, bool) {
    const BIND_ACTION: (usize, [u8; 8]) = (0x001D_67C0, [0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54]);
    const BUTTON_ICON: (usize, [u8; 8]) = (0x01B4_E7C0, [0x41, 0x89, 0xC9, 0xB8, 0xFF, 0xFF, 0xFF, 0xFF]);
    let changed = |(at, stock): (usize, [u8; 8])| ((base + at) as *const [u8; 8]).read_unaligned() != stock;
    (changed(BIND_ACTION), changed(BUTTON_ICON))
}

/// Starts the controls (once; from the glyph hooks, on a game thread).
pub(crate) fn start_controls() {
    if truekeys_controls::runtime::start() {
        log::line(format_args!("controls: started (their log: truekeys-run<N>.log)"));
    }
}

#[cfg(all(not(test), not(feature = "embedded")))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    log::line(format_args!("PANIC: {info}"));
    loop {
        core::hint::spin_loop();
    }
}

/// Select ordinary diagnostic logging from the native configuration before startup.
/// This leaves controls, explicit F8/F11 diagnostics and the optional timing observer unchanged.
#[cfg(feature = "embedded")]
pub fn configure_logging(text: &str) -> bool {
    let enabled = config::Config::parse(text).0.logging;
    log::set_enabled(enabled);
    enabled
}

/// Start the pinned keyboard backend inside Vodka, without a stand-in DLL.
/// # Safety
/// The supported image has bound imports; no title thread has started.
#[cfg(feature = "embedded")]
pub unsafe fn start_embedded(image_base: usize, imports: [u32; 2], directory: &[u16]) -> bool {
    truekeys_host::sys::set_embedded_dir(directory);
    unsafe { core::ptr::write_volatile(&raw mut TRUEKEYS_IMPORT_DIR, imports); }
    truekeys_start(image_base);
    truekeys_host::win::report() && glyphs::installed()
}

/// Permit a verified, ABI-compatible embedded-host replacement of the UI lock.
///
/// # Safety
/// The host must have verified the original supported lock and installed these
/// exact twelve bytes at title+0x4b40 before any title thread starts.
#[cfg(feature = "embedded")]
pub unsafe fn approve_ui_lock_entry(entry: [u8; 12]) {
    unsafe { truekeys_controls::approve_ui_lock_entry(entry); }
}
