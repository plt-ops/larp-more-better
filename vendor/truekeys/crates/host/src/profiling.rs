//! Optional embedded-host timing observer. Disabled spans never read the clock.
use core::sync::atomic::{AtomicUsize, Ordering};

pub type Observer = fn(&'static str, u64, u64);
static OBSERVER: AtomicUsize = AtomicUsize::new(0);

/// Install before game threads start, or clear when ending a capture.
/// The callback must be bounded and must not perform file I/O.
pub fn set_observer(observer: Option<Observer>) {
    OBSERVER.store(observer.map_or(0, |f| f as usize), Ordering::Release);
}

pub fn clock_us() -> u64 {
    crate::sys::now_us()
}

pub struct Span {
    observer: Option<Observer>,
    name: &'static str,
    start: u64,
}
impl Span {
    #[inline]
    pub fn new(name: &'static str) -> Self {
        let at = OBSERVER.load(Ordering::Acquire);
        let observer = if at == 0 {
            None
        } else {
            // SAFETY: only set_observer writes this slot, from a function pointer of this type.
            Some(unsafe { core::mem::transmute::<usize, Observer>(at) })
        };
        Self {
            observer,
            name,
            start: if observer.is_some() { clock_us() } else { 0 },
        }
    }
}
impl Drop for Span {
    #[inline]
    fn drop(&mut self) {
        if let Some(observer) = self.observer {
            observer(self.name, self.start, clock_us());
        }
    }
}
