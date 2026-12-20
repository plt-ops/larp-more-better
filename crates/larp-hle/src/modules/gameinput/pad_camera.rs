use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

use super::{LEFT_STICK, PADS, PadConnection, PadState, RIGHT_STICK};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Bind {
    Off,
    StickClicks,
    SteamGrip,
}

const UNREAD: u8 = u8::MAX;
static BIND: AtomicU8 = AtomicU8::new(UNREAD);

impl Bind {
    const ALL: [Self; 3] = [Self::Off, Self::StickClicks, Self::SteamGrip];

    fn from_choice(choice: u8) -> Option<Self> {
        Self::ALL.get(usize::from(choice)).copied()
    }

    fn choice(self) -> u8 {
        self as u8
    }

    fn from_text(text: &str) -> Self {
        match text.trim().to_ascii_lowercase().as_str() {
            "stick_clicks" | "1" => Self::StickClicks,
            "steam_grip" | "2" => Self::SteamGrip,
            _ => Self::Off,
        }
    }
}

pub(super) fn binding() -> Bind {
    if let Some(bind) = Bind::from_choice(BIND.load(Ordering::Relaxed)) {
        return bind;
    }
    let start = Bind::from_text(&std::env::var("LARP_PAD_FIRST_PERSON").unwrap_or_default());
    let _ = BIND.compare_exchange(UNREAD, start.choice(), Ordering::Relaxed, Ordering::Relaxed);
    Bind::from_choice(BIND.load(Ordering::Relaxed)).unwrap_or(start)
}

pub(super) fn set_binding(choice: u8) {
    if let Some(bind) = Bind::from_choice(choice) {
        BIND.store(bind.choice(), Ordering::Relaxed);
    }
}

#[derive(Default)]
struct Edge {
    connection: Option<PadConnection>,
    held: bool,
}

impl Edge {
    fn step(&mut self, connection: Option<PadConnection>, down: bool, in_play: bool) -> bool {
        let fire =
            connection.is_some() && self.connection == connection && !self.held && down && in_play;
        self.connection = connection;
        self.held = down;
        fire
    }
}

fn held(bind: Bind, pad: PadState, grips: u8) -> bool {
    match bind {
        Bind::Off => false,
        Bind::StickClicks => pad.buttons & (LEFT_STICK | RIGHT_STICK) == (LEFT_STICK | RIGHT_STICK),
        Bind::SteamGrip => grips & 1 != 0,
    }
}

/// `PadPressure` uses `L3 + R3` while either trigger is fully held (`>= 1.0`).
/// Keep `Bind::StickClicks` from colliding with that chord.
fn trigger_blocks(bind: Bind, pad: PadState) -> bool {
    bind == Bind::StickClicks && (pad.left_trigger >= 1.0 || pad.right_trigger >= 1.0)
}

/// VIEW and MENU are never changed. The independent bind fires once per press.
pub(super) fn poll(
    bind: Bind,
    connections: [Option<PadConnection>; PADS],
    pads: [Option<PadState>; PADS],
    grips: [u8; PADS],
    in_play: bool,
) -> bool {
    static EDGES: Mutex<[Edge; PADS]> = Mutex::new(
        [const {
            Edge {
                connection: None,
                held: false,
            }
        }; PADS],
    );
    let mut edges = super::lock(&EDGES);
    let mut toggled = false;
    for slot in 0..PADS {
        let (down, blocked_by_trigger) = pads[slot].map_or((false, false), |pad| {
            (held(bind, pad, grips[slot]), trigger_blocks(bind, pad))
        });
        toggled |= edges[slot].step(connections[slot], down, in_play && !blocked_by_trigger);
    }
    toggled
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::gameinput::{MENU, VIEW};

    #[test]
    fn view_and_pause_go_through_immediately_and_only_the_separate_bind_toggles() {
        let mut edge = Edge::default();
        let id = Some(PadConnection::XInput);
        assert!(!edge.step(id, false, true));
        let tap = PadState {
            buttons: VIEW | MENU,
            ..PadState::default()
        };
        assert!(!edge.step(id, held(Bind::StickClicks, tap, 0), true));
        assert_eq!(tap.buttons, VIEW | MENU);
        let both = PadState {
            buttons: LEFT_STICK | RIGHT_STICK,
            ..PadState::default()
        };
        let down = held(Bind::StickClicks, both, 0);
        assert!(!edge.step(id, down, false));
        assert!(!edge.step(id, down, true));
        assert!(!edge.step(id, false, true));
        assert!(edge.step(id, down, true));
        assert!(!edge.step(id, down, true));
        assert!(held(Bind::SteamGrip, PadState::default(), 1));
        assert!(!held(Bind::SteamGrip, PadState::default(), 2));
    }

    #[test]
    fn the_camera_bind_follows_the_menu_without_a_restart() {
        for (choice, bind) in [(2, Bind::SteamGrip), (1, Bind::StickClicks), (0, Bind::Off)] {
            set_binding(choice);
            assert!(binding() == bind);
        }
        set_binding(9);
        assert!(binding() == Bind::Off);
        assert!(Bind::from_text(" Steam_Grip ") == Bind::SteamGrip);
        assert!(Bind::from_text("2") == Bind::SteamGrip);
        assert!(Bind::from_text("") == Bind::Off);
        assert!(Bind::from_text("stick_clicks") == Bind::StickClicks);
        assert!(Bind::from_text("1") == Bind::StickClicks);
        for off in ["off", " OFF ", "0", "unknown"] {
            assert!(Bind::from_text(off) == Bind::Off, "{off}");
        }
    }

    #[test]
    fn stick_clicks_does_not_fire_while_trigger_is_fully_held() {
        let mut edge = Edge::default();
        let id = Some(PadConnection::XInput);
        let step = |edge: &mut Edge, bind: Bind, pad: PadState, grips: u8| {
            edge.step(id, held(bind, pad, grips), !trigger_blocks(bind, pad))
        };
        assert!(!step(&mut edge, Bind::StickClicks, PadState::default(), 0));

        // Left trigger fully held (PadPressure chord): must not fire, even if trigger releases first.
        let lt_chord = PadState {
            buttons: LEFT_STICK | RIGHT_STICK,
            left_trigger: 1.0,
            ..PadState::default()
        };
        assert!(!step(&mut edge, Bind::StickClicks, lt_chord, 0));
        let sticks_only = PadState {
            buttons: LEFT_STICK | RIGHT_STICK,
            ..PadState::default()
        };
        assert!(!step(&mut edge, Bind::StickClicks, sticks_only, 0));
        assert!(!step(&mut edge, Bind::StickClicks, PadState::default(), 0));

        // Right trigger fully held: must not fire either.
        let rt_chord = PadState {
            buttons: LEFT_STICK | RIGHT_STICK,
            right_trigger: 1.0,
            ..PadState::default()
        };
        assert!(!step(&mut edge, Bind::StickClicks, rt_chord, 0));
        assert!(!step(&mut edge, Bind::StickClicks, PadState::default(), 0));

        // Partial trigger (< 1.0) or clean stick click fires once.
        let partial_lt = PadState {
            buttons: LEFT_STICK | RIGHT_STICK,
            left_trigger: 0.5,
            ..PadState::default()
        };
        assert!(step(&mut edge, Bind::StickClicks, partial_lt, 0));
        assert!(!step(&mut edge, Bind::StickClicks, PadState::default(), 0));

        // SteamGrip is unaffected by triggers.
        let grip_with_lt = PadState {
            left_trigger: 1.0,
            ..PadState::default()
        };
        assert!(step(&mut edge, Bind::SteamGrip, grip_with_lt, 1));
    }
}
