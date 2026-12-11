#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapRights, RingView};
use g_0s_bus::InputEvent;

g_0s_abi::declare_component_meta!(CapRights::SEND.bits() | CapRights::RECV.bits(), 16);

/// USB HID boot-protocol keyboard/mouse + VirtIO-input decoder emitting `InputEvent`s to SPSC ring.
pub struct HidDriver {
    prev_keys: [u8; 6],
    pub events_emitted: u64,
}

impl HidDriver {
    pub const fn new() -> Self {
        Self {
            prev_keys: [0u8; 6],
            events_emitted: 0,
        }
    }

    /// Decodes a standard 8-byte USB HID boot keyboard report and pushes key-down/up diffs to `ring`.
    pub fn process_boot_kbd_report(
        &mut self,
        report: &[u8; 8],
        timestamp_us: u32,
        ring: &mut RingView<'_>,
    ) -> usize {
        let mods = report[0] as u32;
        let curr = [
            report[2], report[3], report[4], report[5], report[6], report[7],
        ];
        let mut emitted = 0usize;

        // Key-down events for newly pressed keys.
        let mut i = 0;
        while i < 6 {
            let k = curr[i];
            if k != 0 && !Self::contains_key(&self.prev_keys, k) {
                let ev = InputEvent {
                    kind: InputEvent::KEY_DOWN,
                    code: k as u16,
                    value: 1,
                    modifiers: mods,
                    timestamp_us,
                };
                if ring.push(&ev.to_bytes()).is_ok() {
                    emitted += 1;
                    self.events_emitted += 1;
                }
            }
            i += 1;
        }

        // Key-up events for released keys.
        let mut j = 0;
        while j < 6 {
            let k = self.prev_keys[j];
            if k != 0 && !Self::contains_key(&curr, k) {
                let ev = InputEvent {
                    kind: InputEvent::KEY_UP,
                    code: k as u16,
                    value: 0,
                    modifiers: mods,
                    timestamp_us,
                };
                if ring.push(&ev.to_bytes()).is_ok() {
                    emitted += 1;
                    self.events_emitted += 1;
                }
            }
            j += 1;
        }

        self.prev_keys = curr;
        emitted
    }

    /// Translates a VirtIO-input event (ev_type=EV_KEY=1, linux keycode) into unified HID `InputEvent`.
    pub fn process_virtio_input(
        &mut self,
        ev_type: u16,
        linux_code: u16,
        value: i32,
        timestamp_us: u32,
        ring: &mut RingView<'_>,
    ) -> bool {
        if ev_type != 1 {
            return false;
        }
        let hid_code = match linux_code {
            103 => InputEvent::KEY_UP_ARROW,
            108 => InputEvent::KEY_DOWN_ARROW,
            28 => InputEvent::KEY_ENTER,
            1 => InputEvent::KEY_ESC,
            15 => InputEvent::KEY_TAB,
            other => other,
        };
        let ev = InputEvent {
            kind: if value != 0 {
                InputEvent::KEY_DOWN
            } else {
                InputEvent::KEY_UP
            },
            code: hid_code,
            value,
            modifiers: 0,
            timestamp_us,
        };
        if ring.push(&ev.to_bytes()).is_ok() {
            self.events_emitted += 1;
            true
        } else {
            false
        }
    }

    fn contains_key(arr: &[u8; 6], key: u8) -> bool {
        let mut i = 0;
        while i < 6 {
            if arr[i] == key {
                return true;
            }
            i += 1;
        }
        false
    }
}

impl Default for HidDriver {
    fn default() -> Self {
        Self::new()
    }
}
