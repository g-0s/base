#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapRights, RingView};
use g_0s_bus::{DiskSummary, GopCmd, InputEvent};

g_0s_abi::declare_component_meta!(CapRights::SEND.bits() | CapRights::RECV.bits(), 64);

/// SBM theme color tokens matching `sbm-gfx` dark slate palette.
pub mod theme {
    pub const BG: u32 = 0x000F_172A;
    pub const SURFACE: u32 = 0x001E_293B;
    pub const ACCENT: u32 = 0x001D_4ED8;
    pub const ACCENT_ACTIVE: u32 = 0x003B_82F6;
    pub const OK: u32 = 0x0016_A34A;
    pub const WARN: u32 = 0x00D9_7706;
    pub const TEXT_MUTED: u32 = 0x0094_A3B8;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    None,
    BootSlotA,
    InspectStorage,
    RunDiagnostics,
    Reboot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiTab {
    BootMenu = 0,
    Storage = 1,
    Diagnostics = 2,
}

pub const MAX_DISKS: usize = 8;

/// Zero-unsafe, zero-alloc Smart Boot Menu recovery UI running on `g-0s-abi` SPSC rings.
pub struct SbmRecoveryUi {
    pub width: u32,
    pub height: u32,
    pub active_tab: UiTab,
    pub selected_index: usize,
    pub item_count: usize,
    pub disks: [Option<DiskSummary>; MAX_DISKS],
    pub disk_count: usize,
    pub frames_rendered: u64,
    pub last_action: RecoveryAction,
}

impl SbmRecoveryUi {
    pub const fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            active_tab: UiTab::BootMenu,
            selected_index: 0,
            item_count: 4,
            disks: [None; MAX_DISKS],
            disk_count: 0,
            frames_rendered: 0,
            last_action: RecoveryAction::None,
        }
    }

    pub fn register_disk(&mut self, disk: DiskSummary) -> bool {
        if self.disk_count >= MAX_DISKS {
            return false;
        }
        self.disks[self.disk_count] = Some(disk);
        self.disk_count += 1;
        true
    }

    /// Consumes input events from `drv-hid`'s SPSC ring and advances UI state.
    pub fn process_input_ring(
        &mut self,
        input_ring: &mut RingView<'_>,
        max_events: usize,
    ) -> RecoveryAction {
        let mut count = 0usize;
        let mut buf = [0u8; 16];
        let mut action = RecoveryAction::None;
        while count < max_events {
            let Some((len, _)) = input_ring.pop(&mut buf) else {
                break;
            };
            if len >= 16 {
                if let Some(ev) = InputEvent::from_bytes(&buf) {
                    if ev.kind == InputEvent::KEY_DOWN {
                        action = self.handle_key(ev.code);
                    }
                }
            }
            count += 1;
        }
        if action != RecoveryAction::None {
            self.last_action = action;
        }
        action
    }

    pub fn handle_key(&mut self, code: u16) -> RecoveryAction {
        match code {
            InputEvent::KEY_DOWN_ARROW => {
                self.selected_index = (self.selected_index + 1) % self.item_count.max(1);
                RecoveryAction::None
            }
            InputEvent::KEY_UP_ARROW => {
                self.selected_index = if self.selected_index == 0 {
                    self.item_count.saturating_sub(1)
                } else {
                    self.selected_index - 1
                };
                RecoveryAction::None
            }
            InputEvent::KEY_TAB => {
                self.active_tab = match self.active_tab {
                    UiTab::BootMenu => UiTab::Storage,
                    UiTab::Storage => UiTab::Diagnostics,
                    UiTab::Diagnostics => UiTab::BootMenu,
                };
                RecoveryAction::None
            }
            InputEvent::KEY_ENTER => match self.selected_index {
                0 => RecoveryAction::BootSlotA,
                1 => {
                    self.active_tab = UiTab::Storage;
                    RecoveryAction::InspectStorage
                }
                2 => {
                    self.active_tab = UiTab::Diagnostics;
                    RecoveryAction::RunDiagnostics
                }
                _ => RecoveryAction::Reboot,
            },
            _ => RecoveryAction::None,
        }
    }

    /// Emits a complete SBM recovery UI frame into `drv-gop`'s SPSC ring.
    pub fn render_frame(&mut self, gop_ring: &mut RingView<'_>) -> usize {
        let mut emitted = 0usize;
        let push = |ring: &mut RingView<'_>, cmd: GopCmd, emitted: &mut usize| {
            if ring.push(&cmd.to_bytes()).is_ok() {
                *emitted += 1;
            }
        };

        // 1. Background clear + SBM accent top header bar
        push(
            gop_ring,
            GopCmd {
                kind: GopCmd::CLEAR,
                x: 0,
                y: 0,
                w: self.width,
                h: self.height,
                color: theme::BG,
            },
            &mut emitted,
        );
        push(
            gop_ring,
            GopCmd {
                kind: GopCmd::FILL_RECT,
                x: 0,
                y: 0,
                w: self.width,
                h: 48,
                color: theme::ACCENT,
            },
            &mut emitted,
        );

        // 2. Active tab pill indicator
        let tab_x = 24 + (self.active_tab as u32) * 140;
        push(
            gop_ring,
            GopCmd {
                kind: GopCmd::FILL_RECT,
                x: tab_x,
                y: 8,
                w: 120,
                h: 32,
                color: theme::ACCENT_ACTIVE,
            },
            &mut emitted,
        );

        // 3. Menu cards / disk status cards
        let card_w = self.width.saturating_sub(96).min(640);
        let mut i = 0usize;
        while i < self.item_count {
            let y = 80 + (i as u32) * 64;
            let color = if i == self.selected_index {
                theme::ACCENT_ACTIVE
            } else {
                theme::SURFACE
            };
            push(
                gop_ring,
                GopCmd {
                    kind: GopCmd::FILL_RECT,
                    x: 48,
                    y,
                    w: card_w,
                    h: 48,
                    color,
                },
                &mut emitted,
            );
            i += 1;
        }

        // 4. Storage health indicator strip (one badge per discovered NVMe / VirtIO disk)
        let mut d = 0usize;
        while d < self.disk_count {
            if let Some(disk) = self.disks[d] {
                let badge_color = if disk.healthy { theme::OK } else { theme::WARN };
                let bx = 48 + (d as u32) * 84;
                let by = self.height.saturating_sub(48);
                push(
                    gop_ring,
                    GopCmd {
                        kind: GopCmd::FILL_RECT,
                        x: bx,
                        y: by,
                        w: 72,
                        h: 24,
                        color: badge_color,
                    },
                    &mut emitted,
                );
            }
            d += 1;
        }

        // 5. Present frame
        push(
            gop_ring,
            GopCmd {
                kind: GopCmd::PRESENT,
                x: 0,
                y: 0,
                w: 0,
                h: 0,
                color: 0,
            },
            &mut emitted,
        );
        self.frames_rendered += 1;
        emitted
    }
}
