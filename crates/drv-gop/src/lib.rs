#![no_std]
#![deny(clippy::all)]

use g_0s_abi::{CapRights, RingView};
use g_0s_bus::{FramebufferTarget, GopCmd};

g_0s_abi::declare_component_meta!(CapRights::MMIO.bits() | CapRights::RECV.bits(), 64);

/// Isolated userspace GOP framebuffer driver consuming `GopCmd`s from an SPSC ring.
pub struct GopDriver<F: FramebufferTarget> {
    fb: F,
    pub frames_presented: u64,
    pub commands_applied: u64,
}

impl<F: FramebufferTarget> GopDriver<F> {
    pub fn new(fb: F) -> Self {
        Self {
            fb,
            frames_presented: 0,
            commands_applied: 0,
        }
    }

    pub fn apply_cmd(&mut self, cmd: GopCmd) -> bool {
        match cmd.kind {
            GopCmd::CLEAR => {
                let w = self.fb.width();
                let h = self.fb.height();
                self.fb.fill_rect(0, 0, w, h, cmd.color);
                self.commands_applied += 1;
                true
            }
            GopCmd::FILL_RECT => {
                self.fb.fill_rect(cmd.x, cmd.y, cmd.w, cmd.h, cmd.color);
                self.commands_applied += 1;
                true
            }
            GopCmd::PRESENT => {
                self.frames_presented += 1;
                self.commands_applied += 1;
                true
            }
            _ => false,
        }
    }

    pub fn drain_ring(&mut self, ring: &mut RingView<'_>, max_cmds: usize) -> usize {
        let mut count = 0usize;
        let mut buf = [0u8; 24];
        while count < max_cmds {
            let Some((len, _)) = ring.pop(&mut buf) else {
                break;
            };
            if len >= 24 {
                if let Some(cmd) = GopCmd::from_bytes(&buf) {
                    let _ = self.apply_cmd(cmd);
                    count += 1;
                }
            }
        }
        count
    }

    pub fn target(&self) -> &F {
        &self.fb
    }
}
