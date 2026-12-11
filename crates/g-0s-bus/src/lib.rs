#![no_std]
#![deny(clippy::all)]

#[cfg(feature = "bump-alloc")]
pub mod alloc_bump;
pub mod boot_page;
pub mod sys;

#[cfg(feature = "bump-alloc")]
pub use alloc_bump::BumpAlloc;
pub use boot_page::{
    boot_page_mut, boot_page_ref, mapped_slice_mut, mapped_slice_ro, mapped_u32_slice_mut,
    mapped_u32_slice_ro, write_boot_page, DmaBuffer, GopLinearFb, MmioRegion, UserBootPage,
    SHARED_FB_MAX_H, SHARED_FB_MAX_W, SHARED_FB_PAGES, USER_BOOT_MAGIC, USER_BOOT_PAGE_VA,
    USER_BUNDLE_VA, USER_DMA_VA, USER_FB_VA, USER_MMIO_VA, USER_SHARED_FB_VA, USER_STACK_BASE,
    USER_STACK_PAGES, USER_STACK_TOP,
};
pub use sys::{ipc_regs, probe_read_u64, trigger_unmapped_fault, HwSyscall};

/// Hardware MMIO register bus abstraction (real BAR/MMIO on bare metal, `MockMmio` at Tier 1).
pub trait MmioBus {
    fn read32(&self, offset: usize) -> u32;
    fn write32(&mut self, offset: usize, val: u32);
    fn read64(&self, offset: usize) -> u64 {
        let lo = self.read32(offset) as u64;
        let hi = self.read32(offset + 4) as u64;
        lo | (hi << 32)
    }
    fn write64(&mut self, offset: usize, val: u64) {
        self.write32(offset, val as u32);
        self.write32(offset + 4, (val >> 32) as u32);
    }
}

/// DMA-capable physical memory pool abstraction (`sys_mem_dma_addr` on bare metal, mock buffer at Tier 1).
pub trait DmaPool {
    fn alloc_page(&mut self) -> Option<u64>;
    fn read_bytes(&self, dma_addr: u64, dst: &mut [u8]) -> bool;
    fn write_bytes(&mut self, dma_addr: u64, src: &[u8]) -> bool;
}

/// Framebuffer pixel target abstraction (`drv-gop` MMIO on bare metal, `MockGop` at Tier 1/2).
pub trait FramebufferTarget {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    fn put_pixel(&mut self, x: u32, y: u32, rgbx: u32);
    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, rgbx: u32) {
        let max_x = x.saturating_add(w).min(self.width());
        let max_y = y.saturating_add(h).min(self.height());
        let mut py = y;
        while py < max_y {
            let mut px = x;
            while px < max_x {
                self.put_pixel(px, py, rgbx);
                px += 1;
            }
            py += 1;
        }
    }
}

/// IPC operation codes shared by g-0s userspace services.
pub mod opcode {
    pub const PING: u64 = 0x0001;
    pub const HEARTBEAT: u64 = 0x0002;
    pub const FAULT_REPORT: u64 = 0x0003;
    pub const BLK_INFO: u64 = 0x0100;
    pub const BLK_READ: u64 = 0x0101;
    pub const BLK_WRITE: u64 = 0x0102;
    pub const BLK_FLUSH_LOG: u64 = 0x0103;
    pub const BLK_INJECT_CRASH: u64 = 0x010F;
    pub const GOP_PRESENT: u64 = 0x0200;
    pub const UI_RENDER_FRAME: u64 = 0x0201;
    pub const USB_ENUM_PORT: u64 = 0x0300;
    pub const HID_POLL: u64 = 0x0400;
}

/// Compact draw command pushed over `drv-gop`'s shared-memory SPSC ring (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GopCmd {
    pub kind: u32, // 1 = Clear, 2 = FillRect, 3 = Present
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub color: u32,
}

impl GopCmd {
    pub const CLEAR: u32 = 1;
    pub const FILL_RECT: u32 = 2;
    pub const PRESENT: u32 = 3;

    pub fn to_bytes(self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[0..4].copy_from_slice(&self.kind.to_le_bytes());
        b[4..8].copy_from_slice(&self.x.to_le_bytes());
        b[8..12].copy_from_slice(&self.y.to_le_bytes());
        b[12..16].copy_from_slice(&self.w.to_le_bytes());
        b[16..20].copy_from_slice(&self.h.to_le_bytes());
        b[20..24].copy_from_slice(&self.color.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 24 {
            return None;
        }
        Some(Self {
            kind: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            x: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            y: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            w: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            h: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            color: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        })
    }
}

/// Compact input event pushed by `drv-hid` over shared-memory SPSC ring (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputEvent {
    pub kind: u16, // 1 = KeyDown, 2 = KeyUp, 3 = PointerDelta, 4 = PointerBtn
    pub code: u16, // HID usage or Linux/VirtIO keycode
    pub value: i32,
    pub modifiers: u32,
    pub timestamp_us: u32,
}

impl InputEvent {
    pub const KEY_DOWN: u16 = 1;
    pub const KEY_UP: u16 = 2;
    pub const POINTER_DELTA: u16 = 3;
    pub const POINTER_BTN: u16 = 4;

    pub const KEY_UP_ARROW: u16 = 0x52;
    pub const KEY_DOWN_ARROW: u16 = 0x51;
    pub const KEY_ENTER: u16 = 0x28;
    pub const KEY_ESC: u16 = 0x29;
    pub const KEY_TAB: u16 = 0x2B;

    pub fn to_bytes(self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[0..2].copy_from_slice(&self.kind.to_le_bytes());
        b[2..4].copy_from_slice(&self.code.to_le_bytes());
        b[4..8].copy_from_slice(&self.value.to_le_bytes());
        b[8..12].copy_from_slice(&self.modifiers.to_le_bytes());
        b[12..16].copy_from_slice(&self.timestamp_us.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 16 {
            return None;
        }
        Some(Self {
            kind: u16::from_le_bytes([b[0], b[1]]),
            code: u16::from_le_bytes([b[2], b[3]]),
            value: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            modifiers: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            timestamp_us: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskSummary {
    pub sector_size: u32,
    pub sector_count: u64,
    pub kind: u8, // 1 = VirtioBlk, 2 = Nvme
    pub healthy: bool,
}
