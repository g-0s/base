use crate::{DmaPool, FramebufferTarget, MmioBus};
use core::sync::atomic::{fence, Ordering};

pub const USER_BOOT_PAGE_VA: u64 = 0x0080_0000;
pub const USER_STACK_BASE: u64 = 0x00A0_0000;
pub const USER_STACK_PAGES: usize = 16;
pub const USER_STACK_TOP: u64 = USER_STACK_BASE + (USER_STACK_PAGES as u64) * 4096;
pub const USER_MMIO_VA: u64 = 0x0100_0000;
pub const USER_DMA_VA: u64 = 0x0200_0000;
pub const USER_FB_VA: u64 = 0x0300_0000;
pub const USER_SHARED_FB_VA: u64 = 0x0380_0000;
pub const USER_BUNDLE_VA: u64 = 0x0400_0000;
pub const USER_BOOT_MAGIC: u64 = 0x4730_5342_4F4F_5431;
pub const SHARED_FB_MAX_W: u32 = 640;
pub const SHARED_FB_MAX_H: u32 = 480;
pub const SHARED_FB_PAGES: usize = 304;

/// Exact layout match to `g_0s_kernel::loader::UserBootPage` mapped RW at `USER_BOOT_PAGE_VA`.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct UserBootPage {
    pub magic: u64,
    pub role: u64,
    pub timer_freq_hz: u64,
    pub cap_self_thread: u32,
    pub cap_self_space: u32,
    pub cap_ep_main: u32,
    pub cap_ep_aux1: u32,
    pub cap_ep_aux2: u32,
    pub cap_ep_aux3: u32,
    pub cap_fault_ep: u32,
    pub cap_notify: u32,
    pub cap_mem0: u32,
    pub cap_mem1: u32,
    pub cap_mem2: u32,
    pub cap_mem3: u32,
    pub cap_mem4: u32,
    pub cap_mem5: u32,
    pub cap_mem6: u32,
    pub cap_mem7: u32,
    pub cap_extra0: u32,
    pub cap_extra1: u32,
    pub cap_extra2: u32,
    pub cap_extra3: u32,
    pub cap_code_rx: u32,
    pub _pad_cap: u32,
    pub mmio_va: u64,
    pub mmio_phys: u64,
    pub mmio_len: u64,
    pub dma_va: u64,
    pub dma_phys: u64,
    pub dma_len: u64,
    pub fb_va: u64,
    pub fb_phys: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride: u32,
    pub fb_fmt: u32,
    pub shared_fb_va: u64,
    pub shared_fb_len: u64,
    pub bundle_va: u64,
    pub bundle_len: u64,
    pub nvme_bar_found: u64,
    pub boot_id: u64,
    pub hhdm_probe_va: u64,
    pub report_oracles_mask: u64,
    pub report_ipc_ticks: u64,
    pub report_ipc_ns: u64,
    pub report_ipc_iters: u64,
    pub report_nvme_crc32c: u64,
    pub report_nvme_crc32c_respawn: u64,
    pub report_nvme_serial: [u8; 16],
    pub report_ui_fb_crc32c: u64,
    pub report_restart_us: u64,
    pub report_fault_pc: u64,
    pub report_fault_far: u64,
    pub report_probe_far: u64,
    pub report_boot_to_ui_us: u64,
    pub report_oracle_ticks: [u64; 6],
    pub report_oracle_ns: [u64; 6],
    pub report_nvme_magic_ok: u64,
    pub cap_guest_code_rw: u32,
    pub cap_guest_code_rx: u32,
    pub cap_guest_stack_rw: u32,
    pub _pad_guest: u32,
    pub report_linux_guest_ok: u64,
}

const _: () = assert!(core::mem::size_of::<UserBootPage>() == 4096);

impl UserBootPage {
    pub const fn zero() -> Self {
        Self {
            magic: USER_BOOT_MAGIC, role: 0, timer_freq_hz: 24_000_000,
            cap_self_thread: 0, cap_self_space: 0, cap_ep_main: 0, cap_ep_aux1: 0, cap_ep_aux2: 0,
            cap_ep_aux3: 0, cap_fault_ep: 0, cap_notify: 0, cap_mem0: 0, cap_mem1: 0, cap_mem2: 0,
            cap_mem3: 0, cap_mem4: 0, cap_mem5: 0, cap_mem6: 0, cap_mem7: 0, cap_extra0: 0,
            cap_extra1: 0, cap_extra2: 0, cap_extra3: 0, cap_code_rx: 0, _pad_cap: 0,
            mmio_va: 0, mmio_phys: 0, mmio_len: 0, dma_va: 0, dma_phys: 0, dma_len: 0,
            fb_va: 0, fb_phys: 0, fb_width: 0, fb_height: 0, fb_stride: 0, fb_fmt: 0,
            shared_fb_va: 0, shared_fb_len: 0, bundle_va: 0, bundle_len: 0, nvme_bar_found: 0,
            boot_id: 0, hhdm_probe_va: 0, report_oracles_mask: 0, report_ipc_ticks: 0,
            report_ipc_ns: 0, report_ipc_iters: 0, report_nvme_crc32c: 0, report_nvme_crc32c_respawn: 0,
            report_nvme_serial: [0u8; 16], report_ui_fb_crc32c: 0, report_restart_us: 0,
            report_fault_pc: 0, report_fault_far: 0, report_probe_far: 0, report_boot_to_ui_us: 0,
            report_oracle_ticks: [0u64; 6], report_oracle_ns: [0u64; 6], report_nvme_magic_ok: 0,
            cap_guest_code_rw: 0, cap_guest_code_rx: 0, cap_guest_stack_rw: 0, _pad_guest: 0,
            report_linux_guest_ok: 0,
        }
    }
}

pub fn boot_page_ref(va: u64) -> &'static UserBootPage {
    // SAFETY: Kernel maps a valid, 4 KiB-aligned `UserBootPage` at `va` (`USER_BOOT_PAGE_VA`).
    unsafe { &*(va as *const UserBootPage) }
}

pub fn boot_page_mut(va: u64) -> &'static mut UserBootPage {
    // SAFETY: Single-threaded EL0/Ring-3 access to the Space's RW `UserBootPage` mapped at `va`.
    unsafe { &mut *(va as *mut UserBootPage) }
}

pub fn write_boot_page(va: u64, bp: &UserBootPage) {
    // SAFETY: Caller mapped a 4 KiB RW target boot-page frame at `va` via `sys_mem_map`.
    unsafe { core::ptr::write_volatile(va as *mut UserBootPage, *bp) }
}

pub fn mapped_slice_ro(va: u64, len: usize) -> &'static [u8] {
    if va == 0 || len == 0 {
        return &[];
    }
    // SAFETY: Caller mapped `va..va+len` read-only via `sys_mem_map` in this address space.
    unsafe { core::slice::from_raw_parts(va as *const u8, len) }
}

pub fn mapped_slice_mut(va: u64, len: usize) -> &'static mut [u8] {
    if va == 0 || len == 0 {
        return &mut [];
    }
    // SAFETY: Caller mapped `va..va+len` read-write via `sys_mem_map` exclusively for this task.
    unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len) }
}

pub fn mapped_u32_slice_ro(va: u64, count: usize) -> &'static [u32] {
    if va == 0 || count == 0 {
        return &[];
    }
    // SAFETY: Caller mapped 4-byte-aligned `va..va+count*4` readable via `sys_mem_map`.
    unsafe { core::slice::from_raw_parts(va as *const u32, count) }
}

pub fn mapped_u32_slice_mut(va: u64, count: usize) -> &'static mut [u32] {
    if va == 0 || count == 0 {
        return &mut [];
    }
    // SAFETY: Caller mapped 4-byte-aligned `va..va+count*4` writable via `sys_mem_map`.
    unsafe { core::slice::from_raw_parts_mut(va as *mut u32, count) }
}

/// Safe volatile MMIO BAR window mapped via `CapRights::MMIO`.
pub struct MmioRegion {
    base: usize,
    len: usize,
}

impl MmioRegion {
    pub const fn new(base: u64, len: u64) -> Self {
        Self { base: base as usize, len: len as usize }
    }
}

impl MmioBus for MmioRegion {
    fn read32(&self, offset: usize) -> u32 {
        if offset.saturating_add(4) > self.len {
            return 0xFFFF_FFFF;
        }
        fence(Ordering::SeqCst);
        // SAFETY: `offset..offset+4` is bounds-checked inside the mapped Device-nGnRnE MMIO BAR.
        let v = unsafe { core::ptr::read_volatile((self.base + offset) as *const u32) };
        fence(Ordering::SeqCst);
        v
    }

    fn write32(&mut self, offset: usize, val: u32) {
        if offset.saturating_add(4) > self.len {
            return;
        }
        fence(Ordering::SeqCst);
        // SAFETY: `offset..offset+4` is bounds-checked inside the mapped Device-nGnRnE MMIO BAR.
        unsafe { core::ptr::write_volatile((self.base + offset) as *mut u32, val) };
        fence(Ordering::SeqCst);
    }
}

/// Safe DMA-capable contiguous buffer mapped via `CapRights::DMA`.
pub struct DmaBuffer {
    va: usize,
    pa: u64,
    len: usize,
    next_page: usize,
}

impl DmaBuffer {
    pub const fn new(va: u64, pa: u64, len: u64) -> Self {
        Self { va: va as usize, pa, len: len as usize, next_page: 0 }
    }

    pub const fn phys_base(&self) -> u64 {
        self.pa
    }

    pub fn zero_all(&mut self) {
        if self.va == 0 || self.len == 0 {
            return;
        }
        // SAFETY: `va..va+len` is mapped RW DMA pool owned by this driver Space.
        unsafe { core::ptr::write_bytes(self.va as *mut u8, 0, self.len) };
        fence(Ordering::SeqCst);
    }

    pub fn write_u32_at(&mut self, offset: usize, val: u32) {
        if offset.saturating_add(4) <= self.len {
            // SAFETY: Bounds-checked 4-byte volatile write inside mapped DMA pool.
            unsafe { core::ptr::write_volatile((self.va + offset) as *mut u32, val) };
            fence(Ordering::SeqCst);
        }
    }

    pub fn write_u64_at(&mut self, offset: usize, val: u64) {
        if offset.saturating_add(8) <= self.len {
            // SAFETY: Bounds-checked 8-byte volatile write inside mapped DMA pool.
            unsafe { core::ptr::write_volatile((self.va + offset) as *mut u64, val) };
            fence(Ordering::SeqCst);
        }
    }

    pub fn read_u32_at(&self, offset: usize) -> u32 {
        if offset.saturating_add(4) <= self.len {
            fence(Ordering::SeqCst);
            // SAFETY: Bounds-checked 4-byte volatile read inside mapped DMA pool.
            unsafe { core::ptr::read_volatile((self.va + offset) as *const u32) }
        } else {
            0
        }
    }

    pub fn read_slice_at(&self, offset: usize, dst: &mut [u8]) -> bool {
        if offset.saturating_add(dst.len()) > self.len {
            return false;
        }
        fence(Ordering::SeqCst);
        let mut i = 0usize;
        while i < dst.len() {
            // SAFETY: Bounds-checked volatile byte read from DMA memory written by hardware.
            dst[i] = unsafe { core::ptr::read_volatile((self.va + offset + i) as *const u8) };
            i += 1;
        }
        true
    }
}

impl DmaPool for DmaBuffer {
    fn alloc_page(&mut self) -> Option<u64> {
        let off = self.next_page.checked_mul(4096)?;
        if off + 4096 > self.len {
            return None;
        }
        self.next_page += 1;
        Some(self.pa + off as u64)
    }

    fn read_bytes(&self, dma_addr: u64, dst: &mut [u8]) -> bool {
        let Some(off) = dma_addr.checked_sub(self.pa) else {
            return false;
        };
        self.read_slice_at(off as usize, dst)
    }

    fn write_bytes(&mut self, dma_addr: u64, src: &[u8]) -> bool {
        let Some(off) = dma_addr.checked_sub(self.pa) else {
            return false;
        };
        let off = off as usize;
        if off.saturating_add(src.len()) > self.len {
            return false;
        }
        let mut i = 0usize;
        while i < src.len() {
            // SAFETY: Bounds-checked volatile byte write into mapped DMA memory.
            unsafe { core::ptr::write_volatile((self.va + off + i) as *mut u8, src[i]) };
            i += 1;
        }
        fence(Ordering::SeqCst);
        true
    }
}

/// Safe volatile GOP linear framebuffer target mapped in `drv-gop`.
pub struct GopLinearFb {
    base: usize,
    width: u32,
    height: u32,
    stride: u32,
    max_pixels: usize,
}

impl GopLinearFb {
    pub const fn new(base: u64, width: u32, height: u32, stride: u32, byte_len: u64) -> Self {
        Self {
            base: base as usize,
            width,
            height,
            stride,
            max_pixels: (byte_len / 4) as usize,
        }
    }
}

impl FramebufferTarget for GopLinearFb {
    fn width(&self) -> u32 {
        self.width
    }
    fn height(&self) -> u32 {
        self.height
    }
    fn put_pixel(&mut self, x: u32, y: u32, rgbx: u32) {
        if self.base == 0 || x >= self.width || y >= self.height {
            return;
        }
        let idx = (y as usize) * (self.stride as usize) + (x as usize);
        if idx < self.max_pixels {
            // SAFETY: `idx` is bounds-checked within the mapped linear GOP framebuffer.
            unsafe { core::ptr::write_volatile((self.base as *mut u32).add(idx), rgbx) };
        }
    }
}
