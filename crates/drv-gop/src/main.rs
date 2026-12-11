#![no_std]
#![no_main]
#![deny(clippy::all)]

use core::panic::PanicInfo;

use g_0s_abi::{crc32c, CapId, CapRights, IpcMsg, SyscallBackend};
use g_0s_bus::{
    boot_page_ref, mapped_slice_ro, mapped_u32_slice_ro, opcode, FramebufferTarget, GopLinearFb,
    HwSyscall,
};

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start(bp_va: u64) -> ! {
    let _meta = core::hint::black_box(&drv_gop::G_0S_COMPONENT_META);
    let bp = boot_page_ref(bp_va);
    let sys = HwSyscall;
    let space = CapId(bp.cap_self_space);
    let ep_main = CapId(bp.cap_ep_main);
    let rw = CapRights::READ.union(CapRights::WRITE);

    let has_hw_fb = if bp.cap_mem0 != 0 && bp.fb_stride > 0 && bp.fb_height > 0 {
        sys.sys_mem_map(space, CapId(bp.cap_mem0), bp.fb_va, rw).is_ok()
    } else {
        false
    };
    let has_shared = if bp.cap_mem1 != 0 && bp.shared_fb_len > 0 {
        sys.sys_mem_map(space, CapId(bp.cap_mem1), bp.shared_fb_va, rw).is_ok()
    } else {
        false
    };

    let fb_bytes = ((bp.fb_stride as u64) * (bp.fb_height as u64) * 4).min(8 * 1024 * 1024);
    let mut hw_fb = GopLinearFb::new(bp.fb_va, bp.fb_width, bp.fb_height, bp.fb_stride, fb_bytes);

    let mut pending_reply: Option<IpcMsg> = None;
    loop {
        let Ok(req) = sys.sys_ipc_reply_recv(ep_main, pending_reply.take()) else {
            let _ = sys.sys_yield();
            continue;
        };
        let rep = match req.regs[0] {
            opcode::PING => g_0s_bus::ipc_regs([0x504F_4E47, _meta.abi_schema_hash, 0, 0, 0, 0]),
            opcode::GOP_PRESENT => {
                let w = (req.regs[1] as u32).min(640);
                let h = (req.regs[2] as u32).min(480);
                let count = (w as usize).saturating_mul(h as usize);
                let max_px = (bp.shared_fb_len / 4) as usize;
                let n = count.min(max_px);
                if !has_shared || n == 0 {
                    g_0s_bus::ipc_regs([0, 0, 0, 0, 0, 0])
                } else {
                    let src = mapped_u32_slice_ro(bp.shared_fb_va, n);
                    let bytes = mapped_slice_ro(bp.shared_fb_va, n * 4);
                    let crc = crc32c(bytes);
                    let mut non_zero = 0u64;
                    let mut y = 0u32;
                    while y < h {
                        let mut x = 0u32;
                        while x < w {
                            let px = src[(y as usize) * (w as usize) + (x as usize)];
                            if px != 0 {
                                non_zero += 1;
                            }
                            if has_hw_fb {
                                // `sbm-gfx` stores 0x00RRGGBB; GOP BGRX (fmt==1) matches LE 0x00RRGGBB.
                                let out_px = if bp.fb_fmt == 0 {
                                    ((px & 0xFF) << 16) | (px & 0xFF00) | ((px >> 16) & 0xFF)
                                } else {
                                    px
                                };
                                hw_fb.put_pixel(x, y, out_px);
                            }
                            x += 1;
                        }
                        y += 1;
                    }
                    g_0s_bus::ipc_regs([1, crc as u64, non_zero, if has_hw_fb { 1 } else { 0 }, 0, 0])
                }
            }
            _ => g_0s_bus::ipc_regs([0, 0, 0, 0, 0, 0]),
        };
        pending_reply = Some(rep);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
