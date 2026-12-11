#![no_std]
#![no_main]
#![deny(clippy::all)]

extern crate alloc;

use alloc::string::String;
use core::panic::PanicInfo;
use g_0s_abi::{crc32c, CapId, CapRights, IpcMsg, SyscallBackend};
use g_0s_bus::{
    boot_page_ref, mapped_slice_ro, mapped_u32_slice_mut, opcode, BumpAlloc, HwSyscall,
    SHARED_FB_MAX_H, SHARED_FB_MAX_W,
};
use sbm_gfx::{paint_menu, CardView, Framebuffer, MenuState};


#[global_allocator]
static ALLOC: BumpAlloc = BumpAlloc;

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start(bp_va: u64) -> ! {
    let _meta = core::hint::black_box(&ui_sbm::G_0S_COMPONENT_META);
    let bp = boot_page_ref(bp_va);
    let sys = HwSyscall;
    let space = CapId(bp.cap_self_space);
    let ep_main = CapId(bp.cap_ep_main);
    let ep_gop = CapId(bp.cap_ep_aux1);
    let rw = CapRights::READ.union(CapRights::WRITE);

    let mapped_shared = if bp.cap_mem0 != 0 && bp.shared_fb_len > 0 {
        sys.sys_mem_map(space, CapId(bp.cap_mem0), bp.shared_fb_va, rw).is_ok()
    } else {
        false
    };

    let mut pending_reply: Option<IpcMsg> = None;
    loop {
        let Ok(req) = sys.sys_ipc_reply_recv(ep_main, pending_reply.take()) else {
            let _ = sys.sys_yield();
            continue;
        };
        let rep = match req.regs[0] {
            opcode::PING => g_0s_bus::ipc_regs([0x504F_4E47, _meta.abi_schema_hash, 0, 0, 0, 0]),
            opcode::UI_RENDER_FRAME => {
                if !mapped_shared {
                    g_0s_bus::ipc_regs([0, 0, 0, 0, 0, 0])
                } else {
                    let w = bp.fb_width.clamp(320, SHARED_FB_MAX_W);
                    let h = bp.fb_height.clamp(240, SHARED_FB_MAX_H);
                    let mut fb = Framebuffer::new(w, h);
                    let cards = [
                        CardView {
                            title: String::from("g-0s Recovery"),
                            subtitle: String::from("Microkernel EL0"),
                            hint: String::from("Verified"),
                        },
                        CardView {
                            title: String::from("NVMe Storage"),
                            subtitle: String::from("PCIe BAR0 DMA"),
                            hint: String::from("Healthy"),
                        },
                        CardView {
                            title: String::from("Smart Boot Menu"),
                            subtitle: String::from("Atkinson TTF UI"),
                            hint: String::from("Ready"),
                        },
                    ];
                    let state = MenuState::new(0, true, Some(5_000));
                    paint_menu(&mut fb, &cards, &state);

                    let count = (w as usize)
                        .saturating_mul(h as usize)
                        .min((bp.shared_fb_len / 4) as usize)
                        .min(fb.px.len());
                    let dst = mapped_u32_slice_mut(bp.shared_fb_va, count);
                    dst.copy_from_slice(&fb.px[..count]);
                    let ui_crc = crc32c(mapped_slice_ro(bp.shared_fb_va, count * 4));

                    let gop_req =
                        g_0s_bus::ipc_regs([opcode::GOP_PRESENT, w as u64, h as u64, 0, 0, 0]);
                    match sys.sys_ipc_call(ep_gop, gop_req, 0) {
                        Ok(gop_rep) => g_0s_bus::ipc_regs([
                            gop_rep.regs[0],
                            gop_rep.regs[1],
                            ui_crc as u64,
                            gop_rep.regs[2],
                            w as u64,
                            h as u64,
                        ]),
                        Err(_) => g_0s_bus::ipc_regs([0, 0, ui_crc as u64, 0, w as u64, h as u64]),
                    }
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
