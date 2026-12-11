#![no_std]
#![no_main]
#![deny(clippy::all)]

use core::panic::PanicInfo;
use g_0s_init::Supervisor;

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start() -> ! {
    let _sup = Supervisor::new();
    loop {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
