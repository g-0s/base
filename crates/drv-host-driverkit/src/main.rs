#![no_std]
#![no_main]
#![deny(clippy::all)]

use core::panic::PanicInfo;

#[no_mangle]
#[link_section = ".text.boot"]
pub extern "C" fn _start() -> ! {
    let _meta = &drv_host_driverkit::G_0S_COMPONENT_META;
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
