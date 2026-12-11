#![no_std]
#![deny(clippy::all)]

use g_0s_abi::CapRights;

g_0s_abi::declare_component_meta!(CapRights::SEND.bits() | CapRights::RECV.bits(), 32);

pub const USB_CLASS_HID: u8 = 0x03;
pub const USB_SUBCLASS_BOOT: u8 = 0x01;
pub const USB_PROTO_KEYBOARD: u8 = 0x01;
pub const USB_PROTO_MOUSE: u8 = 0x02;

pub const MAX_USB_DEVICES: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbDeviceRoute {
    Unclaimed,
    HidKeyboard,
    HidMouse,
    MassStorage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbDeviceRecord {
    pub active: bool,
    pub port: u8,
    pub slot_id: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub class_code: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub route: UsbDeviceRoute,
}

impl UsbDeviceRecord {
    pub const fn empty() -> Self {
        Self {
            active: false,
            port: 0,
            slot_id: 0,
            vendor_id: 0,
            product_id: 0,
            class_code: 0,
            subclass: 0,
            protocol: 0,
            route: UsbDeviceRoute::Unclaimed,
        }
    }
}

/// Pure zero-unsafe USB enumeration and class routing service.
pub struct UsbCoreService {
    pub devices: [UsbDeviceRecord; MAX_USB_DEVICES],
    next_slot: u8,
}

impl UsbCoreService {
    pub const fn new() -> Self {
        Self {
            devices: [UsbDeviceRecord::empty(); MAX_USB_DEVICES],
            next_slot: 1,
        }
    }

    /// Parses a standard 18-byte USB Device Descriptor + interface triple and registers the device.
    pub fn enumerate_device(
        &mut self,
        port: u8,
        dev_desc: &[u8],
        iface_class: u8,
        iface_sub: u8,
        iface_proto: u8,
    ) -> Option<UsbDeviceRecord> {
        if dev_desc.len() < 18 || dev_desc[0] < 18 || dev_desc[1] != 0x01 {
            return None;
        }
        let vid = u16::from_le_bytes([dev_desc[8], dev_desc[9]]);
        let pid = u16::from_le_bytes([dev_desc[10], dev_desc[11]]);
        let route = match (iface_class, iface_sub, iface_proto) {
            (USB_CLASS_HID, USB_SUBCLASS_BOOT, USB_PROTO_KEYBOARD) => UsbDeviceRoute::HidKeyboard,
            (USB_CLASS_HID, USB_SUBCLASS_BOOT, USB_PROTO_MOUSE) => UsbDeviceRoute::HidMouse,
            (0x08, _, _) => UsbDeviceRoute::MassStorage,
            _ => UsbDeviceRoute::Unclaimed,
        };
        let mut i = 0;
        while i < MAX_USB_DEVICES {
            if !self.devices[i].active {
                let slot_id = self.next_slot;
                self.next_slot = self.next_slot.wrapping_add(1).max(1);
                let rec = UsbDeviceRecord {
                    active: true,
                    port,
                    slot_id,
                    vendor_id: vid,
                    product_id: pid,
                    class_code: iface_class,
                    subclass: iface_sub,
                    protocol: iface_proto,
                    route,
                };
                self.devices[i] = rec;
                return Some(rec);
            }
            i += 1;
        }
        None
    }

    pub fn hid_device_count(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < MAX_USB_DEVICES {
            if self.devices[i].active
                && matches!(
                    self.devices[i].route,
                    UsbDeviceRoute::HidKeyboard | UsbDeviceRoute::HidMouse
                )
            {
                n += 1;
            }
            i += 1;
        }
        n
    }
}

impl Default for UsbCoreService {
    fn default() -> Self {
        Self::new()
    }
}
