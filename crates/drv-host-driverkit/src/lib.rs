#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod iokit;
pub mod macho;

use g_0s_abi::CapRights;

g_0s_abi::declare_component_meta!(
    CapRights::SEND.bits() | CapRights::RECV.bits() | CapRights::CTRL.bits(),
    128
);

pub use iokit::{
    CompartmentFaultReport, DmaDirection, DmaSegment, DriverKitError, DriverKitHost,
    ExternalMethodArgs, ExternalMethodDispatch, IOBufferMemoryDescriptor, IOUserClient,
    DK_IPC_EXTERNAL_METHOD, DRIVERKIT_PAGE_SIZE, MAX_DMA_BUFFERS, MAX_DMA_SEGMENTS,
    MAX_SCALAR_INPUTS, MAX_USER_CLIENTS,
};
pub use macho::{
    is_approved_entitlement, is_approved_symbol, verify_entitlements,
    verify_entitlements_and_symbols, verify_symbols, MachoCpuType, MachoError, MachoHeader,
    MachoImage, MachoSegment64, MachoSymtab, SymbolReport, CPU_TYPE_ARM64, CPU_TYPE_X86_64,
    LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverKitLoadError {
    Macho(MachoError),
}

impl From<MachoError> for DriverKitLoadError {
    fn from(e: MachoError) -> Self {
        Self::Macho(e)
    }
}

/// Validates a Mach-O 64 DriverKit image (W^X segments, symtab imports, entitlements, and symbols).
pub fn validate_driverkit_image(
    macho_bytes: &[u8],
    entitlements: &[&[u8]],
    extra_symbols: &[&[u8]],
) -> Result<(MachoImage, SymbolReport), DriverKitLoadError> {
    let image = MachoImage::parse(macho_bytes)?;
    let symtab_count = image.verify_symtab_imports(macho_bytes)?;
    let mut report = verify_entitlements_and_symbols(entitlements, extra_symbols)?;
    report.symbol_count = report.symbol_count.saturating_add(symtab_count);
    Ok((image, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_complete_driverkit_image_and_rejects_unapproved_entitlement() {
        let mut raw = [0u8; 0x1000];
        let hdr_sz = 32usize;
        let seg_sz = 72usize;
        raw[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        raw[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
        raw[12..16].copy_from_slice(&2u32.to_le_bytes());
        raw[16..20].copy_from_slice(&1u32.to_le_bytes());
        raw[20..24].copy_from_slice(&(seg_sz as u32).to_le_bytes());
        raw[hdr_sz..hdr_sz + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        raw[hdr_sz + 4..hdr_sz + 8].copy_from_slice(&(seg_sz as u32).to_le_bytes());
        raw[hdr_sz + 8..hdr_sz + 14].copy_from_slice(b"__TEXT");
        raw[hdr_sz + 24..hdr_sz + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        raw[hdr_sz + 32..hdr_sz + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        raw[hdr_sz + 40..hdr_sz + 48].copy_from_slice(&0x0200u64.to_le_bytes());
        raw[hdr_sz + 48..hdr_sz + 56].copy_from_slice(&0x0200u64.to_le_bytes());
        let rx = VM_PROT_READ | VM_PROT_EXECUTE;
        raw[hdr_sz + 56..hdr_sz + 60].copy_from_slice(&rx.to_le_bytes());
        raw[hdr_sz + 60..hdr_sz + 64].copy_from_slice(&rx.to_le_bytes());

        let (img, rep) = validate_driverkit_image(
            &raw,
            &[b"com.apple.developer.driverkit"],
            &[b"IOService::Start", b"IOUserClient::ExternalMethod"],
        )
        .expect("validate image");
        assert_eq!(img.header.cpu_type, MachoCpuType::Arm64);
        assert_eq!(rep.entitlement_count, 1);
        assert_eq!(rep.symbol_count, 2);

        assert_eq!(
            validate_driverkit_image(
                &raw,
                &[b"com.apple.developer.driverkit"],
                &[b"task_for_pid"],
            ),
            Err(DriverKitLoadError::Macho(MachoError::UnapprovedSymbol))
        );
    }
}
