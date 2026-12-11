#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod dmar;
pub mod iort;
pub mod ivrs;
pub mod policy;

use g_0s_abi::CapRights;

pub use dmar::{
    DeviceScopeType, DmarDeviceScope, DmarTable, DrhdUnit, RmrrRegion, DRHD_FLAG_INCLUDE_PCI_ALL,
};
pub use iort::{
    IortIdMapping, IortTable, PciRootComplexNode, SmmuV3Node, StreamIdRoute,
    IORT_ID_SINGLE_MAPPING, IORT_NODE_PCI_ROOT_COMPLEX, IORT_NODE_SMMU_V3,
};
pub use ivrs::{IvhdBlock, IvhdDeviceRange, IvhdEntryKind, IvrsTable};
pub use policy::{
    build_iommu_map_reqs, AcsFlags, DmaBufferDesc, DomainPlan, GroupPolicy, IommuPolicyError,
    PciDeviceNode, IOMMU_PAGE_SIZE, MAX_IOMMU_MAP_REQS,
};

g_0s_abi::declare_component_meta!(CapRights::SEND.bits() | CapRights::RECV.bits(), 64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PciBdf {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

impl PciBdf {
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8) -> Self {
        Self {
            segment,
            bus,
            device,
            function,
        }
    }

    pub const fn from_requester_id(segment: u16, rid: u16) -> Self {
        Self::new(
            segment,
            (rid >> 8) as u8,
            ((rid >> 3) & 0x1F) as u8,
            (rid & 0x07) as u8,
        )
    }

    pub const fn requester_id(self) -> u16 {
        ((self.bus as u16) << 8)
            | (((self.device as u16) & 0x1F) << 3)
            | ((self.function as u16) & 0x07)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiParseError {
    TooShort,
    BadSignature,
    BadChecksum,
    BadLength,
    InvalidEntry,
    CapacityExceeded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiHeader {
    pub signature: [u8; 4],
    pub length: usize,
    pub revision: u8,
}

pub(crate) fn read_arr<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], AcpiParseError> {
    let end = off.checked_add(N).ok_or(AcpiParseError::TooShort)?;
    let s = buf.get(off..end).ok_or(AcpiParseError::TooShort)?;
    s.try_into().map_err(|_| AcpiParseError::TooShort)
}

pub(crate) fn read_u8(buf: &[u8], off: usize) -> Result<u8, AcpiParseError> {
    buf.get(off).copied().ok_or(AcpiParseError::TooShort)
}

pub(crate) fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, AcpiParseError> {
    Ok(u16::from_le_bytes(read_arr::<2>(buf, off)?))
}

pub(crate) fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, AcpiParseError> {
    Ok(u32::from_le_bytes(read_arr::<4>(buf, off)?))
}

pub(crate) fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, AcpiParseError> {
    Ok(u64::from_le_bytes(read_arr::<8>(buf, off)?))
}

/// Validates a standard 36-byte ACPI SDT header (signature, length bounds, and byte checksum).
pub fn validate_acpi_header(
    data: &[u8],
    expected_sig: [u8; 4],
) -> Result<AcpiHeader, AcpiParseError> {
    if data.len() < 36 {
        return Err(AcpiParseError::TooShort);
    }
    let signature = read_arr::<4>(data, 0)?;
    if signature != expected_sig {
        return Err(AcpiParseError::BadSignature);
    }
    let length = read_u32_le(data, 4)? as usize;
    let slice = (length >= 36)
        .then(|| data.get(..length))
        .flatten()
        .ok_or(AcpiParseError::BadLength)?;
    if slice.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) != 0 {
        return Err(AcpiParseError::BadChecksum);
    }
    Ok(AcpiHeader {
        signature,
        length,
        revision: read_u8(data, 8)?,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use super::*;

    fn finalize_acpi(buf: &mut [u8], sig: [u8; 4], rev: u8) {
        buf[0..4].copy_from_slice(&sig);
        let len = buf.len() as u32;
        buf[4..8].copy_from_slice(&len.to_le_bytes());
        buf[8] = rev;
        buf[9] = 0;
        let sum = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        buf[9] = 0u8.wrapping_sub(sum);
    }

    fn build_dmar_scope(scope_type: u8, enum_id: u8, start_bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
        let len = 6 + path.len() * 2;
        let mut out = vec![0u8; len];
        out[0] = scope_type;
        out[1] = len as u8;
        out[4] = enum_id;
        out[5] = start_bus;
        for (i, &(dev, func)) in path.iter().enumerate() {
            out[6 + i * 2] = dev;
            out[7 + i * 2] = func;
        }
        out
    }

    fn build_synthetic_dmar() -> Vec<u8> {
        let mut buf = vec![0u8; 48];
        buf[36] = 38; // HAW = 39-bit physical address space
        buf[37] = 0x01; // INTR_REMAP

        // DRHD #0: dedicated GPU IOMMU at 0xFED9_0000 with explicit endpoint 00:02.0 + bridge scope
        let scope_igpu = build_dmar_scope(1, 0, 0x00, &[(0x02, 0x00)]);
        let scope_bridge = build_dmar_scope(2, 0, 0x00, &[(0x1C, 0x00), (0x00, 0x00)]);
        let drhd0_len = 16 + scope_igpu.len() + scope_bridge.len();
        let mut drhd0 = vec![0u8; 16];
        drhd0[0..2].copy_from_slice(&0u16.to_le_bytes());
        drhd0[2..4].copy_from_slice(&(drhd0_len as u16).to_le_bytes());
        drhd0[4] = 0x00; // dedicated, not INCLUDE_PCI_ALL
        drhd0[6..8].copy_from_slice(&0u16.to_le_bytes()); // segment 0
        drhd0[8..16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        buf.extend_from_slice(&drhd0);
        buf.extend_from_slice(&scope_igpu);
        buf.extend_from_slice(&scope_bridge);

        // DRHD #1: INCLUDE_PCI_ALL IOMMU at 0xFED9_1000 on segment 0
        let mut drhd1 = vec![0u8; 16];
        drhd1[0..2].copy_from_slice(&0u16.to_le_bytes());
        drhd1[2..4].copy_from_slice(&16u16.to_le_bytes());
        drhd1[4] = DRHD_FLAG_INCLUDE_PCI_ALL;
        drhd1[6..8].copy_from_slice(&0u16.to_le_bytes());
        drhd1[8..16].copy_from_slice(&0xFED9_1000u64.to_le_bytes());
        buf.extend_from_slice(&drhd1);

        // RMRR #0: reserved BIOS USB memory region for 00:14.0
        let scope_xhci = build_dmar_scope(1, 0, 0x00, &[(0x14, 0x00)]);
        let rmrr_len = 24 + scope_xhci.len();
        let mut rmrr = vec![0u8; 24];
        rmrr[0..2].copy_from_slice(&1u16.to_le_bytes());
        rmrr[2..4].copy_from_slice(&(rmrr_len as u16).to_le_bytes());
        rmrr[6..8].copy_from_slice(&0u16.to_le_bytes());
        rmrr[8..16].copy_from_slice(&0x7B00_0000u64.to_le_bytes());
        rmrr[16..24].copy_from_slice(&0x7B01_FFFFu64.to_le_bytes());
        buf.extend_from_slice(&rmrr);
        buf.extend_from_slice(&scope_xhci);

        // ATSR (type 2, 8 bytes) to verify unknown/secondary remapping structures are safely skipped
        let mut atsr = vec![0u8; 8];
        atsr[0..2].copy_from_slice(&2u16.to_le_bytes());
        atsr[2..4].copy_from_slice(&8u16.to_le_bytes());
        buf.extend_from_slice(&atsr);

        finalize_acpi(&mut buf, *b"DMAR", 1);
        buf
    }

    fn build_synthetic_ivrs() -> Vec<u8> {
        let mut buf = vec![0u8; 48];
        buf[36..40].copy_from_slice(&0x0020_3001u32.to_le_bytes()); // IVinfo

        // IVHD type 0x11 (40-byte header) + device entries
        let mut entries = Vec::new();
        // Select 00:01.0 (rid 0x0008)
        entries.extend_from_slice(&[0x02, 0x08, 0x00, 0x00]);
        // StartOfRange 01:00.0 (0x0100) .. EndOfRange 01:00.7 (0x0107)
        entries.extend_from_slice(&[0x03, 0x00, 0x01, 0x01]);
        entries.extend_from_slice(&[0x04, 0x07, 0x01, 0x00]);
        // AliasSelect 02:00.0 (0x0200) -> alias 00:1c.0 (0x00e0)
        entries.extend_from_slice(&[0x42, 0x00, 0x02, 0x00, 0x00, 0xE0, 0x00, 0x00]);
        // SpecialDevice IOAPIC
        entries.extend_from_slice(&[0x48, 0x00, 0x00, 0x00, 0x01, 0xA0, 0x00, 0x01]);
        // ACPI HID entry (0xF0): 22 bytes + 4-byte UID = 26 bytes
        let mut hid = vec![0u8; 26];
        hid[0] = 0xF0;
        hid[21] = 4;
        entries.extend_from_slice(&hid);

        let block_len = 40 + entries.len();
        let mut ivhd = vec![0u8; 40];
        ivhd[0] = 0x11;
        ivhd[1] = 0x3E; // flags
        ivhd[2..4].copy_from_slice(&(block_len as u16).to_le_bytes());
        ivhd[4..6].copy_from_slice(&0x0002u16.to_le_bytes()); // IOMMU device ID 00:00.2
        ivhd[6..8].copy_from_slice(&0x0040u16.to_le_bytes()); // PCIe cap offset 0x40
        ivhd[8..16].copy_from_slice(&0xFED8_0000u64.to_le_bytes());
        ivhd[16..18].copy_from_slice(&0u16.to_le_bytes()); // segment 0
        ivhd[18..20].copy_from_slice(&0x0001u16.to_le_bytes());
        ivhd[24..32].copy_from_slice(&0x0024_6EF7_2225_4ADAu64.to_le_bytes()); // EFR
        buf.extend_from_slice(&ivhd);
        buf.extend_from_slice(&entries);

        // IVMD type 0x20 (32 bytes) skipped cleanly
        let mut ivmd = vec![0u8; 32];
        ivmd[0] = 0x20;
        ivmd[2..4].copy_from_slice(&32u16.to_le_bytes());
        buf.extend_from_slice(&ivmd);

        finalize_acpi(&mut buf, *b"IVRS", 2);
        buf
    }

    fn build_synthetic_iort() -> Vec<u8> {
        let mut buf = vec![0u8; 48];
        buf[36..40].copy_from_slice(&3u32.to_le_bytes()); // node_count = 3
        buf[40..44].copy_from_slice(&48u32.to_le_bytes()); // node_offset = 48

        // Node 0 at offset 48: SMMUv3 #0 (68 bytes)
        let smmu0_off = buf.len() as u32;
        let mut smmu0 = vec![0u8; 68];
        smmu0[0] = IORT_NODE_SMMU_V3;
        smmu0[1..3].copy_from_slice(&68u16.to_le_bytes());
        smmu0[3] = 3; // revision
        smmu0[4..8].copy_from_slice(&100u32.to_le_bytes()); // identifier
        smmu0[16..24].copy_from_slice(&0x0905_0000u64.to_le_bytes()); // MMIO base
        smmu0[24..28].copy_from_slice(&0x01u32.to_le_bytes()); // flags
        smmu0[40..44].copy_from_slice(&0u32.to_le_bytes()); // generic SMMUv3 model
        smmu0[44..48].copy_from_slice(&74u32.to_le_bytes()); // event_gsiv
        smmu0[48..52].copy_from_slice(&75u32.to_le_bytes()); // pri_gsiv
        smmu0[52..56].copy_from_slice(&76u32.to_le_bytes()); // gerr_gsiv
        smmu0[56..60].copy_from_slice(&77u32.to_le_bytes()); // sync_gsiv
        buf.extend_from_slice(&smmu0);

        // Node 1 at offset 116: SMMUv3 #1 (68 bytes)
        let smmu1_off = buf.len() as u32;
        let mut smmu1 = vec![0u8; 68];
        smmu1[0] = IORT_NODE_SMMU_V3;
        smmu1[1..3].copy_from_slice(&68u16.to_le_bytes());
        smmu1[4..8].copy_from_slice(&101u32.to_le_bytes());
        smmu1[16..24].copy_from_slice(&0x0906_0000u64.to_le_bytes());
        smmu1[44..48].copy_from_slice(&84u32.to_le_bytes());
        smmu1[48..52].copy_from_slice(&85u32.to_le_bytes());
        smmu1[52..56].copy_from_slice(&86u32.to_le_bytes());
        smmu1[56..60].copy_from_slice(&87u32.to_le_bytes());
        buf.extend_from_slice(&smmu1);

        // Node 2: PCIe Root Complex (36-byte header + 2 * 20-byte ID mappings = 76 bytes)
        let mut rc = vec![0u8; 36 + 40];
        let rc_len = rc.len() as u16;
        rc[0] = IORT_NODE_PCI_ROOT_COMPLEX;
        rc[1..3].copy_from_slice(&rc_len.to_le_bytes());
        rc[4..8].copy_from_slice(&200u32.to_le_bytes());
        rc[8..12].copy_from_slice(&2u32.to_le_bytes()); // num_id_mappings = 2
        rc[12..16].copy_from_slice(&36u32.to_le_bytes()); // id_array_offset = 36
        rc[16..24].copy_from_slice(&1u64.to_le_bytes()); // coherent
        rc[24..28].copy_from_slice(&1u32.to_le_bytes()); // ATS supported
        rc[28..32].copy_from_slice(&0u32.to_le_bytes()); // PCI segment 0

        // Mapping 0: RID 0x0100..=0x01FF (count = 0xFF) -> StreamID 0x1100..=0x11FF @ SMMUv3 #0
        rc[36..40].copy_from_slice(&0x0100u32.to_le_bytes());
        rc[40..44].copy_from_slice(&0x00FFu32.to_le_bytes());
        rc[44..48].copy_from_slice(&0x1100u32.to_le_bytes());
        rc[48..52].copy_from_slice(&smmu0_off.to_le_bytes());
        rc[52..56].copy_from_slice(&0u32.to_le_bytes());

        // Mapping 1: SINGLE_MAPPING RID 0x0200 -> StreamID 0x2222 @ SMMUv3 #1
        rc[56..60].copy_from_slice(&0x0200u32.to_le_bytes());
        rc[60..64].copy_from_slice(&0u32.to_le_bytes());
        rc[64..68].copy_from_slice(&0x2222u32.to_le_bytes());
        rc[68..72].copy_from_slice(&smmu1_off.to_le_bytes());
        rc[72..76].copy_from_slice(&IORT_ID_SINGLE_MAPPING.to_le_bytes());

        buf.extend_from_slice(&rc);
        finalize_acpi(&mut buf, *b"IORT", 4);
        buf
    }

    #[test]
    fn dmar_parses_drhd_scopes_and_rmrr() {
        let raw = build_synthetic_dmar();
        let dmar = DmarTable::parse(&raw).expect("valid DMAR table");
        assert_eq!(dmar.host_address_width, 38);
        assert_eq!(dmar.flags, 0x01);
        assert_eq!(dmar.drhd_units().len(), 2);
        assert_eq!(dmar.rmrr_regions().len(), 1);

        let d0 = &dmar.drhd_units()[0];
        assert!(!d0.include_pci_all());
        assert_eq!(d0.segment, 0);
        assert_eq!(d0.register_base, 0xFED9_0000);
        assert_eq!(d0.scopes().len(), 2);
        assert_eq!(d0.scopes()[0].scope_type, DeviceScopeType::PciEndpoint);
        assert_eq!(d0.scopes()[0].direct_bdf(0), Some(PciBdf::new(0, 0, 2, 0)));
        assert_eq!(d0.scopes()[1].scope_type, DeviceScopeType::PciSubHierarchy);
        assert_eq!(d0.scopes()[1].path_entries(), &[(0x1C, 0x00), (0x00, 0x00)]);

        let d1 = &dmar.drhd_units()[1];
        assert!(d1.include_pci_all());
        assert_eq!(d1.register_base, 0xFED9_1000);

        let r0 = &dmar.rmrr_regions()[0];
        assert_eq!(r0.base_address, 0x7B00_0000);
        assert_eq!(r0.limit_address, 0x7B01_FFFF);
        assert_eq!(
            r0.scopes()[0].direct_bdf(0),
            Some(PciBdf::new(0, 0, 0x14, 0))
        );

        // Explicit endpoint resolves to dedicated DRHD #0; other endpoints fall back to INCLUDE_PCI_ALL DRHD #1.
        assert_eq!(
            dmar.drhd_for_bdf(PciBdf::new(0, 0, 2, 0))
                .map(|u| u.register_base),
            Some(0xFED9_0000)
        );
        assert_eq!(
            dmar.drhd_for_bdf(PciBdf::new(0, 1, 0, 0))
                .map(|u| u.register_base),
            Some(0xFED9_1000)
        );
        assert_eq!(dmar.drhd_for_bdf(PciBdf::new(1, 0, 0, 0)), None);
    }

    #[test]
    fn ivrs_parses_ivhd_and_device_ranges() {
        let raw = build_synthetic_ivrs();
        let ivrs = IvrsTable::parse(&raw).expect("valid IVRS table");
        assert_eq!(ivrs.iv_info, 0x0020_3001);
        assert_eq!(ivrs.ivhd_blocks().len(), 1);

        let b0 = &ivrs.ivhd_blocks()[0];
        assert_eq!(b0.block_type, 0x11);
        assert_eq!(b0.iommu_base, 0xFED8_0000);
        assert_eq!(b0.capability_offset, 0x0040);
        assert_eq!(b0.device_id, 0x0002);
        assert_eq!(b0.entries().len(), 4);
        assert_eq!(b0.entries()[0].kind, IvhdEntryKind::Select);
        assert_eq!(b0.entries()[1].kind, IvhdEntryKind::Range);
        assert_eq!(b0.entries()[1].start_id, 0x0100);
        assert_eq!(b0.entries()[1].end_id, 0x0107);
        assert_eq!(b0.entries()[2].kind, IvhdEntryKind::AliasSelect);
        assert_eq!(b0.entries()[2].alias_id, 0x00E0);
        assert_eq!(b0.entries()[3].kind, IvhdEntryKind::SpecialDevice);

        assert!(ivrs.ivhd_for_bdf(PciBdf::new(0, 0, 1, 0)).is_some());
        assert!(ivrs.ivhd_for_bdf(PciBdf::new(0, 1, 0, 3)).is_some());
        assert!(ivrs.ivhd_for_bdf(PciBdf::new(0, 2, 0, 0)).is_some());
        assert!(ivrs.ivhd_for_bdf(PciBdf::new(0, 3, 0, 0)).is_none());
    }

    #[test]
    fn iort_parses_smmuv3_and_resolves_stream_ids() {
        let raw = build_synthetic_iort();
        let iort = IortTable::parse(&raw).expect("valid IORT table");
        assert_eq!(iort.smmu_v3_nodes().len(), 2);
        assert_eq!(iort.root_complexes().len(), 1);

        let s0 = &iort.smmu_v3_nodes()[0];
        assert_eq!(s0.base_address, 0x0905_0000);
        assert_eq!(s0.event_gsiv, 74);
        assert_eq!(s0.pri_gsiv, 75);
        assert_eq!(s0.gerr_gsiv, 76);
        assert_eq!(s0.sync_gsiv, 77);

        // NVMe at 01:00.5 -> RID 0x0105 -> StreamID 0x1105 on SMMUv3 #0
        let r_nvme = iort
            .resolve_stream_id(PciBdf::new(0, 1, 0, 5))
            .expect("mapped to SMMUv3 #0");
        assert_eq!(r_nvme.smmu_index, 0);
        assert_eq!(r_nvme.smmu_base, 0x0905_0000);
        assert_eq!(r_nvme.stream_id, 0x1105);

        // Single-mapped device at 02:00.0 -> RID 0x0200 -> StreamID 0x2222 on SMMUv3 #1
        let r_single = iort
            .resolve_stream_id(PciBdf::new(0, 2, 0, 0))
            .expect("mapped to SMMUv3 #1");
        assert_eq!(r_single.smmu_index, 1);
        assert_eq!(r_single.smmu_base, 0x0906_0000);
        assert_eq!(r_single.stream_id, 0x2222);

        // Unmapped device 02:00.1 -> None
        assert_eq!(iort.resolve_stream_id(PciBdf::new(0, 2, 0, 1)), None);
    }

    #[test]
    fn malformed_and_truncated_tables_fail_safely_without_panic() {
        // 1. Short/empty buffers
        assert_eq!(DmarTable::parse(&[]), Err(AcpiParseError::TooShort));
        assert_eq!(IvrsTable::parse(&[0u8; 35]), Err(AcpiParseError::TooShort));
        assert_eq!(
            IortTable::parse(&[0u8; 40]),
            Err(AcpiParseError::BadSignature)
        );

        // 2. Bad checksum
        let mut bad_dmar = build_synthetic_dmar();
        bad_dmar[12] ^= 0xFF;
        assert_eq!(
            DmarTable::parse(&bad_dmar),
            Err(AcpiParseError::BadChecksum)
        );

        // 3. Zero-length DRHD entry (must never infinite-loop)
        let mut zero_len = vec![0u8; 56];
        zero_len[48..50].copy_from_slice(&0u16.to_le_bytes());
        zero_len[50..52].copy_from_slice(&0u16.to_le_bytes());
        finalize_acpi(&mut zero_len, *b"DMAR", 1);
        assert_eq!(DmarTable::parse(&zero_len), Err(AcpiParseError::BadLength));

        // 4. RMRR with limit < base
        let mut bad_rmrr = vec![0u8; 48 + 24];
        bad_rmrr[48..50].copy_from_slice(&1u16.to_le_bytes());
        bad_rmrr[50..52].copy_from_slice(&24u16.to_le_bytes());
        bad_rmrr[56..64].copy_from_slice(&0x2000u64.to_le_bytes());
        bad_rmrr[64..72].copy_from_slice(&0x1000u64.to_le_bytes());
        finalize_acpi(&mut bad_rmrr, *b"DMAR", 1);
        assert_eq!(
            DmarTable::parse(&bad_rmrr),
            Err(AcpiParseError::InvalidEntry)
        );

        // 5. Dangling IVHD StartOfRange without EndOfRange
        let mut dangling_ivrs = vec![0u8; 48 + 44];
        dangling_ivrs[48] = 0x11;
        dangling_ivrs[50..52].copy_from_slice(&44u16.to_le_bytes());
        dangling_ivrs[56..64].copy_from_slice(&0xFED8_0000u64.to_le_bytes());
        dangling_ivrs[88..92].copy_from_slice(&[0x03, 0x00, 0x01, 0x00]);
        finalize_acpi(&mut dangling_ivrs, *b"IVRS", 2);
        assert_eq!(
            IvrsTable::parse(&dangling_ivrs),
            Err(AcpiParseError::InvalidEntry)
        );

        // 6. Inverted IVHD range (end < start)
        let mut inv_ivrs = vec![0u8; 48 + 48];
        inv_ivrs[48] = 0x11;
        inv_ivrs[50..52].copy_from_slice(&48u16.to_le_bytes());
        inv_ivrs[56..64].copy_from_slice(&0xFED8_0000u64.to_le_bytes());
        inv_ivrs[88..92].copy_from_slice(&[0x03, 0x10, 0x01, 0x00]);
        inv_ivrs[92..96].copy_from_slice(&[0x04, 0x05, 0x01, 0x00]);
        finalize_acpi(&mut inv_ivrs, *b"IVRS", 2);
        assert_eq!(
            IvrsTable::parse(&inv_ivrs),
            Err(AcpiParseError::InvalidEntry)
        );

        // 7. Truncated IORT mapping array
        let mut bad_iort = vec![0u8; 48 + 36];
        bad_iort[36..40].copy_from_slice(&1u32.to_le_bytes());
        bad_iort[40..44].copy_from_slice(&48u32.to_le_bytes());
        bad_iort[48] = IORT_NODE_PCI_ROOT_COMPLEX;
        bad_iort[49..51].copy_from_slice(&36u16.to_le_bytes());
        bad_iort[56..60].copy_from_slice(&4u32.to_le_bytes()); // claims 4 mappings, 0 space
        bad_iort[60..64].copy_from_slice(&36u32.to_le_bytes());
        finalize_acpi(&mut bad_iort, *b"IORT", 4);
        assert_eq!(IortTable::parse(&bad_iort), Err(AcpiParseError::BadLength));

        // 8. Systematic truncation + mutated-length fuzz sweep across all 3 tables
        for (sig, sample) in [
            (*b"DMAR", build_synthetic_dmar()),
            (*b"IVRS", build_synthetic_ivrs()),
            (*b"IORT", build_synthetic_iort()),
        ] {
            for cut in 0..sample.len() {
                let slice = &sample[..cut];
                let _ = match &sig {
                    b"DMAR" => DmarTable::parse(slice).is_ok(),
                    b"IVRS" => IvrsTable::parse(slice).is_ok(),
                    _ => IortTable::parse(slice).is_ok(),
                };
            }
            // Re-checksummed single-byte mutations (skipping signature/length/checksum header)
            for pos in 36..sample.len() {
                let mut mutated = sample.clone();
                mutated[pos] ^= 0x5A;
                let rev = mutated[8];
                finalize_acpi(&mut mutated, sig, rev);
                let _ = match &sig {
                    b"DMAR" => DmarTable::parse(&mutated).is_ok(),
                    b"IVRS" => IvrsTable::parse(&mutated).is_ok(),
                    _ => IortTable::parse(&mutated).is_ok(),
                };
            }
        }
    }

    #[test]
    fn acs_less_laptop_enforces_fail_closed_group_conflict() {
        // Classic laptop PCH: multifunction Root Ports 00:1c.0 and 00:1c.1 WITHOUT ACS!
        // NVMe sits behind 00:1c.0 (01:00.0); Wi-Fi sits behind 00:1c.1 (02:00.0).
        let rp0 = PciBdf::new(0, 0, 0x1C, 0);
        let rp1 = PciBdf::new(0, 0, 0x1C, 1);
        let nvme = PciBdf::new(0, 1, 0, 0);
        let wifi = PciBdf::new(0, 2, 0, 0);

        let topo = [
            PciDeviceNode {
                bdf: rp0,
                parent_bdf: None,
                is_bridge: true,
                multifunction: true,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: rp1,
                parent_bdf: None,
                is_bridge: true,
                multifunction: true,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: nvme,
                parent_bdf: Some(rp0),
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: wifi,
                parent_bdf: Some(rp1),
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
        ];

        let mut policy = GroupPolicy::from_topology(&topo).expect("valid topology");
        let g_nvme = policy.group_id_for(nvme).expect("nvme group");
        let g_wifi = policy.group_id_for(wifi).expect("wifi group");
        assert_eq!(
            g_nvme, g_wifi,
            "ACS-less PCH root ports must share an IOMMU group"
        );

        // Assign NVMe to untrusted driver compartment 10 -> succeeds.
        let plan1 = policy.assign(nvme, 10).expect("first owner allowed");
        assert_eq!(plan1.group_id, g_nvme);
        assert_eq!(plan1.iommu_unit, 0);
        assert!(!plan1.colocated);

        // Attempt to assign Wi-Fi to a different untrusted compartment 20 -> MUST FAIL CLOSED!
        assert_eq!(
            policy.assign(wifi, 20),
            Err(IommuPolicyError::GroupConflict)
        );

        // Explicit co-location within the SAME compartment 10 succeeds.
        let plan_same = policy
            .assign(wifi, 10)
            .expect("same compartment co-location allowed");
        assert!(plan_same.colocated);
        assert_eq!(plan_same.domain_id, plan1.domain_id);

        // After releasing both devices from compartment 10, compartment 20 may take ownership.
        policy.release(nvme, 10).expect("release nvme");
        policy.release(wifi, 10).expect("release wifi");
        let plan2 = policy
            .assign(wifi, 20)
            .expect("group now free for compartment 20");
        assert!(!plan2.colocated);
    }

    #[test]
    fn full_acs_isolation_allows_separate_untrusted_compartments() {
        let rp0 = PciBdf::new(0, 0, 0x1C, 0);
        let rp1 = PciBdf::new(0, 0, 0x1C, 1);
        let nvme = PciBdf::new(0, 1, 0, 0);
        let wifi = PciBdf::new(0, 2, 0, 0);

        let topo = [
            PciDeviceNode {
                bdf: rp0,
                parent_bdf: None,
                is_bridge: true,
                multifunction: true,
                acs: AcsFlags::FULL_ISOLATION,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: rp1,
                parent_bdf: None,
                is_bridge: true,
                multifunction: true,
                acs: AcsFlags::FULL_ISOLATION,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: nvme,
                parent_bdf: Some(rp0),
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: wifi,
                parent_bdf: Some(rp1),
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
        ];

        let mut policy = GroupPolicy::from_topology(&topo).expect("valid topology");
        let p_nvme = policy.assign(nvme, 10).expect("nvme isolated");
        let p_wifi = policy.assign(wifi, 20).expect("wifi isolated");
        assert_ne!(p_nvme.group_id, p_wifi.group_id);
        assert_ne!(p_nvme.domain_id, p_wifi.domain_id);
        assert!(!p_nvme.colocated);
        assert!(!p_wifi.colocated);
    }

    #[test]
    fn partial_acs_no_iommu_and_untrusted_colocation_fail_closed() {
        let br = PciBdf::new(0, 0, 1, 0);
        let dev_a = PciBdf::new(0, 3, 0, 0);
        let dev_b = PciBdf::new(0, 3, 0, 1);
        let unbacked = PciBdf::new(0, 0, 5, 0);

        let partial_acs = AcsFlags::SOURCE_VALIDATION.union(AcsFlags::REQUEST_REDIRECT);
        assert!(!partial_acs.is_isolated());

        let topo = [
            PciDeviceNode {
                bdf: br,
                parent_bdf: None,
                is_bridge: true,
                multifunction: false,
                acs: partial_acs, // incomplete ACS -> must NOT isolate downstream peers
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: dev_a,
                parent_bdf: Some(br),
                is_bridge: false,
                multifunction: true,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: dev_b,
                parent_bdf: Some(br),
                is_bridge: false,
                multifunction: true,
                acs: AcsFlags::NONE,
                iommu_unit: Some(0),
            },
            PciDeviceNode {
                bdf: unbacked,
                parent_bdf: None,
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::FULL_ISOLATION,
                iommu_unit: None, // no IOMMU backing -> must fail closed!
            },
        ];

        let mut policy = GroupPolicy::from_topology(&topo).expect("valid topology");
        assert_eq!(policy.assign(unbacked, 1), Err(IommuPolicyError::NoIommu));
        assert_eq!(
            policy.assign(PciBdf::new(0, 9, 9, 0), 1),
            Err(IommuPolicyError::UnknownDevice)
        );

        let gid = policy.group_id_for(dev_a).expect("dev_a group");
        assert_eq!(gid, policy.group_id_for(dev_b).expect("dev_b group"));

        // Untrusted compartments can NEVER be explicitly co-located.
        policy.mark_untrusted(100).expect("mark 100 untrusted");
        assert_eq!(
            policy.allow_trusted_colocation(gid, 100, 200),
            Err(IommuPolicyError::UntrustedColocationDenied)
        );

        // Two explicitly trusted compartments may opt-in to co-location on a shared group.
        policy
            .allow_trusted_colocation(gid, 300, 400)
            .expect("trusted pair allowed");
        let p1 = policy.assign(dev_a, 300).expect("trusted 300");
        let p2 = policy.assign(dev_b, 400).expect("trusted 400 colocated");
        assert!(p2.colocated);
        assert_eq!(p1.group_id, p2.group_id);
        // Any third untrusted compartment is still rejected.
        assert_eq!(policy.assign(br, 100), Err(IommuPolicyError::GroupConflict));
    }

    #[test]
    fn dmar_drhd_to_group_policy_end_to_end() {
        let raw = build_synthetic_dmar();
        let dmar = DmarTable::parse(&raw).expect("parse DMAR");
        let igpu = PciBdf::new(0, 0, 2, 0);
        let nvme = PciBdf::new(0, 1, 0, 0);

        let igpu_unit = dmar
            .drhd_units()
            .iter()
            .position(|u| Some(u) == dmar.drhd_for_bdf(igpu))
            .map(|i| i as u8);
        let nvme_unit = dmar
            .drhd_units()
            .iter()
            .position(|u| Some(u) == dmar.drhd_for_bdf(nvme))
            .map(|i| i as u8);
        assert_eq!(igpu_unit, Some(0));
        assert_eq!(nvme_unit, Some(1));

        let topo = [
            PciDeviceNode {
                bdf: igpu,
                parent_bdf: None,
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::FULL_ISOLATION,
                iommu_unit: igpu_unit,
            },
            PciDeviceNode {
                bdf: nvme,
                parent_bdf: None,
                is_bridge: false,
                multifunction: false,
                acs: AcsFlags::FULL_ISOLATION,
                iommu_unit: nvme_unit,
            },
        ];
        let mut policy = GroupPolicy::from_topology(&topo).expect("topology");
        let p_gpu = policy.assign(igpu, 1).expect("igpu plan");
        let p_nvme = policy.assign(nvme, 2).expect("nvme plan");
        assert_eq!(p_gpu.iommu_unit, 0);
        assert_eq!(p_nvme.iommu_unit, 1);
        assert_ne!(p_gpu.group_id, p_nvme.group_id);
    }
}
