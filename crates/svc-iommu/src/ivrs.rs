use crate::{
    read_u16_le, read_u32_le, read_u64_le, read_u8, validate_acpi_header, AcpiParseError, PciBdf,
};

pub const MAX_IVHD_BLOCKS: usize = 16;
pub const MAX_IVHD_ENTRIES: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IvhdEntryKind {
    #[default]
    Empty,
    All,
    Select,
    Range,
    AliasSelect,
    AliasRange,
    ExtendedSelect,
    ExtendedRange,
    SpecialDevice,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IvhdDeviceRange {
    pub kind: IvhdEntryKind,
    pub start_id: u16,
    pub end_id: u16,
    pub alias_id: u16,
    pub dte_setting: u8,
}

impl IvhdDeviceRange {
    pub const fn matches_dev_id(&self, dev_id: u16) -> bool {
        match self.kind {
            IvhdEntryKind::All => true,
            IvhdEntryKind::Select | IvhdEntryKind::AliasSelect | IvhdEntryKind::ExtendedSelect => {
                dev_id == self.start_id
            }
            IvhdEntryKind::Range | IvhdEntryKind::AliasRange | IvhdEntryKind::ExtendedRange => {
                dev_id >= self.start_id && dev_id <= self.end_id
            }
            IvhdEntryKind::Empty | IvhdEntryKind::SpecialDevice => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IvhdBlock {
    pub block_type: u8,
    pub flags: u8,
    pub device_id: u16,
    pub capability_offset: u16,
    pub iommu_base: u64,
    pub pci_segment: u16,
    pub iommu_info: u16,
    pub efr_image: u64,
    pub entries: [IvhdDeviceRange; MAX_IVHD_ENTRIES],
    pub entry_count: u8,
}

impl IvhdBlock {
    pub fn entries(&self) -> &[IvhdDeviceRange] {
        &self.entries[..(self.entry_count as usize).min(MAX_IVHD_ENTRIES)]
    }
    pub fn covers_bdf(&self, bdf: PciBdf) -> bool {
        self.pci_segment == bdf.segment
            && self
                .entries()
                .iter()
                .any(|e| e.matches_dev_id(bdf.requester_id()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IvrsTable {
    pub iv_info: u32,
    ivhd: [IvhdBlock; MAX_IVHD_BLOCKS],
    ivhd_count: usize,
}

impl IvrsTable {
    pub fn parse(data: &[u8]) -> Result<Self, AcpiParseError> {
        let hdr = validate_acpi_header(data, *b"IVRS")?;
        if hdr.length < 48 {
            return Err(AcpiParseError::BadLength);
        }
        let mut t = Self {
            iv_info: read_u32_le(data, 36)?,
            ..Self::default()
        };
        let mut off = 48usize;
        while off < hdr.length {
            if hdr.length - off < 4 {
                return Err(AcpiParseError::BadLength);
            }
            let (btype, blen) = (read_u8(data, off)?, read_u16_le(data, off + 2)? as usize);
            if blen < 4 || blen > hdr.length - off {
                return Err(AcpiParseError::BadLength);
            }
            if matches!(btype, 0x10 | 0x11 | 0x40) {
                let b = data.get(off..off + blen).ok_or(AcpiParseError::TooShort)?;
                let hdr_len = if btype == 0x10 { 24 } else { 40 };
                let tail = b.get(hdr_len..).ok_or(AcpiParseError::BadLength)?;
                if t.ivhd_count >= MAX_IVHD_BLOCKS {
                    return Err(AcpiParseError::CapacityExceeded);
                }
                let base = read_u64_le(b, 8)?;
                if base == 0 {
                    return Err(AcpiParseError::InvalidEntry);
                }
                let mut ivhd = IvhdBlock {
                    block_type: btype,
                    flags: read_u8(b, 1)?,
                    device_id: read_u16_le(b, 4)?,
                    capability_offset: read_u16_le(b, 6)?,
                    iommu_base: base,
                    pci_segment: read_u16_le(b, 16)?,
                    iommu_info: read_u16_le(b, 18)?,
                    efr_image: if btype != 0x10 {
                        read_u64_le(b, 24)?
                    } else {
                        0
                    },
                    ..IvhdBlock::default()
                };
                ivhd.entry_count = parse_ivhd_entries(tail, &mut ivhd.entries)?;
                t.ivhd[t.ivhd_count] = ivhd;
                t.ivhd_count += 1;
            }
            off += blen;
        }
        Ok(t)
    }

    pub fn ivhd_blocks(&self) -> &[IvhdBlock] {
        &self.ivhd[..self.ivhd_count]
    }
    pub fn ivhd_for_bdf(&self, bdf: PciBdf) -> Option<&IvhdBlock> {
        self.ivhd_blocks().iter().find(|b| b.covers_bdf(bdf))
    }
}

fn parse_ivhd_entries(
    bytes: &[u8],
    out: &mut [IvhdDeviceRange; MAX_IVHD_ENTRIES],
) -> Result<u8, AcpiParseError> {
    let (mut off, mut count, mut pending) = (0usize, 0usize, None::<IvhdDeviceRange>);
    while off < bytes.len() {
        let etype = read_u8(bytes, off)?;
        let elen = match etype {
            0x00..=0x3F => 4,
            0x40..=0x7F => 8,
            0x80..=0xBF => 16,
            0xF0 if bytes.len() - off >= 22 => {
                22usize.saturating_add(read_u8(bytes, off + 21)? as usize)
            }
            0xF0 => return Err(AcpiParseError::BadLength),
            _ => return Err(AcpiParseError::InvalidEntry),
        };
        if elen > bytes.len() - off {
            return Err(AcpiParseError::BadLength);
        }
        let (dev_id, dte_setting) = (read_u16_le(bytes, off + 1)?, read_u8(bytes, off + 3)?);
        let ready = if etype == 0x04 {
            let mut r = pending.take().ok_or(AcpiParseError::InvalidEntry)?;
            if dev_id < r.start_id {
                return Err(AcpiParseError::InvalidEntry);
            }
            r.end_id = dev_id;
            Some(r)
        } else if etype != 0x00 {
            if pending.is_some() {
                return Err(AcpiParseError::InvalidEntry);
            }
            let (kind, start_id, end_id, alias_id, is_range) = match etype {
                0x01 => (IvhdEntryKind::All, 0, u16::MAX, 0, false),
                0x02 => (IvhdEntryKind::Select, dev_id, dev_id, 0, false),
                0x03 => (IvhdEntryKind::Range, dev_id, dev_id, 0, true),
                0x42 => (
                    IvhdEntryKind::AliasSelect,
                    dev_id,
                    dev_id,
                    read_u16_le(bytes, off + 5)?,
                    false,
                ),
                0x43 => (
                    IvhdEntryKind::AliasRange,
                    dev_id,
                    dev_id,
                    read_u16_le(bytes, off + 5)?,
                    true,
                ),
                0x46 => (IvhdEntryKind::ExtendedSelect, dev_id, dev_id, 0, false),
                0x47 => (IvhdEntryKind::ExtendedRange, dev_id, dev_id, 0, true),
                0x48 => {
                    let sp = read_u16_le(bytes, off + 5)?;
                    (IvhdEntryKind::SpecialDevice, sp, sp, 0, false)
                }
                _ => (IvhdEntryKind::Empty, 0, 0, 0, false),
            };
            if kind == IvhdEntryKind::Empty {
                None
            } else {
                let rec = IvhdDeviceRange {
                    kind,
                    start_id,
                    end_id,
                    alias_id,
                    dte_setting,
                };
                if is_range {
                    pending = Some(rec);
                    None
                } else {
                    Some(rec)
                }
            }
        } else {
            None
        };
        if let Some(rec) = ready {
            if count >= MAX_IVHD_ENTRIES {
                return Err(AcpiParseError::CapacityExceeded);
            }
            out[count] = rec;
            count += 1;
        }
        off += elen;
    }
    if pending.is_some() {
        return Err(AcpiParseError::InvalidEntry);
    }
    Ok(count as u8)
}
