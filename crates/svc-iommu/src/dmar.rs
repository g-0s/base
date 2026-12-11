use crate::{read_u16_le, read_u64_le, read_u8, validate_acpi_header, AcpiParseError, PciBdf};

pub const MAX_DRHD_UNITS: usize = 16;
pub const MAX_RMRR_REGIONS: usize = 16;
pub const MAX_DMAR_SCOPES: usize = 16;
pub const MAX_SCOPE_PATH: usize = 8;
pub const DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DeviceScopeType {
    PciEndpoint,
    PciSubHierarchy,
    IoApic,
    MsiCapableHpet,
    AcpiNamespaceDevice,
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DmarDeviceScope {
    pub scope_type: DeviceScopeType,
    pub enumeration_id: u8,
    pub start_bus: u8,
    pub path: [(u8, u8); MAX_SCOPE_PATH],
    pub path_len: u8,
}

impl DmarDeviceScope {
    pub fn path_entries(&self) -> &[(u8, u8)] {
        &self.path[..(self.path_len as usize).min(MAX_SCOPE_PATH)]
    }
    pub fn direct_bdf(&self, segment: u16) -> Option<PciBdf> {
        let (d, f) = self.path[0];
        (self.path_len == 1 && d < 32 && f < 8).then_some(PciBdf::new(
            segment,
            self.start_bus,
            d,
            f,
        ))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrhdUnit {
    pub flags: u8,
    pub segment: u16,
    pub register_base: u64,
    pub scopes: [DmarDeviceScope; MAX_DMAR_SCOPES],
    pub scope_count: u8,
}

impl DrhdUnit {
    pub const fn include_pci_all(&self) -> bool {
        (self.flags & DRHD_FLAG_INCLUDE_PCI_ALL) != 0
    }
    pub fn scopes(&self) -> &[DmarDeviceScope] {
        &self.scopes[..(self.scope_count as usize).min(MAX_DMAR_SCOPES)]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RmrrRegion {
    pub segment: u16,
    pub base_address: u64,
    pub limit_address: u64,
    pub scopes: [DmarDeviceScope; MAX_DMAR_SCOPES],
    pub scope_count: u8,
}

impl RmrrRegion {
    pub fn scopes(&self) -> &[DmarDeviceScope] {
        &self.scopes[..(self.scope_count as usize).min(MAX_DMAR_SCOPES)]
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DmarTable {
    pub host_address_width: u8,
    pub flags: u8,
    drhd: [DrhdUnit; MAX_DRHD_UNITS],
    drhd_count: usize,
    rmrr: [RmrrRegion; MAX_RMRR_REGIONS],
    rmrr_count: usize,
}

impl DmarTable {
    pub fn parse(data: &[u8]) -> Result<Self, AcpiParseError> {
        let hdr = validate_acpi_header(data, *b"DMAR")?;
        if hdr.length < 48 {
            return Err(AcpiParseError::BadLength);
        }
        let mut t = Self {
            host_address_width: read_u8(data, 36)?,
            flags: read_u8(data, 37)?,
            ..Self::default()
        };
        let mut off = 48usize;
        while off < hdr.length {
            if hdr.length - off < 4 {
                return Err(AcpiParseError::BadLength);
            }
            let (etype, elen) = (
                read_u16_le(data, off)?,
                read_u16_le(data, off + 2)? as usize,
            );
            if elen < 4 || elen > hdr.length - off {
                return Err(AcpiParseError::BadLength);
            }
            let e = data.get(off..off + elen).ok_or(AcpiParseError::TooShort)?;
            if etype == 0 {
                let raw = e.get(16..).ok_or(AcpiParseError::BadLength)?;
                let register_base = read_u64_le(e, 8)?;
                if register_base == 0 {
                    return Err(AcpiParseError::InvalidEntry);
                }
                let slot = t
                    .drhd
                    .get_mut(t.drhd_count)
                    .ok_or(AcpiParseError::CapacityExceeded)?;
                *slot = DrhdUnit {
                    flags: read_u8(e, 4)?,
                    segment: read_u16_le(e, 6)?,
                    register_base,
                    ..DrhdUnit::default()
                };
                slot.scope_count = parse_scopes(raw, &mut slot.scopes)?;
                t.drhd_count += 1;
            } else if etype == 1 {
                let raw = e.get(24..).ok_or(AcpiParseError::BadLength)?;
                let (base_address, limit_address) = (read_u64_le(e, 8)?, read_u64_le(e, 16)?);
                if limit_address < base_address {
                    return Err(AcpiParseError::InvalidEntry);
                }
                let slot = t
                    .rmrr
                    .get_mut(t.rmrr_count)
                    .ok_or(AcpiParseError::CapacityExceeded)?;
                *slot = RmrrRegion {
                    segment: read_u16_le(e, 6)?,
                    base_address,
                    limit_address,
                    ..RmrrRegion::default()
                };
                slot.scope_count = parse_scopes(raw, &mut slot.scopes)?;
                t.rmrr_count += 1;
            }
            off += elen;
        }
        Ok(t)
    }

    pub fn drhd_units(&self) -> &[DrhdUnit] {
        &self.drhd[..self.drhd_count]
    }
    pub fn rmrr_regions(&self) -> &[RmrrRegion] {
        &self.rmrr[..self.rmrr_count]
    }

    pub fn drhd_for_bdf(&self, bdf: PciBdf) -> Option<&DrhdUnit> {
        let mut fallback = None;
        for u in self
            .drhd_units()
            .iter()
            .filter(|u| u.segment == bdf.segment)
        {
            let explicit = u.scopes().iter().any(|s| {
                matches!(
                    s.scope_type,
                    DeviceScopeType::PciEndpoint | DeviceScopeType::PciSubHierarchy
                ) && s.direct_bdf(u.segment) == Some(bdf)
            });
            if explicit {
                return Some(u);
            }
            if u.include_pci_all() && fallback.is_none() {
                fallback = Some(u);
            }
        }
        fallback
    }
}

fn parse_scopes(
    bytes: &[u8],
    out: &mut [DmarDeviceScope; MAX_DMAR_SCOPES],
) -> Result<u8, AcpiParseError> {
    let (mut off, mut count) = (0usize, 0usize);
    while off < bytes.len() {
        let len = bytes
            .get(off + 1)
            .copied()
            .ok_or(AcpiParseError::BadLength)? as usize;
        if len < 8 || (len & 1) != 0 || len > bytes.len() - off {
            return Err(AcpiParseError::BadLength);
        }
        let pairs = (len - 6) / 2;
        if pairs > MAX_SCOPE_PATH {
            return Err(AcpiParseError::CapacityExceeded);
        }
        let slot = out.get_mut(count).ok_or(AcpiParseError::CapacityExceeded)?;
        *slot = DmarDeviceScope {
            scope_type: match read_u8(bytes, off)? {
                1 => DeviceScopeType::PciEndpoint,
                2 => DeviceScopeType::PciSubHierarchy,
                3 => DeviceScopeType::IoApic,
                4 => DeviceScopeType::MsiCapableHpet,
                5 => DeviceScopeType::AcpiNamespaceDevice,
                _ => DeviceScopeType::Unknown,
            },
            enumeration_id: read_u8(bytes, off + 4)?,
            start_bus: read_u8(bytes, off + 5)?,
            path_len: pairs as u8,
            ..DmarDeviceScope::default()
        };
        for (p, hop) in slot.path.iter_mut().enumerate().take(pairs) {
            *hop = (
                read_u8(bytes, off + 6 + p * 2)?,
                read_u8(bytes, off + 7 + p * 2)?,
            );
        }
        count += 1;
        off += len;
    }
    Ok(count as u8)
}
