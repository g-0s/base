use crate::{
    read_u16_le, read_u32_le, read_u64_le, read_u8, validate_acpi_header, AcpiParseError, PciBdf,
};

pub const MAX_SMMU_V3_NODES: usize = 8;
pub const MAX_ROOT_COMPLEXES: usize = 8;
pub const MAX_ID_MAPPINGS: usize = 16;
pub const IORT_NODE_PCI_ROOT_COMPLEX: u8 = 2;
pub const IORT_NODE_SMMU_V3: u8 = 4;
pub const IORT_ID_SINGLE_MAPPING: u32 = 1 << 0;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IortIdMapping {
    pub input_base: u32,
    pub id_count: u32,
    pub output_base: u32,
    pub output_reference: u32,
    pub flags: u32,
}

impl IortIdMapping {
    pub const fn is_single(&self) -> bool {
        (self.flags & IORT_ID_SINGLE_MAPPING) != 0
    }

    pub const fn map_id(&self, input_id: u32) -> Option<u32> {
        if self.is_single() {
            return if input_id == self.input_base {
                Some(self.output_base)
            } else {
                None
            };
        }
        if input_id >= self.input_base && input_id - self.input_base <= self.id_count {
            self.output_base.checked_add(input_id - self.input_base)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmmuV3Node {
    pub node_offset: u32,
    pub identifier: u32,
    pub base_address: u64,
    pub flags: u32,
    pub model: u32,
    pub event_gsiv: u32,
    pub pri_gsiv: u32,
    pub gerr_gsiv: u32,
    pub sync_gsiv: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciRootComplexNode {
    pub node_offset: u32,
    pub identifier: u32,
    pub pci_segment: u16,
    pub ats_attribute: u32,
    pub mem_access_props: u64,
    pub mappings: [IortIdMapping; MAX_ID_MAPPINGS],
    pub mapping_count: u8,
}

impl PciRootComplexNode {
    pub fn mappings(&self) -> &[IortIdMapping] {
        &self.mappings[..(self.mapping_count as usize).min(MAX_ID_MAPPINGS)]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamIdRoute {
    pub smmu_index: u8,
    pub smmu_base: u64,
    pub stream_id: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IortTable {
    smmus: [SmmuV3Node; MAX_SMMU_V3_NODES],
    smmu_count: usize,
    root_complexes: [PciRootComplexNode; MAX_ROOT_COMPLEXES],
    rc_count: usize,
}

impl IortTable {
    pub fn parse(data: &[u8]) -> Result<Self, AcpiParseError> {
        let hdr = validate_acpi_header(data, *b"IORT")?;
        if hdr.length < 48 {
            return Err(AcpiParseError::BadLength);
        }
        let (node_count, mut off) = (read_u32_le(data, 36)?, read_u32_le(data, 40)? as usize);
        if off < 48 || off > hdr.length {
            return Err(AcpiParseError::BadLength);
        }
        let mut t = Self::default();
        for _ in 0..node_count {
            if off >= hdr.length || hdr.length - off < 16 {
                return Err(AcpiParseError::BadLength);
            }
            let (ntype, nlen) = (read_u8(data, off)?, read_u16_le(data, off + 1)? as usize);
            if nlen < 16 || nlen > hdr.length - off {
                return Err(AcpiParseError::BadLength);
            }
            let n = data.get(off..off + nlen).ok_or(AcpiParseError::TooShort)?;
            if ntype == IORT_NODE_SMMU_V3 {
                if n.len() < 60 {
                    return Err(AcpiParseError::BadLength);
                }
                let base_address = read_u64_le(n, 16)?;
                if base_address == 0 {
                    return Err(AcpiParseError::InvalidEntry);
                }
                let slot = t
                    .smmus
                    .get_mut(t.smmu_count)
                    .ok_or(AcpiParseError::CapacityExceeded)?;
                *slot = SmmuV3Node {
                    node_offset: off as u32,
                    identifier: read_u32_le(n, 4)?,
                    base_address,
                    flags: read_u32_le(n, 24)?,
                    model: read_u32_le(n, 40)?,
                    event_gsiv: read_u32_le(n, 44)?,
                    pri_gsiv: read_u32_le(n, 48)?,
                    gerr_gsiv: read_u32_le(n, 52)?,
                    sync_gsiv: read_u32_le(n, 56)?,
                };
                t.smmu_count += 1;
            } else if ntype == IORT_NODE_PCI_ROOT_COMPLEX {
                if n.len() < 32 {
                    return Err(AcpiParseError::BadLength);
                }
                let (num_m, m_off) = (read_u32_le(n, 8)? as usize, read_u32_le(n, 12)? as usize);
                let pci_segment =
                    u16::try_from(read_u32_le(n, 28)?).map_err(|_| AcpiParseError::InvalidEntry)?;
                let mut rc = PciRootComplexNode {
                    node_offset: off as u32,
                    identifier: read_u32_le(n, 4)?,
                    mem_access_props: read_u64_le(n, 16)?,
                    ats_attribute: read_u32_le(n, 24)?,
                    pci_segment,
                    ..PciRootComplexNode::default()
                };
                if num_m > MAX_ID_MAPPINGS {
                    return Err(AcpiParseError::CapacityExceeded);
                }
                if num_m > 0 {
                    let needed = num_m.checked_mul(20).ok_or(AcpiParseError::BadLength)?;
                    if m_off < 32 || m_off > n.len() || needed > n.len() - m_off {
                        return Err(AcpiParseError::BadLength);
                    }
                    for (k, slot) in rc.mappings.iter_mut().enumerate().take(num_m) {
                        let m = m_off + k * 20;
                        *slot = IortIdMapping {
                            input_base: read_u32_le(n, m)?,
                            id_count: read_u32_le(n, m + 4)?,
                            output_base: read_u32_le(n, m + 8)?,
                            output_reference: read_u32_le(n, m + 12)?,
                            flags: read_u32_le(n, m + 16)?,
                        };
                    }
                    rc.mapping_count = num_m as u8;
                }
                *t.root_complexes
                    .get_mut(t.rc_count)
                    .ok_or(AcpiParseError::CapacityExceeded)? = rc;
                t.rc_count += 1;
            }
            off += nlen;
        }
        Ok(t)
    }

    pub fn smmu_v3_nodes(&self) -> &[SmmuV3Node] {
        &self.smmus[..self.smmu_count]
    }

    pub fn root_complexes(&self) -> &[PciRootComplexNode] {
        &self.root_complexes[..self.rc_count]
    }

    pub fn resolve_stream_id(&self, bdf: PciBdf) -> Option<StreamIdRoute> {
        let rid = bdf.requester_id() as u32;
        for rc in self.root_complexes() {
            if rc.pci_segment != bdf.segment {
                continue;
            }
            for m in rc.mappings() {
                let Some(stream_id) = m.map_id(rid) else {
                    continue;
                };
                for (idx, smmu) in self.smmu_v3_nodes().iter().enumerate() {
                    if smmu.node_offset == m.output_reference {
                        return Some(StreamIdRoute {
                            smmu_index: idx as u8,
                            smmu_base: smmu.base_address,
                            stream_id,
                        });
                    }
                }
            }
        }
        None
    }
}
