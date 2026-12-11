use crate::PciBdf;

pub const MAX_TOPOLOGY_DEVICES: usize = 64;
pub const MAX_TOPOLOGY_DEPTH: usize = 16;
pub const MAX_TRUSTED_COLOCATIONS: usize = 16;

/// PCIe Access Control Services (ACS) capability/control bits governing P2P DMA isolation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcsFlags(pub u16);

impl AcsFlags {
    pub const NONE: Self = Self(0);
    pub const SOURCE_VALIDATION: Self = Self(1 << 0);
    pub const TRANSLATION_BLOCKING: Self = Self(1 << 1);
    pub const REQUEST_REDIRECT: Self = Self(1 << 2);
    pub const COMPLETION_REDIRECT: Self = Self(1 << 3);
    pub const UPSTREAM_FORWARDING: Self = Self(1 << 4);
    pub const FULL_ISOLATION: Self = Self(0x1F);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn is_isolated(self) -> bool {
        (self.0 & Self::FULL_ISOLATION.0) == Self::FULL_ISOLATION.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciDeviceNode {
    pub bdf: PciBdf,
    pub parent_bdf: Option<PciBdf>,
    pub is_bridge: bool,
    pub multifunction: bool,
    pub acs: AcsFlags,
    pub iommu_unit: Option<u8>,
}

impl PciDeviceNode {
    pub const EMPTY: Self = Self {
        bdf: PciBdf::new(0, 0, 0, 0),
        parent_bdf: None,
        is_bridge: false,
        multifunction: false,
        acs: AcsFlags::NONE,
        iommu_unit: None,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuPolicyError {
    UnknownDevice,
    NoIommu,
    GroupConflict,
    CapacityExceeded,
    InvalidTopology,
    UntrustedColocationDenied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainPlan {
    pub bdf: PciBdf,
    pub compartment_id: u32,
    pub group_id: u16,
    pub domain_id: u16,
    pub iommu_unit: u8,
    pub group_size: u8,
    pub colocated: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ColocationRule {
    active: bool,
    group_id: u16,
    comp_a: u32,
    comp_b: u32,
}

/// Fail-closed IOMMU group computation and compartment assignment policy engine.
/// Two untrusted driver compartments may NEVER share an IOMMU group.
#[derive(Clone, Debug)]
pub struct GroupPolicy {
    nodes: [PciDeviceNode; MAX_TOPOLOGY_DEVICES],
    groups: [u16; MAX_TOPOLOGY_DEVICES],
    owners: [Option<u32>; MAX_TOPOLOGY_DEVICES],
    count: usize,
    trusted_colocations: [ColocationRule; MAX_TRUSTED_COLOCATIONS],
    untrusted_compartments: [Option<u32>; MAX_TOPOLOGY_DEVICES],
}

impl GroupPolicy {
    pub fn from_topology(devices: &[PciDeviceNode]) -> Result<Self, IommuPolicyError> {
        if devices.len() > MAX_TOPOLOGY_DEVICES {
            return Err(IommuPolicyError::CapacityExceeded);
        }
        let mut p = Self {
            nodes: [PciDeviceNode::EMPTY; MAX_TOPOLOGY_DEVICES],
            groups: [0; MAX_TOPOLOGY_DEVICES],
            owners: [None; MAX_TOPOLOGY_DEVICES],
            count: devices.len(),
            trusted_colocations: Default::default(),
            untrusted_compartments: [None; MAX_TOPOLOGY_DEVICES],
        };
        for (i, &dev) in devices.iter().enumerate() {
            if devices[..i].iter().any(|prev| prev.bdf == dev.bdf) {
                return Err(IommuPolicyError::InvalidTopology);
            }
            p.nodes[i] = dev;
        }
        let mut anchors = [PciBdf::new(0, 0, 0, 0); MAX_TOPOLOGY_DEVICES];
        for (i, slot) in anchors.iter_mut().take(p.count).enumerate() {
            *slot = p.anchor_for(i)?;
        }
        let mut next_group = 1u16;
        for a in 0..p.count {
            if p.groups[a] == 0 {
                let (ta, ti) = (anchors[a], p.nodes[a].iommu_unit);
                for b in a..p.count {
                    if anchors[b] == ta && p.nodes[b].iommu_unit == ti {
                        p.groups[b] = next_group;
                    }
                }
                next_group = next_group.saturating_add(1);
            }
        }
        Ok(p)
    }

    fn find_index(&self, bdf: PciBdf) -> Option<usize> {
        self.nodes[..self.count].iter().position(|n| n.bdf == bdf)
    }

    fn slot_requires_collapse(&self, bdf: PciBdf) -> bool {
        let (mut members, mut mf, mut non_iso) = (0usize, false, false);
        for n in &self.nodes[..self.count] {
            if n.bdf.segment == bdf.segment && n.bdf.bus == bdf.bus && n.bdf.device == bdf.device {
                members += 1;
                mf |= n.multifunction;
                non_iso |= !n.acs.is_isolated();
            }
        }
        (members > 1 || mf) && non_iso
    }

    fn canonical_slot_bdf(&self, bdf: PciBdf) -> PciBdf {
        if self.slot_requires_collapse(bdf) {
            PciBdf::new(bdf.segment, bdf.bus, bdf.device, 0)
        } else {
            bdf
        }
    }

    fn anchor_for(&self, start_idx: usize) -> Result<PciBdf, IommuPolicyError> {
        let mut cur = start_idx;
        let mut anchor = self.canonical_slot_bdf(self.nodes[cur].bdf);
        for _ in 0..MAX_TOPOLOGY_DEPTH {
            let Some(pb) = self.nodes[cur].parent_bdf else {
                return Ok(anchor);
            };
            let Some(pi) = self.find_index(pb) else {
                return Ok(PciBdf::new(pb.segment, pb.bus, pb.device, 0));
            };
            let parent = &self.nodes[pi];
            if !parent.acs.is_isolated() || self.slot_requires_collapse(parent.bdf) {
                anchor = self.canonical_slot_bdf(parent.bdf);
            }
            cur = pi;
        }
        Err(IommuPolicyError::InvalidTopology)
    }

    pub fn group_id_for(&self, bdf: PciBdf) -> Option<u16> {
        Some(self.groups[self.find_index(bdf)?])
    }

    pub fn group_size(&self, group_id: u16) -> u8 {
        self.groups[..self.count]
            .iter()
            .filter(|&&g| g == group_id)
            .count() as u8
    }

    pub fn mark_untrusted(&mut self, compartment_id: u32) -> Result<(), IommuPolicyError> {
        if self.untrusted_compartments.contains(&Some(compartment_id)) {
            return Ok(());
        }
        let slot = self.untrusted_compartments.iter_mut().find(|s| s.is_none());
        *slot.ok_or(IommuPolicyError::CapacityExceeded)? = Some(compartment_id);
        Ok(())
    }

    pub fn allow_trusted_colocation(
        &mut self,
        group_id: u16,
        comp_a: u32,
        comp_b: u32,
    ) -> Result<(), IommuPolicyError> {
        if self.untrusted_compartments.contains(&Some(comp_a))
            || self.untrusted_compartments.contains(&Some(comp_b))
        {
            return Err(IommuPolicyError::UntrustedColocationDenied);
        }
        let slot = self.trusted_colocations.iter_mut().find(|r| !r.active);
        *slot.ok_or(IommuPolicyError::CapacityExceeded)? = ColocationRule {
            active: true,
            group_id,
            comp_a,
            comp_b,
        };
        Ok(())
    }

    /// Assigns `bdf` to `compartment_id`, failing closed with `GroupConflict` on peer conflicts.
    pub fn assign(
        &mut self,
        bdf: PciBdf,
        compartment_id: u32,
    ) -> Result<DomainPlan, IommuPolicyError> {
        let idx = self
            .find_index(bdf)
            .ok_or(IommuPolicyError::UnknownDevice)?;
        let iommu_unit = self.nodes[idx]
            .iommu_unit
            .ok_or(IommuPolicyError::NoIommu)?;
        let group_id = self.groups[idx];
        let mut colocated = false;

        for i in 0..self.count {
            if self.groups[i] != group_id {
                continue;
            }
            if let Some(existing) = self.owners[i] {
                if existing != compartment_id {
                    let allowed = i != idx
                        && !self.untrusted_compartments.contains(&Some(existing))
                        && !self.untrusted_compartments.contains(&Some(compartment_id))
                        && self.trusted_colocations.iter().any(|r| {
                            r.active
                                && r.group_id == group_id
                                && ((r.comp_a == existing && r.comp_b == compartment_id)
                                    || (r.comp_a == compartment_id && r.comp_b == existing))
                        });
                    if !allowed {
                        return Err(IommuPolicyError::GroupConflict);
                    }
                    colocated = true;
                } else if i != idx {
                    colocated = true;
                }
            }
        }

        self.owners[idx] = Some(compartment_id);
        Ok(DomainPlan {
            bdf,
            compartment_id,
            group_id,
            domain_id: group_id,
            iommu_unit,
            group_size: self.group_size(group_id),
            colocated,
        })
    }

    pub fn release(&mut self, bdf: PciBdf, compartment_id: u32) -> Result<(), IommuPolicyError> {
        let idx = self
            .find_index(bdf)
            .ok_or(IommuPolicyError::UnknownDevice)?;
        if self.owners[idx] != Some(compartment_id) {
            return Err(IommuPolicyError::GroupConflict);
        }
        self.owners[idx] = None;
        Ok(())
    }
}
