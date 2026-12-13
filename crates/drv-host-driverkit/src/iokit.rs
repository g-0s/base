use g_0s_abi::{CapId, CapRights, IommuMapReq, IpcMsg, CAP_NONE};

pub const DRIVERKIT_PAGE_SIZE: u64 = 4096;
pub const MAX_USER_CLIENTS: usize = 8;
pub const MAX_DMA_BUFFERS: usize = 32;
pub const MAX_DMA_SEGMENTS: usize = 16;
pub const MAX_SCALAR_INPUTS: usize = 4;
pub const DK_IPC_EXTERNAL_METHOD: u64 = 0x444B_0001;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverKitError {
    InvalidCap,
    InvalidRights,
    WxViolation,
    Misaligned,
    InvalidLength,
    Overflow,
    OverlappingIova,
    CapacityExceeded,
    NotFound,
    OwnershipDenied,
    StaleGeneration,
    CompartmentFaulted,
    InvalidScalarCount,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDirection {
    DeviceRead,
    DeviceWrite,
}

impl DmaDirection {
    pub const fn iommu_rights(self) -> CapRights {
        match self {
            Self::DeviceRead => CapRights::READ.union(CapRights::DMA),
            Self::DeviceWrite => CapRights::READ.union(CapRights::WRITE).union(CapRights::DMA),
        }
    }

    pub const fn required_client_rights(self) -> CapRights {
        match self {
            Self::DeviceRead => CapRights::READ,
            Self::DeviceWrite => CapRights::READ.union(CapRights::WRITE),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSegment {
    pub mem_cap: CapId,
    pub iova: u64,
    pub len: u64,
}

impl DmaSegment {
    pub const EMPTY: Self = Self { mem_cap: CAP_NONE, iova: 0, len: 0 };
}

/// Capability-scoped DriverKit `IOBufferMemoryDescriptor` backed by scatter-gather DMA segments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IOBufferMemoryDescriptor {
    pub id: u32,
    pub client_id: u32,
    pub owner_space: u32,
    pub generation: u64,
    pub direction: DmaDirection,
    pub total_len: u64,
    pub segment_count: usize,
    pub segments: [DmaSegment; MAX_DMA_SEGMENTS],
    pub mapped: bool,
    active: bool,
}

impl IOBufferMemoryDescriptor {
    const EMPTY: Self = Self {
        id: 0, client_id: 0, owner_space: 0, generation: 0,
        direction: DmaDirection::DeviceRead, total_len: 0, segment_count: 0,
        segments: [DmaSegment::EMPTY; MAX_DMA_SEGMENTS], mapped: false, active: false,
    };

    pub fn new_validated(
        id: u32,
        client_id: u32,
        owner_space: u32,
        generation: u64,
        direction: DmaDirection,
        segs: &[DmaSegment],
    ) -> Result<Self, DriverKitError> {
        let total_len = validate_dma_segments(segs)?;
        let mut arr = [DmaSegment::EMPTY; MAX_DMA_SEGMENTS];
        arr[..segs.len()].copy_from_slice(segs);
        Ok(Self {
            id, client_id, owner_space, generation, direction, total_len,
            segment_count: segs.len(), segments: arr, mapped: false, active: true,
        })
    }

    pub fn active_segments(&self) -> &[DmaSegment] {
        &self.segments[..self.segment_count]
    }

    /// Translates this descriptor's validated scatter-gather segments into `IommuMapReq` entries.
    pub fn to_iommu_map_reqs(
        &self,
        domain_cap: CapId,
        out: &mut [IommuMapReq],
    ) -> Result<usize, DriverKitError> {
        if domain_cap == CAP_NONE {
            return Err(DriverKitError::InvalidCap);
        }
        if self.segment_count == 0 || self.segment_count > MAX_DMA_SEGMENTS {
            return Err(DriverKitError::InvalidLength);
        }
        if out.len() < self.segment_count {
            return Err(DriverKitError::CapacityExceeded);
        }
        let rights = self.direction.iommu_rights();
        if rights.violates_wx() {
            return Err(DriverKitError::WxViolation);
        }
        let _ = validate_dma_segments(&self.segments[..self.segment_count])?;
        let mut i = 0usize;
        while i < self.segment_count {
            let seg = self.segments[i];
            out[i] = IommuMapReq {
                domain_cap, mem_cap: seg.mem_cap, iova: seg.iova, len: seg.len, rights, _pad: 0,
            };
            i += 1;
        }
        Ok(self.segment_count)
    }
}

/// Capability-scoped DriverKit `IOUserClient` handle bound to one caller Space and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IOUserClient {
    pub id: u32,
    pub owner_space: u32,
    pub client_type: u32,
    pub generation: u64,
    pub notify_cap: CapId,
    pub allowed_rights: CapRights,
    pub method_calls: u64,
    active: bool,
}

impl IOUserClient {
    const EMPTY: Self = Self {
        id: 0, owner_space: 0, client_type: 0, generation: 0,
        notify_cap: CAP_NONE, allowed_rights: CapRights::NONE, method_calls: 0, active: false,
    };

    pub const fn is_active(&self) -> bool {
        self.active
    }
}

/// Arguments for DriverKit `IOUserClient::ExternalMethod` dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalMethodArgs {
    pub client_id: u32,
    pub selector: u32,
    pub scalar_count: usize,
    pub scalar_input: [u64; MAX_SCALAR_INPUTS],
    pub struct_input_cap: CapId,
    pub struct_output_cap: CapId,
    pub buffer_id: Option<u32>,
}

impl ExternalMethodArgs {
    pub const fn new(client_id: u32, selector: u32) -> Self {
        Self {
            client_id, selector, scalar_count: 0, scalar_input: [0; MAX_SCALAR_INPUTS],
            struct_input_cap: CAP_NONE, struct_output_cap: CAP_NONE, buffer_id: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExternalMethodDispatch {
    pub call_id: u64,
    pub generation: u64,
    pub ep_cap: CapId,
    pub ipc_msg: IpcMsg,
    pub iommu_req_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompartmentFaultReport {
    pub new_generation: u64,
    pub revoked_clients: usize,
    pub revoked_buffers: usize,
    pub unmapped_iovas: usize,
}

fn validate_dma_segments(segs: &[DmaSegment]) -> Result<u64, DriverKitError> {
    if segs.is_empty() {
        return Err(DriverKitError::InvalidLength);
    }
    if segs.len() > MAX_DMA_SEGMENTS {
        return Err(DriverKitError::CapacityExceeded);
    }
    let page_mask = DRIVERKIT_PAGE_SIZE - 1;
    let mut total = 0u64;
    let mut i = 0usize;
    while i < segs.len() {
        let s = segs[i];
        if s.mem_cap == CAP_NONE {
            return Err(DriverKitError::InvalidCap);
        }
        if s.len == 0 {
            return Err(DriverKitError::InvalidLength);
        }
        if ((s.iova | s.len) & page_mask) != 0 {
            return Err(DriverKitError::Misaligned);
        }
        let end = s.iova.checked_add(s.len).ok_or(DriverKitError::Overflow)?;
        let mut j = 0usize;
        while j < i {
            let prev = segs[j];
            if s.iova < prev.iova + prev.len && prev.iova < end {
                return Err(DriverKitError::OverlappingIova);
            }
            j += 1;
        }
        total = total.checked_add(s.len).ok_or(DriverKitError::Overflow)?;
        i += 1;
    }
    Ok(total)
}

/// Bounded capability-scoped DriverKit host translating `IOUserClient` + DMA into IOMMU & IPC.
#[derive(Clone, Debug)]
pub struct DriverKitHost {
    generation: u64,
    domain_cap: CapId,
    ep_cap: CapId,
    faulted: bool,
    next_client_id: u32,
    next_buffer_id: u32,
    next_call_id: u64,
    clients: [IOUserClient; MAX_USER_CLIENTS],
    buffers: [IOBufferMemoryDescriptor; MAX_DMA_BUFFERS],
}

impl DriverKitHost {
    pub const fn new(domain_cap: CapId, ep_cap: CapId) -> Self {
        Self {
            generation: 1, domain_cap, ep_cap, faulted: false,
            next_client_id: 1, next_buffer_id: 1, next_call_id: 1,
            clients: [IOUserClient::EMPTY; MAX_USER_CLIENTS],
            buffers: [IOBufferMemoryDescriptor::EMPTY; MAX_DMA_BUFFERS],
        }
    }

    pub const fn generation(&self) -> u64 { self.generation }
    pub const fn is_faulted(&self) -> bool { self.faulted }
    pub const fn domain_cap(&self) -> CapId { self.domain_cap }
    pub const fn ep_cap(&self) -> CapId { self.ep_cap }

    pub fn client(&self, client_id: u32) -> Option<&IOUserClient> {
        self.clients.iter().find(|c| c.active && c.id == client_id)
    }

    pub fn buffer(&self, buffer_id: u32) -> Option<&IOBufferMemoryDescriptor> {
        self.buffers.iter().find(|b| b.active && b.id == buffer_id)
    }

    pub fn open_user_client(
        &mut self,
        owner_space: u32,
        client_type: u32,
        notify_cap: CapId,
        allowed_rights: CapRights,
    ) -> Result<u32, DriverKitError> {
        if self.faulted {
            return Err(DriverKitError::CompartmentFaulted);
        }
        if self.domain_cap == CAP_NONE || self.ep_cap == CAP_NONE || notify_cap == CAP_NONE {
            return Err(DriverKitError::InvalidCap);
        }
        if allowed_rights.violates_wx() {
            return Err(DriverKitError::WxViolation);
        }
        let slot = self.clients.iter_mut().find(|c| !c.active).ok_or(DriverKitError::CapacityExceeded)?;
        let id = self.next_client_id;
        self.next_client_id = self.next_client_id.wrapping_add(1).max(1);
        *slot = IOUserClient {
            id, owner_space, client_type, generation: self.generation,
            notify_cap, allowed_rights, method_calls: 0, active: true,
        };
        Ok(id)
    }

    fn lookup_client_idx(&self, client_id: u32, owner_space: u32) -> Result<usize, DriverKitError> {
        let idx = self.clients.iter().position(|c| c.id == client_id).ok_or(DriverKitError::NotFound)?;
        let c = self.clients[idx];
        if !c.active || c.generation != self.generation {
            return Err(DriverKitError::StaleGeneration);
        }
        if c.owner_space != owner_space {
            return Err(DriverKitError::OwnershipDenied);
        }
        Ok(idx)
    }

    fn lookup_buffer_idx(&self, buffer_id: u32, owner_space: u32) -> Result<usize, DriverKitError> {
        let idx = self.buffers.iter().position(|b| b.id == buffer_id).ok_or(DriverKitError::NotFound)?;
        let b = &self.buffers[idx];
        if !b.active || b.generation != self.generation {
            return Err(DriverKitError::StaleGeneration);
        }
        if b.owner_space != owner_space {
            return Err(DriverKitError::OwnershipDenied);
        }
        Ok(idx)
    }

    pub fn create_buffer_descriptor(
        &mut self,
        client_id: u32,
        owner_space: u32,
        direction: DmaDirection,
        segs: &[DmaSegment],
    ) -> Result<u32, DriverKitError> {
        if self.faulted {
            return Err(DriverKitError::CompartmentFaulted);
        }
        let c_idx = self.lookup_client_idx(client_id, owner_space)?;
        if !self.clients[c_idx].allowed_rights.contains(direction.required_client_rights()) {
            return Err(DriverKitError::InvalidRights);
        }
        let _ = validate_dma_segments(segs)?;
        for existing in &self.buffers {
            if !existing.active {
                continue;
            }
            for es in existing.active_segments() {
                for ns in segs {
                    if ns.iova < es.iova + es.len && es.iova < ns.iova + ns.len {
                        return Err(DriverKitError::OverlappingIova);
                    }
                }
            }
        }
        let b_idx = self.buffers.iter().position(|b| !b.active).ok_or(DriverKitError::CapacityExceeded)?;
        let id = self.next_buffer_id;
        self.next_buffer_id = self.next_buffer_id.wrapping_add(1).max(1);
        self.buffers[b_idx] = IOBufferMemoryDescriptor::new_validated(
            id, client_id, owner_space, self.generation, direction, segs,
        )?;
        Ok(id)
    }

    pub fn map_buffer_dma(
        &mut self,
        buffer_id: u32,
        owner_space: u32,
        out_iommu_reqs: &mut [IommuMapReq],
    ) -> Result<usize, DriverKitError> {
        if self.faulted {
            return Err(DriverKitError::CompartmentFaulted);
        }
        let b_idx = self.lookup_buffer_idx(buffer_id, owner_space)?;
        let count = self.buffers[b_idx].to_iommu_map_reqs(self.domain_cap, out_iommu_reqs)?;
        self.buffers[b_idx].mapped = true;
        Ok(count)
    }

    pub fn unmap_buffer_dma(
        &mut self,
        buffer_id: u32,
        owner_space: u32,
        out_unmap_iovas: &mut [u64],
    ) -> Result<usize, DriverKitError> {
        let b_idx = self.lookup_buffer_idx(buffer_id, owner_space)?;
        let count = collect_buffer_iovas(&self.buffers[b_idx], out_unmap_iovas, 0);
        self.buffers[b_idx].active = false;
        self.buffers[b_idx].mapped = false;
        Ok(count)
    }

    /// Dispatches a capability-scoped `IOUserClient::ExternalMethod` call into IOMMU + IPC.
    pub fn dispatch_external_method(
        &mut self,
        owner_space: u32,
        args: &ExternalMethodArgs,
        out_iommu_reqs: &mut [IommuMapReq],
    ) -> Result<ExternalMethodDispatch, DriverKitError> {
        if self.faulted {
            return Err(DriverKitError::CompartmentFaulted);
        }
        if self.domain_cap == CAP_NONE || self.ep_cap == CAP_NONE {
            return Err(DriverKitError::InvalidCap);
        }
        if args.scalar_count > MAX_SCALAR_INPUTS {
            return Err(DriverKitError::InvalidScalarCount);
        }
        let c_idx = self.lookup_client_idx(args.client_id, owner_space)?;

        let mut iommu_req_count = 0usize;
        if let Some(buf_id) = args.buffer_id {
            let b_idx = self.lookup_buffer_idx(buf_id, owner_space)?;
            if self.buffers[b_idx].client_id != args.client_id {
                return Err(DriverKitError::OwnershipDenied);
            }
            iommu_req_count = self.buffers[b_idx].to_iommu_map_reqs(self.domain_cap, out_iommu_reqs)?;
            self.buffers[b_idx].mapped = true;
        }

        let call_id = self.next_call_id;
        self.next_call_id = self.next_call_id.wrapping_add(1).max(1);
        self.clients[c_idx].method_calls = self.clients[c_idx].method_calls.saturating_add(1);

        let mut s = [0u64; MAX_SCALAR_INPUTS];
        s[..args.scalar_count].copy_from_slice(&args.scalar_input[..args.scalar_count]);
        let ipc_msg = IpcMsg {
            regs: [
                DK_IPC_EXTERNAL_METHOD,
                ((args.client_id as u64) << 32) | (args.selector as u64),
                s[0], s[1], s[2], s[3],
            ],
            caps: [args.struct_input_cap, args.struct_output_cap],
        };
        Ok(ExternalMethodDispatch {
            call_id, generation: self.generation, ep_cap: self.ep_cap, ipc_msg, iommu_req_count,
        })
    }

    /// Quarantines a faulted DriverKit compartment, revokes all clients/buffers, and increments generation.
    pub fn on_compartment_fault(&mut self, out_unmap_iovas: &mut [u64]) -> CompartmentFaultReport {
        let mut revoked_clients = 0usize;
        let mut revoked_buffers = 0usize;
        let mut unmapped_iovas = 0usize;
        for buf in &mut self.buffers {
            if buf.active {
                unmapped_iovas += collect_buffer_iovas(buf, out_unmap_iovas, unmapped_iovas);
                buf.active = false;
                buf.mapped = false;
                revoked_buffers += 1;
            }
        }
        for client in &mut self.clients {
            if client.active {
                client.active = false;
                revoked_clients += 1;
            }
        }
        self.faulted = true;
        self.generation = self.generation.saturating_add(1);
        CompartmentFaultReport {
            new_generation: self.generation, revoked_clients, revoked_buffers, unmapped_iovas,
        }
    }

    /// Restarts the DriverKit compartment with fresh IOMMU domain and endpoint capabilities.
    pub fn restart_compartment(&mut self, new_domain_cap: CapId, new_ep_cap: CapId) -> Result<u64, DriverKitError> {
        if new_domain_cap == CAP_NONE || new_ep_cap == CAP_NONE {
            return Err(DriverKitError::InvalidCap);
        }
        self.domain_cap = new_domain_cap;
        self.ep_cap = new_ep_cap;
        self.faulted = false;
        Ok(self.generation)
    }
}

fn collect_buffer_iovas(buf: &IOBufferMemoryDescriptor, out: &mut [u64], start: usize) -> usize {
    if !buf.mapped {
        return 0;
    }
    let mut written = 0usize;
    let mut i = 0usize;
    while i < buf.segment_count {
        if start + written < out.len() {
            out[start + written] = buf.segments[i].iova;
        }
        written += 1;
        i += 1;
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(cap: u32, iova: u64, len: u64) -> DmaSegment {
        DmaSegment { mem_cap: CapId(cap), iova, len }
    }

    #[test]
    fn buffer_descriptor_converts_sg_segments_to_validated_iommu_reqs() {
        let desc = IOBufferMemoryDescriptor::new_validated(
            1, 1, 10, 1, DmaDirection::DeviceWrite,
            &[seg(31, 0x1000_0000, 4096), seg(32, 0x1000_2000, 8192)],
        )
        .expect("valid SG buffer");
        assert_eq!(desc.total_len, 12288);

        let mut reqs = [IommuMapReq::default(); 4];
        let n = desc.to_iommu_map_reqs(CapId(9), &mut reqs).expect("convert to IommuMapReq");
        assert_eq!(n, 2);
        assert_eq!(reqs[0].domain_cap, CapId(9));
        assert_eq!(reqs[0].mem_cap, CapId(31));
        assert_eq!(reqs[0].iova, 0x1000_0000);
        assert_eq!(reqs[0].len, 4096);
        assert!(reqs[0].rights.contains(CapRights::WRITE));
        assert!(reqs[0].rights.contains(CapRights::DMA));
        assert!(!reqs[0].rights.violates_wx());
        assert_eq!(reqs[1].mem_cap, CapId(32));
        assert_eq!(reqs[1].iova, 0x1000_2000);
        assert_eq!(reqs[1].len, 8192);

        assert_eq!(
            IOBufferMemoryDescriptor::new_validated(
                2, 1, 10, 1, DmaDirection::DeviceRead, &[seg(31, 0x1000_0008, 4096)]
            ),
            Err(DriverKitError::Misaligned)
        );
        assert_eq!(
            IOBufferMemoryDescriptor::new_validated(
                3, 1, 10, 1, DmaDirection::DeviceRead,
                &[seg(31, 0x1000_0000, 8192), seg(32, 0x1000_1000, 4096)]
            ),
            Err(DriverKitError::OverlappingIova)
        );
        assert_eq!(
            IOBufferMemoryDescriptor::new_validated(
                4, 1, 10, 1, DmaDirection::DeviceRead,
                &[DmaSegment { mem_cap: CAP_NONE, iova: 0x1000_0000, len: 4096 }]
            ),
            Err(DriverKitError::InvalidCap)
        );
        assert_eq!(
            IOBufferMemoryDescriptor::new_validated(
                5, 1, 10, 1, DmaDirection::DeviceRead, &[seg(31, 0x1000_0000, 0)]
            ),
            Err(DriverKitError::InvalidLength)
        );
    }

    #[test]
    fn dispatches_external_method_and_enforces_capability_ownership() {
        let mut host = DriverKitHost::new(CapId(10), CapId(20));
        let rw = CapRights::READ.union(CapRights::WRITE);
        let client_id = host.open_user_client(100, 1, CapId(50), rw).expect("open user client");
        let buf_id = host
            .create_buffer_descriptor(
                client_id, 100, DmaDirection::DeviceRead, &[seg(60, 0x2000_0000, 4096)],
            )
            .expect("create DMA buffer");

        // Overlapping IOVA across separate descriptors rejected.
        assert_eq!(
            host.create_buffer_descriptor(
                client_id, 100, DmaDirection::DeviceRead, &[seg(61, 0x2000_0000, 4096)],
            ),
            Err(DriverKitError::OverlappingIova)
        );

        let mut args = ExternalMethodArgs::new(client_id, 0x12);
        args.scalar_count = 2;
        args.scalar_input = [0xAA, 0xBB, 0xDEAD, 0xBEEF];
        args.struct_input_cap = CapId(70);
        args.struct_output_cap = CapId(71);
        args.buffer_id = Some(buf_id);

        let mut reqs = [IommuMapReq::default(); 4];
        let disp = host.dispatch_external_method(100, &args, &mut reqs).expect("dispatch");
        assert_eq!(disp.generation, 1);
        assert_eq!(disp.ep_cap, CapId(20));
        assert_eq!(disp.iommu_req_count, 1);
        assert_eq!(disp.ipc_msg.regs[0], DK_IPC_EXTERNAL_METHOD);
        assert_eq!(disp.ipc_msg.regs[1], ((client_id as u64) << 32) | 0x12);
        assert_eq!(disp.ipc_msg.regs[2], 0xAA);
        assert_eq!(disp.ipc_msg.regs[3], 0xBB);
        assert_eq!(disp.ipc_msg.regs[4], 0);
        assert_eq!(disp.ipc_msg.regs[5], 0);
        assert_eq!(disp.ipc_msg.caps, [CapId(70), CapId(71)]);
        assert_eq!(reqs[0].domain_cap, CapId(10));
        assert_eq!(reqs[0].iova, 0x2000_0000);
        assert!(!reqs[0].rights.contains(CapRights::WRITE));
        assert_eq!(host.client(client_id).unwrap().method_calls, 1);

        // Wrong owner_space is denied.
        assert_eq!(
            host.dispatch_external_method(999, &args, &mut reqs),
            Err(DriverKitError::OwnershipDenied)
        );
        // Unmap releases the buffer and returns mapped IOVA.
        let mut unmap = [0u64; 4];
        assert_eq!(host.unmap_buffer_dma(buf_id, 100, &mut unmap), Ok(1));
        assert_eq!(unmap[0], 0x2000_0000);

        // Read-only client cannot create DeviceWrite DMA buffer.
        let ro_client = host.open_user_client(200, 2, CapId(51), CapRights::READ).expect("ro");
        assert_eq!(
            host.create_buffer_descriptor(
                ro_client, 200, DmaDirection::DeviceWrite, &[seg(62, 0x3000_0000, 4096)],
            ),
            Err(DriverKitError::InvalidRights)
        );
    }

    #[test]
    fn compartment_fault_quarantines_revokes_mappings_and_restarts_cleanly() {
        let mut host = DriverKitHost::new(CapId(10), CapId(20));
        let rw = CapRights::READ.union(CapRights::WRITE);
        let client_id = host.open_user_client(100, 1, CapId(50), rw).expect("open client");
        let buf_id = host
            .create_buffer_descriptor(
                client_id, 100, DmaDirection::DeviceWrite,
                &[seg(60, 0x4000_0000, 4096), seg(61, 0x4000_2000, 4096)],
            )
            .expect("create buffer");

        let mut reqs = [IommuMapReq::default(); 4];
        assert_eq!(host.map_buffer_dma(buf_id, 100, &mut reqs), Ok(2));

        let mut unmap = [0u64; 8];
        let report = host.on_compartment_fault(&mut unmap);
        assert_eq!(report.new_generation, 2);
        assert_eq!(report.revoked_clients, 1);
        assert_eq!(report.revoked_buffers, 1);
        assert_eq!(report.unmapped_iovas, 2);
        assert_eq!(&unmap[..2], &[0x4000_0000, 0x4000_2000]);
        assert!(host.is_faulted());

        assert_eq!(
            host.open_user_client(100, 1, CapId(52), rw),
            Err(DriverKitError::CompartmentFaulted)
        );
        assert_eq!(host.restart_compartment(CapId(11), CapId(21)), Ok(2));
        assert!(!host.is_faulted());
        assert_eq!(host.domain_cap(), CapId(11));
        assert_eq!(host.ep_cap(), CapId(21));

        let stale_args = ExternalMethodArgs::new(client_id, 1);
        assert_eq!(
            host.dispatch_external_method(100, &stale_args, &mut reqs),
            Err(DriverKitError::StaleGeneration)
        );
        assert_eq!(
            host.map_buffer_dma(buf_id, 100, &mut reqs),
            Err(DriverKitError::StaleGeneration)
        );

        let new_client = host.open_user_client(100, 1, CapId(53), rw).expect("gen2 client");
        let new_buf = host
            .create_buffer_descriptor(
                new_client, 100, DmaDirection::DeviceWrite, &[seg(62, 0x4000_0000, 4096)],
            )
            .expect("gen2 buffer reusing unmapped IOVA");
        let mut new_args = ExternalMethodArgs::new(new_client, 7);
        new_args.buffer_id = Some(new_buf);
        let disp = host.dispatch_external_method(100, &new_args, &mut reqs).expect("gen2 dispatch");
        assert_eq!(disp.generation, 2);
        assert_eq!(reqs[0].domain_cap, CapId(11));
    }
}
