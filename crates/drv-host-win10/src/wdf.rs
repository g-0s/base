use g_0s_abi::{CapId, CapRights, IommuMapReq, IpcMsg, CAP_NONE};

pub const MAX_WDF_QUEUES: usize = 8;
pub const MAX_WDF_REQUESTS: usize = 32;
pub const MAX_SG_ELEMENTS: usize = 16;
pub const WIN10_PAGE_SIZE: u64 = 4096;

pub const WDF_IPC_READ: u64 = 0x5701;
pub const WDF_IPC_WRITE: u64 = 0x5702;
pub const WDF_IPC_IOCTL: u64 = 0x5703;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WdfError {
    InvalidCap,
    InvalidState,
    CapacityExceeded,
    NotFound,
    Misaligned,
    WxViolation,
    Overflow,
    InvalidLength,
    InvalidRequest,
    CompartmentFaulted,
    QueueBusy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WdfRequestKind {
    Read,
    Write,
    DeviceIoControl,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WdfRequestState {
    Empty,
    Queued,
    InFlight,
    Completed,
    Faulted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgElement {
    pub mem_cap: CapId,
    pub iova: u64,
    pub len: u64,
    pub is_write: bool,
}

impl SgElement {
    pub const EMPTY: Self = Self {
        mem_cap: CAP_NONE,
        iova: 0,
        len: 0,
        is_write: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WdfRequestDesc {
    pub queue_id: u32,
    pub kind: WdfRequestKind,
    pub ioctl_code: u32,
    pub buf_cap: CapId,
    pub buf_len: u64,
    pub sg_count: usize,
    pub sg_list: [SgElement; MAX_SG_ELEMENTS],
}

impl WdfRequestDesc {
    pub const fn empty() -> Self {
        Self {
            queue_id: 0,
            kind: WdfRequestKind::Read,
            ioctl_code: 0,
            buf_cap: CAP_NONE,
            buf_len: 0,
            sg_count: 0,
            sg_list: [SgElement::EMPTY; MAX_SG_ELEMENTS],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslatedDispatch {
    pub request_id: u64,
    pub ipc_msg: IpcMsg,
    pub iommu_req_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompartmentCleanupReport {
    pub new_generation: u64,
    pub aborted_requests: usize,
    pub unmapped_iovas: usize,
    pub disabled_queues: usize,
}

#[derive(Clone, Copy, Debug)]
struct WdfQueue {
    active: bool,
    id: u32,
    generation: u64,
    max_inflight: u16,
    inflight: u16,
}

impl WdfQueue {
    const EMPTY: Self = Self {
        active: false,
        id: 0,
        generation: 0,
        max_inflight: 0,
        inflight: 0,
    };
}

#[derive(Clone, Copy, Debug)]
struct WdfRequestSlot {
    state: WdfRequestState,
    request_id: u64,
    generation: u64,
    desc: WdfRequestDesc,
    mapped_iovas: [u64; MAX_SG_ELEMENTS],
    mapped_count: usize,
    status: i32,
    bytes_transferred: u64,
}

impl WdfRequestSlot {
    const EMPTY: Self = Self {
        state: WdfRequestState::Empty,
        request_id: 0,
        generation: 0,
        desc: WdfRequestDesc::empty(),
        mapped_iovas: [0; MAX_SG_ELEMENTS],
        mapped_count: 0,
        status: 0,
        bytes_transferred: 0,
    };
}

fn validate_sg_list(list: &[SgElement]) -> Result<(), WdfError> {
    let mask = WIN10_PAGE_SIZE - 1;
    let mut i = 0usize;
    while i < list.len() {
        let el = &list[i];
        if el.mem_cap == CAP_NONE {
            return Err(WdfError::InvalidCap);
        }
        if el.len == 0 {
            return Err(WdfError::InvalidLength);
        }
        if ((el.iova | el.len) & mask) != 0 {
            return Err(WdfError::Misaligned);
        }
        let end = el.iova.checked_add(el.len).ok_or(WdfError::Overflow)?;
        let mut j = 0usize;
        while j < i {
            let prev = &list[j];
            let prev_end = prev.iova + prev.len;
            if el.iova < prev_end && prev.iova < end {
                return Err(WdfError::InvalidRequest);
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}

/// Bounded WDF/IRP queue host translating driver I/O + SG-DMA into `IommuMapReq` and capability IPC.
#[derive(Clone, Debug)]
pub struct WdfCompartmentHost {
    generation: u64,
    domain_cap: CapId,
    ep_cap: CapId,
    faulted: bool,
    next_queue_id: u32,
    next_request_id: u64,
    queues: [WdfQueue; MAX_WDF_QUEUES],
    requests: [WdfRequestSlot; MAX_WDF_REQUESTS],
}

impl WdfCompartmentHost {
    pub const fn new(domain_cap: CapId, ep_cap: CapId) -> Self {
        Self {
            generation: 1,
            domain_cap,
            ep_cap,
            faulted: false,
            next_queue_id: 1,
            next_request_id: 1,
            queues: [WdfQueue::EMPTY; MAX_WDF_QUEUES],
            requests: [WdfRequestSlot::EMPTY; MAX_WDF_REQUESTS],
        }
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn is_faulted(&self) -> bool {
        self.faulted
    }

    pub const fn ep_cap(&self) -> CapId {
        self.ep_cap
    }

    pub fn create_queue(&mut self, max_inflight: u16) -> Result<u32, WdfError> {
        if self.faulted {
            return Err(WdfError::CompartmentFaulted);
        }
        if self.domain_cap == CAP_NONE || self.ep_cap == CAP_NONE {
            return Err(WdfError::InvalidCap);
        }
        if max_inflight == 0 {
            return Err(WdfError::InvalidRequest);
        }
        let slot = self
            .queues
            .iter_mut()
            .find(|q| !q.active)
            .ok_or(WdfError::CapacityExceeded)?;
        let id = self.next_queue_id;
        self.next_queue_id = self.next_queue_id.wrapping_add(1).max(1);
        *slot = WdfQueue {
            active: true,
            id,
            generation: self.generation,
            max_inflight,
            inflight: 0,
        };
        Ok(id)
    }

    pub fn submit_request(&mut self, desc: WdfRequestDesc) -> Result<u64, WdfError> {
        if self.faulted {
            return Err(WdfError::CompartmentFaulted);
        }
        if desc.buf_len > 0 && desc.buf_cap == CAP_NONE {
            return Err(WdfError::InvalidCap);
        }
        if desc.sg_count > MAX_SG_ELEMENTS {
            return Err(WdfError::CapacityExceeded);
        }
        if !self
            .queues
            .iter()
            .any(|q| q.active && q.id == desc.queue_id && q.generation == self.generation)
        {
            return Err(WdfError::NotFound);
        }
        validate_sg_list(&desc.sg_list[..desc.sg_count])?;

        let slot = self
            .requests
            .iter_mut()
            .find(|r| r.state == WdfRequestState::Empty)
            .ok_or(WdfError::CapacityExceeded)?;
        let req_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        *slot = WdfRequestSlot {
            state: WdfRequestState::Queued,
            request_id: req_id,
            generation: self.generation,
            desc,
            mapped_iovas: [0; MAX_SG_ELEMENTS],
            mapped_count: 0,
            status: 0,
            bytes_transferred: 0,
        };
        Ok(req_id)
    }

    pub fn dispatch_next(
        &mut self,
        out_iommu_reqs: &mut [IommuMapReq],
    ) -> Result<TranslatedDispatch, WdfError> {
        if self.faulted {
            return Err(WdfError::CompartmentFaulted);
        }
        if self.domain_cap == CAP_NONE || self.ep_cap == CAP_NONE {
            return Err(WdfError::InvalidCap);
        }
        let req_idx = self
            .requests
            .iter()
            .position(|r| r.state == WdfRequestState::Queued && r.generation == self.generation)
            .ok_or(WdfError::NotFound)?;

        let qid = self.requests[req_idx].desc.queue_id;
        let q_idx = self
            .queues
            .iter()
            .position(|q| q.active && q.id == qid && q.generation == self.generation)
            .ok_or(WdfError::NotFound)?;
        if self.queues[q_idx].inflight >= self.queues[q_idx].max_inflight {
            return Err(WdfError::QueueBusy);
        }

        let sg_count = self.requests[req_idx].desc.sg_count;
        if out_iommu_reqs.len() < sg_count {
            return Err(WdfError::CapacityExceeded);
        }

        let mut i = 0usize;
        while i < sg_count {
            let sg = &self.requests[req_idx].desc.sg_list[i];
            let rights = if sg.is_write {
                CapRights::READ.union(CapRights::WRITE).union(CapRights::DMA)
            } else {
                CapRights::READ.union(CapRights::DMA)
            };
            if rights.violates_wx() {
                return Err(WdfError::WxViolation);
            }
            out_iommu_reqs[i] = IommuMapReq {
                domain_cap: self.domain_cap,
                mem_cap: sg.mem_cap,
                iova: sg.iova,
                len: sg.len,
                rights,
                _pad: 0,
            };
            self.requests[req_idx].mapped_iovas[i] = sg.iova;
            i += 1;
        }
        self.requests[req_idx].mapped_count = sg_count;
        self.requests[req_idx].state = WdfRequestState::InFlight;
        self.queues[q_idx].inflight += 1;

        let desc = &self.requests[req_idx].desc;
        let opcode = match desc.kind {
            WdfRequestKind::Read => WDF_IPC_READ,
            WdfRequestKind::Write => WDF_IPC_WRITE,
            WdfRequestKind::DeviceIoControl => WDF_IPC_IOCTL,
        };
        let first_iova = if sg_count > 0 { desc.sg_list[0].iova } else { 0 };
        let ipc_msg = IpcMsg {
            regs: [
                opcode,
                self.requests[req_idx].request_id,
                desc.ioctl_code as u64,
                desc.buf_len,
                sg_count as u64,
                first_iova,
            ],
            caps: [desc.buf_cap, CAP_NONE],
        };

        Ok(TranslatedDispatch {
            request_id: self.requests[req_idx].request_id,
            ipc_msg,
            iommu_req_count: sg_count,
        })
    }

    pub fn complete_request(
        &mut self,
        request_id: u64,
        status: i32,
        bytes_transferred: u64,
        out_unmap_iovas: &mut [u64],
    ) -> Result<usize, WdfError> {
        let req_idx = self
            .requests
            .iter()
            .position(|r| r.state == WdfRequestState::InFlight && r.request_id == request_id)
            .ok_or(WdfError::NotFound)?;

        let qid = self.requests[req_idx].desc.queue_id;
        if let Some(q) = self.queues.iter_mut().find(|q| q.active && q.id == qid) {
            q.inflight = q.inflight.saturating_sub(1);
        }

        let n = self.requests[req_idx].mapped_count;
        let mut i = 0usize;
        while i < n && i < out_unmap_iovas.len() {
            out_unmap_iovas[i] = self.requests[req_idx].mapped_iovas[i];
            i += 1;
        }
        self.requests[req_idx].status = status;
        self.requests[req_idx].bytes_transferred = bytes_transferred;
        self.requests[req_idx].state = WdfRequestState::Completed;
        Ok(n)
    }

    pub fn take_completed(&mut self, request_id: u64) -> Option<(i32, u64)> {
        let slot = self
            .requests
            .iter_mut()
            .find(|r| r.state == WdfRequestState::Completed && r.request_id == request_id)?;
        let out = (slot.status, slot.bytes_transferred);
        *slot = WdfRequestSlot::EMPTY;
        Some(out)
    }

    pub fn on_compartment_fault(&mut self, out_unmap_iovas: &mut [u64]) -> CompartmentCleanupReport {
        let mut aborted_requests = 0usize;
        let mut unmapped_iovas = 0usize;
        let mut disabled_queues = 0usize;

        for req in &mut self.requests {
            if matches!(
                req.state,
                WdfRequestState::Queued | WdfRequestState::InFlight | WdfRequestState::Completed
            ) {
                let mut i = 0usize;
                while i < req.mapped_count {
                    if unmapped_iovas < out_unmap_iovas.len() {
                        out_unmap_iovas[unmapped_iovas] = req.mapped_iovas[i];
                    }
                    unmapped_iovas += 1;
                    i += 1;
                }
                if req.state != WdfRequestState::Completed {
                    aborted_requests += 1;
                }
                *req = WdfRequestSlot::EMPTY;
            }
        }
        for q in &mut self.queues {
            if q.active {
                *q = WdfQueue::EMPTY;
                disabled_queues += 1;
            }
        }
        self.faulted = true;
        self.generation = self.generation.saturating_add(1);
        CompartmentCleanupReport {
            new_generation: self.generation,
            aborted_requests,
            unmapped_iovas,
            disabled_queues,
        }
    }

    pub fn restart_compartment(
        &mut self,
        new_domain_cap: CapId,
        new_ep_cap: CapId,
    ) -> Result<u64, WdfError> {
        if new_domain_cap == CAP_NONE || new_ep_cap == CAP_NONE {
            return Err(WdfError::InvalidCap);
        }
        self.domain_cap = new_domain_cap;
        self.ep_cap = new_ep_cap;
        self.faulted = false;
        Ok(self.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sg(cap: u32, iova: u64, len: u64, is_write: bool) -> SgElement {
        SgElement {
            mem_cap: CapId(cap),
            iova,
            len,
            is_write,
        }
    }

    #[test]
    fn translates_wdf_read_ioctl_sg_into_iommu_and_ipc_and_recovers_on_fault() {
        let mut host = WdfCompartmentHost::new(CapId(10), CapId(20));
        let qid = host.create_queue(4).expect("create queue");

        let mut sg = [SgElement::EMPTY; MAX_SG_ELEMENTS];
        sg[0] = mk_sg(31, 0x1000_0000, 4096, true);
        sg[1] = mk_sg(32, 0x1000_2000, 8192, false);

        let req_id = host
            .submit_request(WdfRequestDesc {
                queue_id: qid,
                kind: WdfRequestKind::DeviceIoControl,
                ioctl_code: 0x0022_2004,
                buf_cap: CapId(30),
                buf_len: 12288,
                sg_count: 2,
                sg_list: sg,
            })
            .expect("submit ioctl");

        let mut iommu_reqs = [IommuMapReq::default(); 8];
        let disp = host.dispatch_next(&mut iommu_reqs).expect("dispatch");
        assert_eq!(disp.request_id, req_id);
        assert_eq!(disp.iommu_req_count, 2);
        assert_eq!(disp.ipc_msg.regs[0], WDF_IPC_IOCTL);
        assert_eq!(disp.ipc_msg.regs[2], 0x0022_2004);
        assert_eq!(disp.ipc_msg.caps, [CapId(30), CAP_NONE]);
        assert_eq!(iommu_reqs[0].domain_cap, CapId(10));
        assert_eq!(iommu_reqs[0].iova, 0x1000_0000);
        assert!(!iommu_reqs[0].rights.violates_wx());
        assert!(iommu_reqs[0].rights.contains(CapRights::WRITE));
        assert!(!iommu_reqs[1].rights.contains(CapRights::WRITE));

        let mut unmap = [0u64; 8];
        let unmap_n = host
            .complete_request(req_id, 0, 12288, &mut unmap)
            .expect("complete");
        assert_eq!(unmap_n, 2);
        assert_eq!(&unmap[..2], &[0x1000_0000, 0x1000_2000]);
        assert_eq!(host.take_completed(req_id), Some((0, 12288)));

        // Submit second request, leave in-flight, and crash compartment.
        let mut sg2 = [SgElement::EMPTY; MAX_SG_ELEMENTS];
        sg2[0] = mk_sg(41, 0x2000_0000, 4096, true);
        let req2 = host
            .submit_request(WdfRequestDesc {
                queue_id: qid,
                kind: WdfRequestKind::Read,
                ioctl_code: 0,
                buf_cap: CapId(40),
                buf_len: 4096,
                sg_count: 1,
                sg_list: sg2,
            })
            .expect("submit read");
        assert_eq!(
            host.dispatch_next(&mut iommu_reqs).expect("dispatch2").request_id,
            req2
        );

        let report = host.on_compartment_fault(&mut unmap);
        assert_eq!(report.new_generation, 2);
        assert_eq!(report.aborted_requests, 1);
        assert_eq!(report.unmapped_iovas, 1);
        assert_eq!(report.disabled_queues, 1);
        assert_eq!(unmap[0], 0x2000_0000);
        assert!(host.is_faulted());

        assert_eq!(
            host.create_queue(1),
            Err(WdfError::CompartmentFaulted)
        );
        assert_eq!(
            host.restart_compartment(CapId(11), CapId(21)),
            Ok(2)
        );
        assert!(!host.is_faulted());
        assert!(host.create_queue(2).is_ok());
    }

    #[test]
    fn rejects_misaligned_overlapping_and_cap_none_sg_lists() {
        let mut host = WdfCompartmentHost::new(CapId(1), CapId(2));
        let qid = host.create_queue(2).expect("queue");

        let mut sg_bad = [SgElement::EMPTY; MAX_SG_ELEMENTS];
        sg_bad[0] = mk_sg(5, 0x1000_0004, 4096, false);
        assert_eq!(
            host.submit_request(WdfRequestDesc {
                queue_id: qid,
                kind: WdfRequestKind::Write,
                ioctl_code: 0,
                buf_cap: CapId(6),
                buf_len: 4096,
                sg_count: 1,
                sg_list: sg_bad,
            }),
            Err(WdfError::Misaligned)
        );

        let mut sg_ov = [SgElement::EMPTY; MAX_SG_ELEMENTS];
        sg_ov[0] = mk_sg(5, 0x1000_0000, 8192, false);
        sg_ov[1] = mk_sg(6, 0x1000_1000, 4096, false);
        assert_eq!(
            host.submit_request(WdfRequestDesc {
                queue_id: qid,
                kind: WdfRequestKind::Write,
                ioctl_code: 0,
                buf_cap: CapId(6),
                buf_len: 12288,
                sg_count: 2,
                sg_list: sg_ov,
            }),
            Err(WdfError::InvalidRequest)
        );
    }
}
