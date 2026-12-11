#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

use g_0s_abi::{CapId, CapRights, GpuBufDesc, CAP_NONE};

g_0s_abi::declare_component_meta!(
    CapRights::SEND.bits() | CapRights::RECV.bits() | CapRights::SIGNAL.bits(),
    128
);

pub const MAX_GPU_BUFS: usize = 64;
pub const MAX_PENDING_FENCES: usize = 64;
pub const MAX_GPU_CONTEXTS: usize = 32;
pub const MAX_FB_DIM: u32 = 16_384;
pub const MAX_GPU_BUF_BYTES: u64 = 256 * 1024 * 1024;

/// Constructs a standard Linux DRM FourCC format code.
pub const fn drm_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

pub const DRM_FORMAT_XRGB8888: u32 = drm_fourcc(b'X', b'R', b'2', b'4');
pub const DRM_FORMAT_ARGB8888: u32 = drm_fourcc(b'A', b'R', b'2', b'4');
pub const DRM_FORMAT_NV12: u32 = drm_fourcc(b'N', b'V', b'1', b'2');

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuHostError {
    InvalidCap,
    UnsupportedFormat,
    InvalidDimensions,
    InvalidStride,
    SizeOverflow,
    DuplicateHandle,
    CapacityExceeded,
    NotFound,
    OwnershipDenied,
    ContextInvalidated,
    NonMonotonicFence,
    InvalidCommand,
}

/// Validates a `GpuBufDesc` and returns its exact required backing size in bytes.
pub fn validate_gpu_buf_desc(desc: &GpuBufDesc) -> Result<u64, GpuHostError> {
    if desc.mem_cap == CAP_NONE {
        return Err(GpuHostError::InvalidCap);
    }
    if desc.width == 0 || desc.height == 0 {
        return Err(GpuHostError::InvalidDimensions);
    }
    match desc.format {
        DRM_FORMAT_XRGB8888 | DRM_FORMAT_ARGB8888 => {
            let min_stride = desc
                .width
                .checked_mul(4)
                .ok_or(GpuHostError::SizeOverflow)?;
            if desc.stride < min_stride || (desc.stride & 3) != 0 {
                return Err(GpuHostError::InvalidStride);
            }
            if desc.width > MAX_FB_DIM || desc.height > MAX_FB_DIM {
                return Err(GpuHostError::InvalidDimensions);
            }
            let total = (desc.stride as u64)
                .checked_mul(desc.height as u64)
                .ok_or(GpuHostError::SizeOverflow)?;
            if total == 0 || total > MAX_GPU_BUF_BYTES {
                return Err(GpuHostError::SizeOverflow);
            }
            Ok(total)
        }
        DRM_FORMAT_NV12 => {
            if (desc.width & 1) != 0 || (desc.height & 1) != 0 {
                return Err(GpuHostError::InvalidDimensions);
            }
            if desc.stride < desc.width || (desc.stride & 1) != 0 {
                return Err(GpuHostError::InvalidStride);
            }
            if desc.width > MAX_FB_DIM || desc.height > MAX_FB_DIM {
                return Err(GpuHostError::InvalidDimensions);
            }
            let y_plane = (desc.stride as u64)
                .checked_mul(desc.height as u64)
                .ok_or(GpuHostError::SizeOverflow)?;
            let uv_plane = (desc.stride as u64)
                .checked_mul((desc.height / 2) as u64)
                .ok_or(GpuHostError::SizeOverflow)?;
            let total = y_plane
                .checked_add(uv_plane)
                .ok_or(GpuHostError::SizeOverflow)?;
            if total == 0 || total > MAX_GPU_BUF_BYTES {
                return Err(GpuHostError::SizeOverflow);
            }
            Ok(total)
        }
        _ => Err(GpuHostError::UnsupportedFormat),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuBufEntry {
    pub id: u32,
    owner_space: u32,
    pub generation: u64,
    pub desc: GpuBufDesc,
    pub byte_size: u64,
    active: bool,
}

impl GpuBufEntry {
    const EMPTY: Self = Self {
        id: 0,
        owner_space: 0,
        generation: 0,
        desc: GpuBufDesc {
            mem_cap: CAP_NONE,
            width: 0,
            height: 0,
            stride: 0,
            format: 0,
            modifier: 0,
        },
        byte_size: 0,
        active: false,
    };

    /// Immutable owner compartment / space identifier.
    pub const fn owner_space(&self) -> u32 {
        self.owner_space
    }
}

/// Validates and tracks zero-copy `GpuBufDesc` handles with immutable capability ownership.
#[derive(Clone, Debug)]
pub struct GpuBufRegistry {
    slots: [GpuBufEntry; MAX_GPU_BUFS],
    next_id: u32,
}

impl GpuBufRegistry {
    pub const fn new() -> Self {
        Self {
            slots: [GpuBufEntry::EMPTY; MAX_GPU_BUFS],
            next_id: 1,
        }
    }

    pub fn register(
        &mut self,
        owner_space: u32,
        generation: u64,
        desc: GpuBufDesc,
    ) -> Result<u32, GpuHostError> {
        let byte_size = validate_gpu_buf_desc(&desc)?;
        if self
            .slots
            .iter()
            .any(|s| s.active && s.desc.mem_cap == desc.mem_cap)
        {
            return Err(GpuHostError::DuplicateHandle);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| !s.active)
            .ok_or(GpuHostError::CapacityExceeded)?;
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        *slot = GpuBufEntry {
            id,
            owner_space,
            generation,
            desc,
            byte_size,
            active: true,
        };
        Ok(id)
    }

    pub fn get(&self, id: u32) -> Option<&GpuBufEntry> {
        self.slots.iter().find(|s| s.active && s.id == id)
    }

    pub fn lookup_for_owner(
        &self,
        id: u32,
        owner_space: u32,
    ) -> Result<&GpuBufEntry, GpuHostError> {
        let entry = self.get(id).ok_or(GpuHostError::NotFound)?;
        if entry.owner_space != owner_space {
            return Err(GpuHostError::OwnershipDenied);
        }
        Ok(entry)
    }

    pub fn unregister(&mut self, id: u32, owner_space: u32) -> Result<GpuBufDesc, GpuHostError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.id == id)
            .ok_or(GpuHostError::NotFound)?;
        if slot.owner_space != owner_space {
            return Err(GpuHostError::OwnershipDenied);
        }
        let desc = slot.desc;
        *slot = GpuBufEntry::EMPTY;
        Ok(desc)
    }

    pub fn invalidate_generation(&mut self, crashed_generation: u64) -> usize {
        let mut removed = 0usize;
        for slot in &mut self.slots {
            if slot.active && slot.generation == crashed_generation {
                *slot = GpuBufEntry::EMPTY;
                removed += 1;
            }
        }
        removed
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }
}

impl Default for GpuBufRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FenceSlot {
    active: bool,
    seq: u64,
    notify_cap: CapId,
    faulted: bool,
}

impl FenceSlot {
    const EMPTY: Self = Self {
        active: false,
        seq: 0,
        notify_cap: CAP_NONE,
        faulted: false,
    };
}

/// Monotonic 64-bit sync-point timeline backed by `CapId` notification handles.
#[derive(Clone, Debug)]
pub struct FenceTimeline {
    completed_seq: u64,
    next_seq: u64,
    last_error_code: u32,
    pending: [FenceSlot; MAX_PENDING_FENCES],
}

impl FenceTimeline {
    pub const fn new() -> Self {
        Self {
            completed_seq: 0,
            next_seq: 1,
            last_error_code: 0,
            pending: [FenceSlot::EMPTY; MAX_PENDING_FENCES],
        }
    }

    pub const fn completed_seq(&self) -> u64 {
        self.completed_seq
    }

    pub const fn last_error_code(&self) -> u32 {
        self.last_error_code
    }

    pub fn pending_count(&self) -> usize {
        self.pending.iter().filter(|f| f.active).count()
    }

    pub const fn is_signaled(&self, seq: u64) -> bool {
        seq > 0 && seq <= self.completed_seq
    }

    pub fn enqueue(&mut self, notify_cap: CapId) -> Result<u64, GpuHostError> {
        if notify_cap == CAP_NONE {
            return Err(GpuHostError::InvalidCap);
        }
        let slot = self
            .pending
            .iter_mut()
            .find(|f| !f.active)
            .ok_or(GpuHostError::CapacityExceeded)?;
        let seq = self.next_seq;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(GpuHostError::SizeOverflow)?;
        *slot = FenceSlot {
            active: true,
            seq,
            notify_cap,
            faulted: false,
        };
        Ok(seq)
    }

    /// Advances timeline to `seq`, collecting every newly satisfied `CapId` into `out_notifies`.
    pub fn signal(&mut self, seq: u64, out_notifies: &mut [CapId]) -> Result<usize, GpuHostError> {
        if seq < self.completed_seq || seq >= self.next_seq {
            return Err(GpuHostError::NonMonotonicFence);
        }
        self.completed_seq = seq;
        let mut count = 0usize;
        for slot in &mut self.pending {
            if slot.active && slot.seq <= seq {
                if count < out_notifies.len() {
                    out_notifies[count] = slot.notify_cap;
                }
                count += 1;
                *slot = FenceSlot::EMPTY;
            }
        }
        Ok(count)
    }

    /// Faults and releases all pending fences on GPU compartment crash so waiters never deadlock.
    pub fn signal_all_error(&mut self, error_code: u32, out_notifies: &mut [CapId]) -> usize {
        self.last_error_code = error_code;
        let mut count = 0usize;
        let mut max_faulted = self.completed_seq;
        for slot in &mut self.pending {
            if slot.active {
                if slot.seq > max_faulted {
                    max_faulted = slot.seq;
                }
                if count < out_notifies.len() {
                    out_notifies[count] = slot.notify_cap;
                }
                count += 1;
                *slot = FenceSlot::EMPTY;
            }
        }
        self.completed_seq = max_faulted;
        count
    }

    pub fn clear_error(&mut self) {
        self.last_error_code = 0;
    }
}

impl Default for FenceTimeline {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeContext {
    pub ctx_id: u32,
    pub client_space: u32,
    pub ring_cap: CapId,
    pub notify_cap: CapId,
    pub generation: u64,
    pub submitted_cmds: u64,
    active: bool,
}

impl NativeContext {
    const EMPTY: Self = Self {
        ctx_id: 0,
        client_space: 0,
        ring_cap: CAP_NONE,
        notify_cap: CAP_NONE,
        generation: 0,
        submitted_cmds: 0,
        active: false,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmdSubmit {
    pub ctx_id: u32,
    pub buf_id: u32,
    pub cmd_bytes: u32,
    pub release_fence: CapId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrashReport {
    pub new_generation: u64,
    pub invalidated_contexts: usize,
    pub invalidated_buffers: usize,
    pub faulted_fences: usize,
}

/// Fixed-capacity DRM Native Context host with generation-tracked crash invalidation.
#[derive(Clone, Debug)]
pub struct NativeContextHost {
    contexts: [NativeContext; MAX_GPU_CONTEXTS],
    next_ctx_id: u32,
    compartment_gen: u64,
    pub buffers: GpuBufRegistry,
    pub timeline: FenceTimeline,
}

impl NativeContextHost {
    pub const fn new() -> Self {
        Self {
            contexts: [NativeContext::EMPTY; MAX_GPU_CONTEXTS],
            next_ctx_id: 1,
            compartment_gen: 1,
            buffers: GpuBufRegistry::new(),
            timeline: FenceTimeline::new(),
        }
    }

    pub const fn generation(&self) -> u64 {
        self.compartment_gen
    }

    pub fn active_context_count(&self) -> usize {
        self.contexts.iter().filter(|c| c.active).count()
    }

    pub fn create_context(
        &mut self,
        client_space: u32,
        ring_cap: CapId,
        notify_cap: CapId,
    ) -> Result<u32, GpuHostError> {
        if ring_cap == CAP_NONE || notify_cap == CAP_NONE {
            return Err(GpuHostError::InvalidCap);
        }
        let slot = self
            .contexts
            .iter_mut()
            .find(|c| !c.active)
            .ok_or(GpuHostError::CapacityExceeded)?;
        let ctx_id = self.next_ctx_id;
        self.next_ctx_id = self.next_ctx_id.wrapping_add(1).max(1);
        *slot = NativeContext {
            ctx_id,
            client_space,
            ring_cap,
            notify_cap,
            generation: self.compartment_gen,
            submitted_cmds: 0,
            active: true,
        };
        Ok(ctx_id)
    }

    pub fn destroy_context(&mut self, ctx_id: u32, client_space: u32) -> Result<(), GpuHostError> {
        let slot = self
            .contexts
            .iter_mut()
            .find(|c| c.active && c.ctx_id == ctx_id)
            .ok_or(GpuHostError::NotFound)?;
        if slot.client_space != client_space {
            return Err(GpuHostError::OwnershipDenied);
        }
        *slot = NativeContext::EMPTY;
        Ok(())
    }

    pub fn register_buffer(
        &mut self,
        client_space: u32,
        desc: GpuBufDesc,
    ) -> Result<u32, GpuHostError> {
        self.buffers
            .register(client_space, self.compartment_gen, desc)
    }

    pub fn submit_command(
        &mut self,
        client_space: u32,
        sub: CmdSubmit,
    ) -> Result<u64, GpuHostError> {
        if sub.cmd_bytes == 0 {
            return Err(GpuHostError::InvalidCommand);
        }
        let ctx_idx = self
            .contexts
            .iter()
            .position(|c| c.ctx_id == sub.ctx_id)
            .ok_or(GpuHostError::NotFound)?;
        let ctx = self.contexts[ctx_idx];
        if !ctx.active || ctx.generation != self.compartment_gen {
            return Err(GpuHostError::ContextInvalidated);
        }
        if ctx.client_space != client_space {
            return Err(GpuHostError::OwnershipDenied);
        }
        let buf = self.buffers.lookup_for_owner(sub.buf_id, client_space)?;
        if buf.generation != self.compartment_gen {
            return Err(GpuHostError::ContextInvalidated);
        }
        let seq = self.timeline.enqueue(sub.release_fence)?;
        self.contexts[ctx_idx].submitted_cmds =
            self.contexts[ctx_idx].submitted_cmds.saturating_add(1);
        Ok(seq)
    }

    pub fn complete_fence(
        &mut self,
        seq: u64,
        out_notifies: &mut [CapId],
    ) -> Result<usize, GpuHostError> {
        self.timeline.signal(seq, out_notifies)
    }

    /// Handles GPU driver compartment crash/respawn: invalidates all active contexts and buffers
    /// from the crashed generation, signals error fences for all waiting clients, and bumps generation.
    pub fn on_compartment_crash(
        &mut self,
        error_code: u32,
        out_notifies: &mut [CapId],
    ) -> CrashReport {
        let crashed_gen = self.compartment_gen;
        let mut invalidated_contexts = 0usize;
        for ctx in &mut self.contexts {
            if ctx.active {
                ctx.active = false;
                invalidated_contexts += 1;
            }
        }
        let invalidated_buffers = self.buffers.invalidate_generation(crashed_gen);
        let faulted_fences = self.timeline.signal_all_error(error_code, out_notifies);
        self.compartment_gen = self.compartment_gen.saturating_add(1);
        CrashReport {
            new_generation: self.compartment_gen,
            invalidated_contexts,
            invalidated_buffers,
            faulted_fences,
        }
    }
}

impl Default for NativeContextHost {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn xrgb_desc(cap: u32, w: u32, h: u32, stride: u32) -> GpuBufDesc {
        GpuBufDesc {
            mem_cap: CapId(cap),
            width: w,
            height: h,
            stride,
            format: DRM_FORMAT_XRGB8888,
            modifier: 0,
        }
    }

    #[test]
    fn gpu_buf_registry_validates_formats_and_immutable_ownership() {
        let mut reg = GpuBufRegistry::new();
        let id_xrgb = reg
            .register(10, 1, xrgb_desc(1, 1920, 1080, 1920 * 4))
            .expect("valid XRGB8888");
        let id_argb = reg
            .register(
                10,
                1,
                GpuBufDesc {
                    mem_cap: CapId(2),
                    width: 640,
                    height: 480,
                    stride: 640 * 4,
                    format: DRM_FORMAT_ARGB8888,
                    modifier: 1,
                },
            )
            .expect("valid ARGB8888");
        let id_nv12 = reg
            .register(
                20,
                1,
                GpuBufDesc {
                    mem_cap: CapId(3),
                    width: 1280,
                    height: 720,
                    stride: 1280,
                    format: DRM_FORMAT_NV12,
                    modifier: 0,
                },
            )
            .expect("valid NV12");

        assert_eq!(reg.active_count(), 3);
        assert_eq!(reg.get(id_xrgb).unwrap().byte_size, 1920 * 1080 * 4);
        assert_eq!(reg.get(id_argb).unwrap().owner_space(), 10);
        assert_eq!(reg.get(id_nv12).unwrap().byte_size, 1280 * 720 * 3 / 2);

        // Duplicate backing capability rejected.
        assert_eq!(
            reg.register(10, 1, xrgb_desc(1, 64, 64, 256)),
            Err(GpuHostError::DuplicateHandle)
        );
        // Immutable ownership enforced on lookup and unregister.
        assert_eq!(
            reg.lookup_for_owner(id_nv12, 10),
            Err(GpuHostError::OwnershipDenied)
        );
        assert_eq!(
            reg.unregister(id_nv12, 10),
            Err(GpuHostError::OwnershipDenied)
        );
        assert!(reg.unregister(id_nv12, 20).is_ok());
        assert_eq!(reg.active_count(), 2);
    }

    #[test]
    fn gpu_buf_validation_rejects_invalid_formats_strides_and_overflow() {
        // Invalid cap
        assert_eq!(
            validate_gpu_buf_desc(&GpuBufDesc {
                mem_cap: CAP_NONE,
                width: 64,
                height: 64,
                stride: 256,
                format: DRM_FORMAT_XRGB8888,
                modifier: 0,
            }),
            Err(GpuHostError::InvalidCap)
        );
        // Unsupported FourCC
        assert_eq!(
            validate_gpu_buf_desc(&GpuBufDesc {
                mem_cap: CapId(1),
                width: 64,
                height: 64,
                stride: 256,
                format: drm_fourcc(b'B', b'A', b'D', b'0'),
                modifier: 0,
            }),
            Err(GpuHostError::UnsupportedFormat)
        );
        // Width * 4 overflow
        assert_eq!(
            validate_gpu_buf_desc(&xrgb_desc(1, u32::MAX, 4, u32::MAX)),
            Err(GpuHostError::SizeOverflow)
        );
        // Stride * height exceeds safe ceiling / overflow
        assert_eq!(
            validate_gpu_buf_desc(&xrgb_desc(1, 16_384, 16_384, 16_384 * 4)),
            Err(GpuHostError::SizeOverflow)
        );
        // Too-small stride
        assert_eq!(
            validate_gpu_buf_desc(&xrgb_desc(1, 640, 480, 640 * 4 - 4)),
            Err(GpuHostError::InvalidStride)
        );
        // Odd NV12 height
        assert_eq!(
            validate_gpu_buf_desc(&GpuBufDesc {
                mem_cap: CapId(2),
                width: 640,
                height: 481,
                stride: 640,
                format: DRM_FORMAT_NV12,
                modifier: 0,
            }),
            Err(GpuHostError::InvalidDimensions)
        );
    }

    #[test]
    fn fence_timeline_signals_monotonically_and_rejects_regression() {
        let mut tl = FenceTimeline::new();
        let s1 = tl.enqueue(CapId(101)).expect("seq 1");
        let s2 = tl.enqueue(CapId(102)).expect("seq 2");
        let s3 = tl.enqueue(CapId(103)).expect("seq 3");
        assert_eq!((s1, s2, s3), (1, 2, 3));
        assert_eq!(tl.pending_count(), 3);

        let mut woke = [CAP_NONE; 8];
        let n = tl.signal(2, &mut woke).expect("signal up to 2");
        assert_eq!(n, 2);
        assert_eq!(&woke[..2], &[CapId(101), CapId(102)]);
        assert!(tl.is_signaled(1));
        assert!(tl.is_signaled(2));
        assert!(!tl.is_signaled(3));

        // Regression or signaling unallocated future sequence rejected.
        assert_eq!(
            tl.signal(1, &mut woke),
            Err(GpuHostError::NonMonotonicFence)
        );
        assert_eq!(
            tl.signal(99, &mut woke),
            Err(GpuHostError::NonMonotonicFence)
        );
    }

    #[test]
    fn native_context_host_invalidates_and_faults_fences_on_compartment_crash() {
        let mut host = NativeContextHost::new();
        assert_eq!(host.generation(), 1);

        let ctx_a = host
            .create_context(10, CapId(1), CapId(2))
            .expect("create ctx_a");
        let ctx_b = host
            .create_context(20, CapId(3), CapId(4))
            .expect("create ctx_b");
        let buf_a = host
            .register_buffer(10, xrgb_desc(50, 800, 600, 800 * 4))
            .expect("reg buf_a");
        let buf_b = host
            .register_buffer(20, xrgb_desc(51, 800, 600, 800 * 4))
            .expect("reg buf_b");

        let seq_a = host
            .submit_command(
                10,
                CmdSubmit {
                    ctx_id: ctx_a,
                    buf_id: buf_a,
                    cmd_bytes: 512,
                    release_fence: CapId(201),
                },
            )
            .expect("submit a");
        let seq_b = host
            .submit_command(
                20,
                CmdSubmit {
                    ctx_id: ctx_b,
                    buf_id: buf_b,
                    cmd_bytes: 256,
                    release_fence: CapId(202),
                },
            )
            .expect("submit b");
        assert_eq!((seq_a, seq_b), (1, 2));

        // Simulate GPU driver compartment crash.
        let mut woke = [CAP_NONE; 8];
        let report = host.on_compartment_crash(0xE001, &mut woke);
        assert_eq!(report.new_generation, 2);
        assert_eq!(report.invalidated_contexts, 2);
        assert_eq!(report.invalidated_buffers, 2);
        assert_eq!(report.faulted_fences, 2);
        assert_eq!(&woke[..2], &[CapId(201), CapId(202)]);
        assert_eq!(host.active_context_count(), 0);
        assert_eq!(host.timeline.last_error_code(), 0xE001);

        // Stale context submission must fail with ContextInvalidated.
        assert_eq!(
            host.submit_command(
                10,
                CmdSubmit {
                    ctx_id: ctx_a,
                    buf_id: buf_a,
                    cmd_bytes: 128,
                    release_fence: CapId(203),
                },
            ),
            Err(GpuHostError::ContextInvalidated)
        );

        // Fresh generation after respawn works cleanly with monotonic fence seqs.
        host.timeline.clear_error();
        let ctx_new = host
            .create_context(10, CapId(5), CapId(6))
            .expect("new ctx after respawn");
        let buf_new = host
            .register_buffer(10, xrgb_desc(60, 640, 480, 640 * 4))
            .expect("new buf after respawn");
        let seq_new = host
            .submit_command(
                10,
                CmdSubmit {
                    ctx_id: ctx_new,
                    buf_id: buf_new,
                    cmd_bytes: 128,
                    release_fence: CapId(204),
                },
            )
            .expect("submit after respawn");
        assert_eq!(seq_new, 3);
    }
}
