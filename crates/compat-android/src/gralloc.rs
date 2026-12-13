use g_0s_abi::{CapId, CapRights, GpuBufDesc, CAP_NONE};

pub const MAX_FB_DIM: u32 = 16_384;
pub const MAX_GPU_BUF_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_NATIVE_CAPS: usize = 4;
pub const MAX_NATIVE_INTS: usize = 8;
pub const MAX_GRALLOC_BUFS: usize = 64;

pub const HAL_PIXEL_FORMAT_RGBA_8888: u32 = 1;
pub const HAL_PIXEL_FORMAT_RGBX_8888: u32 = 2;
pub const HAL_PIXEL_FORMAT_NV12: u32 = 0x11;
pub const HAL_PIXEL_FORMAT_YCBCR_420_888: u32 = 0x23;
pub const HAL_PIXEL_FORMAT_YCBCR_P010: u32 = 0x36;

pub const fn drm_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

pub const DRM_FORMAT_ABGR8888: u32 = drm_fourcc(b'A', b'B', b'2', b'4');
pub const DRM_FORMAT_XBGR8888: u32 = drm_fourcc(b'X', b'B', b'2', b'4');
pub const DRM_FORMAT_NV12: u32 = drm_fourcc(b'N', b'V', b'1', b'2');
pub const DRM_FORMAT_P010: u32 = drm_fourcc(b'P', b'0', b'1', b'0');

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrallocError {
    InvalidCap,
    InvalidRights,
    UnsupportedFormat,
    InvalidDimensions,
    InvalidStride,
    SizeOverflow,
    BackingTooSmall,
    InvalidHandle,
    DuplicateHandle,
    CapacityExceeded,
    NotFound,
    OwnershipDenied,
    InvalidFence,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HalPixelFormat {
    Rgba8888,
    Rgbx8888,
    Nv12,
    P010,
}

impl HalPixelFormat {
    pub const fn from_hal_u32(v: u32) -> Option<Self> {
        match v {
            HAL_PIXEL_FORMAT_RGBA_8888 => Some(Self::Rgba8888),
            HAL_PIXEL_FORMAT_RGBX_8888 => Some(Self::Rgbx8888),
            HAL_PIXEL_FORMAT_NV12 | HAL_PIXEL_FORMAT_YCBCR_420_888 => Some(Self::Nv12),
            HAL_PIXEL_FORMAT_YCBCR_P010 => Some(Self::P010),
            _ => None,
        }
    }

    pub const fn to_hal_u32(self) -> u32 {
        match self {
            Self::Rgba8888 => HAL_PIXEL_FORMAT_RGBA_8888,
            Self::Rgbx8888 => HAL_PIXEL_FORMAT_RGBX_8888,
            Self::Nv12 => HAL_PIXEL_FORMAT_NV12,
            Self::P010 => HAL_PIXEL_FORMAT_YCBCR_P010,
        }
    }

    pub const fn to_drm_fourcc(self) -> u32 {
        match self {
            Self::Rgba8888 => DRM_FORMAT_ABGR8888,
            Self::Rgbx8888 => DRM_FORMAT_XBGR8888,
            Self::Nv12 => DRM_FORMAT_NV12,
            Self::P010 => DRM_FORMAT_P010,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaneLayout {
    pub plane_count: u8,
    pub stride_bytes: u32,
    pub y_plane_bytes: u64,
    pub uv_plane_offset: u64,
    pub uv_plane_bytes: u64,
    pub total_bytes: u64,
}

pub fn compute_plane_layout(
    fmt: HalPixelFormat,
    width: u32,
    height: u32,
    pixel_stride: u32,
) -> Result<PlaneLayout, GrallocError> {
    if width == 0 || height == 0 || width > MAX_FB_DIM || height > MAX_FB_DIM {
        return Err(GrallocError::InvalidDimensions);
    }
    if pixel_stride < width {
        return Err(GrallocError::InvalidStride);
    }
    match fmt {
        HalPixelFormat::Rgba8888 | HalPixelFormat::Rgbx8888 => {
            let stride_bytes = pixel_stride
                .checked_mul(4)
                .ok_or(GrallocError::SizeOverflow)?;
            let total = (stride_bytes as u64)
                .checked_mul(height as u64)
                .ok_or(GrallocError::SizeOverflow)?;
            if total == 0 || total > MAX_GPU_BUF_BYTES {
                return Err(GrallocError::SizeOverflow);
            }
            Ok(PlaneLayout {
                plane_count: 1,
                stride_bytes,
                y_plane_bytes: total,
                uv_plane_offset: 0,
                uv_plane_bytes: 0,
                total_bytes: total,
            })
        }
        HalPixelFormat::Nv12 => {
            if (width & 1) != 0 || (height & 1) != 0 {
                return Err(GrallocError::InvalidDimensions);
            }
            if (pixel_stride & 1) != 0 {
                return Err(GrallocError::InvalidStride);
            }
            let stride_bytes = pixel_stride;
            let y_plane = (stride_bytes as u64)
                .checked_mul(height as u64)
                .ok_or(GrallocError::SizeOverflow)?;
            let uv_plane = (stride_bytes as u64)
                .checked_mul((height / 2) as u64)
                .ok_or(GrallocError::SizeOverflow)?;
            let total = y_plane
                .checked_add(uv_plane)
                .ok_or(GrallocError::SizeOverflow)?;
            if total == 0 || total > MAX_GPU_BUF_BYTES {
                return Err(GrallocError::SizeOverflow);
            }
            Ok(PlaneLayout {
                plane_count: 2,
                stride_bytes,
                y_plane_bytes: y_plane,
                uv_plane_offset: y_plane,
                uv_plane_bytes: uv_plane,
                total_bytes: total,
            })
        }
        HalPixelFormat::P010 => {
            if (width & 1) != 0 || (height & 1) != 0 {
                return Err(GrallocError::InvalidDimensions);
            }
            if (pixel_stride & 1) != 0 {
                return Err(GrallocError::InvalidStride);
            }
            let stride_bytes = pixel_stride
                .checked_mul(2)
                .ok_or(GrallocError::SizeOverflow)?;
            let y_plane = (stride_bytes as u64)
                .checked_mul(height as u64)
                .ok_or(GrallocError::SizeOverflow)?;
            let uv_plane = (stride_bytes as u64)
                .checked_mul((height / 2) as u64)
                .ok_or(GrallocError::SizeOverflow)?;
            let total = y_plane
                .checked_add(uv_plane)
                .ok_or(GrallocError::SizeOverflow)?;
            if total == 0 || total > MAX_GPU_BUF_BYTES {
                return Err(GrallocError::SizeOverflow);
            }
            Ok(PlaneLayout {
                plane_count: 2,
                stride_bytes,
                y_plane_bytes: y_plane,
                uv_plane_offset: y_plane,
                uv_plane_bytes: uv_plane,
                total_bytes: total,
            })
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BufferAllocSpec {
    pub mem_cap: CapId,
    pub mem_rights: CapRights,
    pub sync_fence: CapId,
    pub format: HalPixelFormat,
    pub width: u32,
    pub height: u32,
    pub pixel_stride: u32,
    pub backing_bytes: u64,
    pub modifier: u64,
}

/// Capability-backed Gralloc `NativeHandle` (replaces ambient `int fds[]` with `CapId` slots).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeHandle {
    pub num_caps: u8,
    pub num_ints: u8,
    pub caps: [CapId; MAX_NATIVE_CAPS],
    pub cap_rights: [CapRights; MAX_NATIVE_CAPS],
    pub ints: [i32; MAX_NATIVE_INTS],
}

impl NativeHandle {
    pub fn from_buffer(spec: &BufferAllocSpec) -> Result<Self, GrallocError> {
        if spec.mem_cap == CAP_NONE {
            return Err(GrallocError::InvalidCap);
        }
        if spec.mem_rights.violates_wx()
            || spec.mem_rights.contains(CapRights::EXEC)
            || !spec.mem_rights.contains(CapRights::READ)
        {
            return Err(GrallocError::InvalidRights);
        }
        let layout = compute_plane_layout(
            spec.format,
            spec.width,
            spec.height,
            spec.pixel_stride,
        )?;
        if spec.backing_bytes < layout.total_bytes {
            return Err(GrallocError::BackingTooSmall);
        }
        let mut caps = [CAP_NONE; MAX_NATIVE_CAPS];
        let mut cap_rights = [CapRights::NONE; MAX_NATIVE_CAPS];
        caps[0] = spec.mem_cap;
        cap_rights[0] = spec.mem_rights;
        let num_caps = if spec.sync_fence != CAP_NONE {
            caps[1] = spec.sync_fence;
            cap_rights[1] = CapRights::SIGNAL.union(CapRights::WAIT);
            2
        } else {
            1
        };

        let mut ints = [0i32; MAX_NATIVE_INTS];
        ints[0] = spec.format.to_hal_u32() as i32;
        ints[1] = spec.width as i32;
        ints[2] = spec.height as i32;
        ints[3] = spec.pixel_stride as i32;
        ints[4] = spec.modifier as i32;
        ints[5] = (spec.modifier >> 32) as i32;

        Ok(Self {
            num_caps,
            num_ints: 6,
            caps,
            cap_rights,
            ints,
        })
    }

    pub fn to_gpu_buf_desc(&self) -> Result<(GpuBufDesc, PlaneLayout, CapId), GrallocError> {
        if self.num_caps == 0 || (self.num_caps as usize) > MAX_NATIVE_CAPS || self.num_ints < 6 {
            return Err(GrallocError::InvalidHandle);
        }
        let mem_cap = self.caps[0];
        let rights = self.cap_rights[0];
        if mem_cap == CAP_NONE {
            return Err(GrallocError::InvalidCap);
        }
        if rights.violates_wx()
            || rights.contains(CapRights::EXEC)
            || !rights.contains(CapRights::READ)
        {
            return Err(GrallocError::InvalidRights);
        }
        let fmt = HalPixelFormat::from_hal_u32(self.ints[0] as u32)
            .ok_or(GrallocError::UnsupportedFormat)?;
        let width = u32::try_from(self.ints[1]).map_err(|_| GrallocError::InvalidDimensions)?;
        let height = u32::try_from(self.ints[2]).map_err(|_| GrallocError::InvalidDimensions)?;
        let pixel_stride =
            u32::try_from(self.ints[3]).map_err(|_| GrallocError::InvalidStride)?;
        let layout = compute_plane_layout(fmt, width, height, pixel_stride)?;
        let mod_lo = (self.ints[4] as u32) as u64;
        let mod_hi = (self.ints[5] as u32) as u64;
        let modifier = mod_lo | (mod_hi << 32);
        let fence_cap = if self.num_caps >= 2 {
            self.caps[1]
        } else {
            CAP_NONE
        };
        Ok((
            GpuBufDesc {
                mem_cap,
                width,
                height,
                stride: layout.stride_bytes,
                format: fmt.to_drm_fourcc(),
                modifier,
            },
            layout,
            fence_cap,
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuFenceHandoff {
    pub buf_id: u32,
    pub desc: GpuBufDesc,
    pub layout: PlaneLayout,
    pub acquire_fence: CapId,
    pub release_fence: CapId,
}

#[derive(Clone, Copy, Debug)]
struct GrallocSlot {
    active: bool,
    buf_id: u32,
    owner_space: u32,
    desc: GpuBufDesc,
    layout: PlaneLayout,
    last_fence: CapId,
}

impl GrallocSlot {
    const EMPTY: Self = Self {
        active: false,
        buf_id: 0,
        owner_space: 0,
        desc: GpuBufDesc {
            mem_cap: CAP_NONE,
            width: 0,
            height: 0,
            stride: 0,
            format: 0,
            modifier: 0,
        },
        layout: PlaneLayout {
            plane_count: 0,
            stride_bytes: 0,
            y_plane_bytes: 0,
            uv_plane_offset: 0,
            uv_plane_bytes: 0,
            total_bytes: 0,
        },
        last_fence: CAP_NONE,
    };
}

/// Capability-tracked Gralloc HAL adapter managing explicit `MemCap` ownership & sync-fence handoffs.
#[derive(Clone, Debug)]
pub struct GrallocAllocator {
    slots: [GrallocSlot; MAX_GRALLOC_BUFS],
    next_id: u32,
}

impl GrallocAllocator {
    pub const fn new() -> Self {
        Self {
            slots: [GrallocSlot::EMPTY; MAX_GRALLOC_BUFS],
            next_id: 1,
        }
    }

    pub fn import_native_handle(
        &mut self,
        owner_space: u32,
        handle: &NativeHandle,
    ) -> Result<(u32, GpuBufDesc, PlaneLayout), GrallocError> {
        let (desc, layout, fence) = handle.to_gpu_buf_desc()?;
        if self
            .slots
            .iter()
            .any(|s| s.active && s.desc.mem_cap == desc.mem_cap)
        {
            return Err(GrallocError::DuplicateHandle);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| !s.active)
            .ok_or(GrallocError::CapacityExceeded)?;
        let buf_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        *slot = GrallocSlot {
            active: true,
            buf_id,
            owner_space,
            desc,
            layout,
            last_fence: fence,
        };
        Ok((buf_id, desc, layout))
    }

    pub fn handoff_to_gpu(
        &mut self,
        buf_id: u32,
        caller_space: u32,
        new_owner_space: u32,
        release_fence: CapId,
    ) -> Result<GpuFenceHandoff, GrallocError> {
        if release_fence == CAP_NONE {
            return Err(GrallocError::InvalidFence);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.buf_id == buf_id)
            .ok_or(GrallocError::NotFound)?;
        if slot.owner_space != caller_space {
            return Err(GrallocError::OwnershipDenied);
        }
        let acquire_fence = slot.last_fence;
        slot.last_fence = release_fence;
        slot.owner_space = new_owner_space;
        Ok(GpuFenceHandoff {
            buf_id,
            desc: slot.desc,
            layout: slot.layout,
            acquire_fence,
            release_fence,
        })
    }

    pub fn release(&mut self, buf_id: u32, caller_space: u32) -> Result<CapId, GrallocError> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.active && s.buf_id == buf_id)
            .ok_or(GrallocError::NotFound)?;
        if slot.owner_space != caller_space {
            return Err(GrallocError::OwnershipDenied);
        }
        let mem_cap = slot.desc.mem_cap;
        *slot = GrallocSlot::EMPTY;
        Ok(mem_cap)
    }

    pub fn owner_of(&self, buf_id: u32) -> Option<u32> {
        self.slots
            .iter()
            .find(|s| s.active && s.buf_id == buf_id)
            .map(|s| s.owner_space)
    }
}

impl Default for GrallocAllocator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_rgba_rgbx_nv12_and_p010_planes_and_fence_handoff() {
        let rw = CapRights::READ.union(CapRights::WRITE);
        let h_rgba = NativeHandle::from_buffer(&BufferAllocSpec {
            mem_cap: CapId(10),
            mem_rights: rw,
            sync_fence: CapId(100),
            format: HalPixelFormat::Rgba8888,
            width: 1920,
            height: 1080,
            pixel_stride: 1920,
            backing_bytes: 1920 * 1080 * 4,
            modifier: 0x1122_3344_5566_7788,
        })
        .expect("RGBA8888");
        let h_rgbx = NativeHandle::from_buffer(&BufferAllocSpec {
            mem_cap: CapId(11),
            mem_rights: rw,
            sync_fence: CAP_NONE,
            format: HalPixelFormat::Rgbx8888,
            width: 640,
            height: 480,
            pixel_stride: 640,
            backing_bytes: 640 * 480 * 4,
            modifier: 0,
        })
        .expect("RGBX8888");
        let h_nv12 = NativeHandle::from_buffer(&BufferAllocSpec {
            mem_cap: CapId(12),
            mem_rights: rw,
            sync_fence: CapId(101),
            format: HalPixelFormat::Nv12,
            width: 1280,
            height: 720,
            pixel_stride: 1280,
            backing_bytes: 1280 * 720 * 3 / 2,
            modifier: 0,
        })
        .expect("NV12");
        let h_p010 = NativeHandle::from_buffer(&BufferAllocSpec {
            mem_cap: CapId(13),
            mem_rights: rw,
            sync_fence: CapId(102),
            format: HalPixelFormat::P010,
            width: 1920,
            height: 1080,
            pixel_stride: 1920,
            backing_bytes: 1920 * 2 * 1080 * 3 / 2,
            modifier: 0,
        })
        .expect("P010");

        let mut alloc = GrallocAllocator::new();
        let (id1, desc1, lay1) = alloc.import_native_handle(10, &h_rgba).expect("import rgba");
        assert_eq!(desc1.format, DRM_FORMAT_ABGR8888);
        assert_eq!(desc1.stride, 1920 * 4);
        assert_eq!(desc1.modifier, 0x1122_3344_5566_7788);
        assert_eq!(lay1.total_bytes, 1920 * 1080 * 4);

        let (_id2, desc2, _lay2) = alloc.import_native_handle(10, &h_rgbx).expect("import rgbx");
        assert_eq!(desc2.format, DRM_FORMAT_XBGR8888);

        let (_id3, desc3, lay3) = alloc.import_native_handle(10, &h_nv12).expect("import nv12");
        assert_eq!(desc3.format, DRM_FORMAT_NV12);
        assert_eq!(lay3.plane_count, 2);
        assert_eq!(lay3.uv_plane_offset, 1280 * 720);
        assert_eq!(lay3.total_bytes, 1280 * 720 * 3 / 2);

        let (_id4, desc4, lay4) = alloc.import_native_handle(10, &h_p010).expect("import p010");
        assert_eq!(desc4.format, DRM_FORMAT_P010);
        assert_eq!(desc4.stride, 1920 * 2);
        assert_eq!(lay4.total_bytes, 1920 * 2 * 1080 * 3 / 2);

        // Unauthorized space cannot hand off or release buffer
        assert_eq!(
            alloc.handoff_to_gpu(id1, 99, 20, CapId(200)),
            Err(GrallocError::OwnershipDenied)
        );
        let handoff = alloc
            .handoff_to_gpu(id1, 10, 20, CapId(200))
            .expect("handoff");
        assert_eq!(handoff.acquire_fence, CapId(100));
        assert_eq!(handoff.release_fence, CapId(200));
        assert_eq!(alloc.owner_of(id1), Some(20));
        assert_eq!(alloc.release(id1, 10), Err(GrallocError::OwnershipDenied));
        assert_eq!(alloc.release(id1, 20), Ok(CapId(10)));
    }

    #[test]
    fn rejects_undersized_backing_overflow_odd_yuv_and_wx_rights() {
        let rw = CapRights::READ.union(CapRights::WRITE);
        assert_eq!(
            NativeHandle::from_buffer(&BufferAllocSpec {
                mem_cap: CapId(1),
                mem_rights: rw,
                sync_fence: CAP_NONE,
                format: HalPixelFormat::Rgba8888,
                width: 64,
                height: 64,
                pixel_stride: 64,
                backing_bytes: 64 * 64 * 4 - 1,
                modifier: 0,
            }),
            Err(GrallocError::BackingTooSmall)
        );
        assert_eq!(
            compute_plane_layout(HalPixelFormat::P010, 641, 480, 642),
            Err(GrallocError::InvalidDimensions)
        );
        assert_eq!(
            compute_plane_layout(HalPixelFormat::Rgba8888, 64, 64, u32::MAX),
            Err(GrallocError::SizeOverflow)
        );
        assert_eq!(
            compute_plane_layout(HalPixelFormat::Rgba8888, 16_384, 16_384, 16_384),
            Err(GrallocError::SizeOverflow)
        );
        assert_eq!(
            NativeHandle::from_buffer(&BufferAllocSpec {
                mem_cap: CapId(1),
                mem_rights: rw.union(CapRights::EXEC),
                sync_fence: CAP_NONE,
                format: HalPixelFormat::Rgba8888,
                width: 64,
                height: 64,
                pixel_stride: 64,
                backing_bytes: 64 * 64 * 4,
                modifier: 0,
            }),
            Err(GrallocError::InvalidRights)
        );
    }
}
