#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod binder;
pub mod gralloc;
pub mod service_manager;

use g_0s_abi::CapRights;

g_0s_abi::declare_component_meta!(
    CapRights::SEND.bits() | CapRights::RECV.bits() | CapRights::WAIT.bits(),
    256
);

pub use binder::{
    decode_transaction, encode_transaction, spsc_acquire_write_slot, spsc_commit_write_slot,
    spsc_peek_read_slot, spsc_release_read_slot, BinderError, BinderTransactionData,
    DecodedTransaction, FlatBinderObject, FlatObjectKind, ParcelReader, ParcelWriter,
    BINDER_TYPE_BINDER, BINDER_TYPE_FD, BINDER_TYPE_HANDLE,
};
pub use service_manager::{
    ServiceManager, ServiceName, MAX_SERVICE_NAME, MAX_TREBLE_SERVICES,
};
pub use gralloc::{
    compute_plane_layout, drm_fourcc, BufferAllocSpec, GpuFenceHandoff, GrallocAllocator,
    GrallocError, HalPixelFormat, NativeHandle, PlaneLayout, DRM_FORMAT_ABGR8888, DRM_FORMAT_NV12,
    DRM_FORMAT_P010, DRM_FORMAT_XBGR8888,
};
