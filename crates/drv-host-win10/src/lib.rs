#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod imports;
pub mod pe;
pub mod wdf;

use g_0s_abi::CapRights;

g_0s_abi::declare_component_meta!(
    CapRights::SEND.bits() | CapRights::RECV.bits() | CapRights::CTRL.bits(),
    128
);

pub use imports::{verify_imports, ImportError, ImportReport, ShimFamily};
pub use pe::{DataDirectory, PeError, PeImage, PeMachine, PeSection};
pub use wdf::{
    CompartmentCleanupReport, SgElement, TranslatedDispatch, WdfCompartmentHost, WdfError,
    WdfRequestDesc, WdfRequestKind, WdfRequestState,
};

/// Validates a PE32+ Windows driver image (headers, W^X sections, and import allowlist).
pub fn validate_driver_image(pe_bytes: &[u8]) -> Result<(PeImage, ImportReport), DriverLoadError> {
    let pe = PeImage::parse(pe_bytes).map_err(DriverLoadError::Pe)?;
    let imports = verify_imports(&pe, pe_bytes).map_err(DriverLoadError::Imports)?;
    Ok((pe, imports))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverLoadError {
    Pe(PeError),
    Imports(ImportError),
}
