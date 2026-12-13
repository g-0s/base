use crate::binder::BinderError;
use g_0s_abi::{CapId, CapRights, CAP_NONE};

pub const MAX_TREBLE_SERVICES: usize = 32;
pub const MAX_SERVICE_NAME: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceName {
    pub len: usize,
    pub bytes: [u8; MAX_SERVICE_NAME],
}

impl ServiceName {
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; MAX_SERVICE_NAME],
    };

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

#[derive(Clone, Copy, Debug)]
struct ServiceEntry {
    active: bool,
    name: ServiceName,
    service_cap: CapId,
    owner_uid: u32,
    required_rights: CapRights,
    allow_isolated: bool,
}

impl ServiceEntry {
    const EMPTY: Self = Self {
        active: false,
        name: ServiceName::EMPTY,
        service_cap: CAP_NONE,
        owner_uid: 0,
        required_rights: CapRights::NONE,
        allow_isolated: false,
    };
}

/// Capability-gated Treble `ServiceManager` (zero ambient global discovery).
#[derive(Clone, Debug)]
pub struct ServiceManager {
    entries: [ServiceEntry; MAX_TREBLE_SERVICES],
}

impl ServiceManager {
    pub const fn new() -> Self {
        Self {
            entries: [ServiceEntry::EMPTY; MAX_TREBLE_SERVICES],
        }
    }

    pub fn add_service(
        &mut self,
        caller_uid: u32,
        caller_grant_cap: CapId,
        name: &[u8],
        service_cap: CapId,
        required_rights: CapRights,
        allow_isolated: bool,
    ) -> Result<(), BinderError> {
        if caller_grant_cap == CAP_NONE || service_cap == CAP_NONE {
            return Err(BinderError::InvalidCap);
        }
        if name.is_empty() || name.len() > MAX_SERVICE_NAME {
            return Err(BinderError::NameTooLong);
        }
        if required_rights.violates_wx() {
            return Err(BinderError::InvalidRights);
        }
        if self
            .entries
            .iter()
            .any(|e| e.active && e.name.as_bytes() == name)
        {
            return Err(BinderError::DuplicateService);
        }
        let slot = self
            .entries
            .iter_mut()
            .find(|e| !e.active)
            .ok_or(BinderError::CapacityExceeded)?;
        let mut sname = ServiceName::EMPTY;
        sname.len = name.len();
        sname.bytes[..name.len()].copy_from_slice(name);
        *slot = ServiceEntry {
            active: true,
            name: sname,
            service_cap,
            owner_uid: caller_uid,
            required_rights,
            allow_isolated,
        };
        Ok(())
    }

    pub fn get_service(
        &self,
        caller_cap: CapId,
        caller_rights: CapRights,
        name: &[u8],
        is_isolated_app: bool,
    ) -> Result<CapId, BinderError> {
        if caller_cap == CAP_NONE {
            return Err(BinderError::InvalidCap);
        }
        let entry = self
            .entries
            .iter()
            .find(|e| e.active && e.name.as_bytes() == name)
            .ok_or(BinderError::ServiceNotFound)?;
        if is_isolated_app && !entry.allow_isolated {
            return Err(BinderError::PermissionDenied);
        }
        if !caller_rights.contains(entry.required_rights) {
            return Err(BinderError::PermissionDenied);
        }
        Ok(entry.service_cap)
    }

    pub fn list_services(
        &self,
        caller_cap: CapId,
        is_isolated_app: bool,
        out: &mut [ServiceName],
    ) -> Result<usize, BinderError> {
        if caller_cap == CAP_NONE {
            return Err(BinderError::InvalidCap);
        }
        let mut count = 0usize;
        for e in &self.entries {
            if e.active && (!is_isolated_app || e.allow_isolated) {
                if count < out.len() {
                    out[count] = e.name;
                }
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn owner_uid(&self, name: &[u8]) -> Option<u32> {
        self.entries
            .iter()
            .find(|e| e.active && e.name.as_bytes() == name)
            .map(|e| e.owner_uid)
    }
}

impl Default for ServiceManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gates_treble_service_manager_by_cap_rights_and_isolation() {
        let mut sm = ServiceManager::new();
        sm.add_service(
            1000,
            CapId(1),
            b"SurfaceFlinger",
            CapId(50),
            CapRights::SEND,
            true,
        )
        .expect("add surfaceflinger");
        sm.add_service(0, CapId(1), b"vold", CapId(51), CapRights::CTRL, false)
            .expect("add vold");

        assert_eq!(
            sm.get_service(CapId(2), CapRights::SEND, b"SurfaceFlinger", true),
            Ok(CapId(50))
        );
        assert_eq!(
            sm.get_service(CapId(2), CapRights::CTRL, b"vold", true),
            Err(BinderError::PermissionDenied)
        );
        assert_eq!(
            sm.get_service(CAP_NONE, CapRights::CTRL, b"vold", false),
            Err(BinderError::InvalidCap)
        );

        let mut names = [ServiceName::EMPTY; 4];
        let n_iso = sm.list_services(CapId(2), true, &mut names).expect("list iso");
        assert_eq!(n_iso, 1);
        assert_eq!(names[0].as_bytes(), b"SurfaceFlinger");
        let n_sys = sm.list_services(CapId(2), false, &mut names).expect("list sys");
        assert_eq!(n_sys, 2);
    }
}
