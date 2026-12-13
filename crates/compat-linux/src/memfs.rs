use crate::abi::{errno, path_has_traversal, MAX_PATH_LEN};

pub const MAX_MEMFS_FILES: usize = 8;
pub const OS_RELEASE_PATH: &[u8] = b"/etc/os-release";
pub const OS_RELEASE_DATA: &[u8] = b"NAME=\"g-0s\"\nVERSION=\"0.3\"\n";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemFsEntry {
    pub active: bool,
    pub granted: bool,
    pub path: [u8; MAX_PATH_LEN],
    pub path_len: usize,
    pub data: &'static [u8],
}

impl MemFsEntry {
    pub const EMPTY: Self = Self {
        active: false,
        granted: false,
        path: [0; MAX_PATH_LEN],
        path_len: 0,
        data: &[],
    };

    pub fn matches(&self, target: &[u8]) -> bool {
        self.active && self.path_len == target.len() && &self.path[..self.path_len] == target
    }
}

/// Capability-scoped read-only in-memory virtual filesystem.
#[derive(Clone, Debug)]
pub struct MemFs {
    entries: [MemFsEntry; MAX_MEMFS_FILES],
}

impl MemFs {
    pub const fn new() -> Self {
        Self {
            entries: [MemFsEntry::EMPTY; MAX_MEMFS_FILES],
        }
    }

    pub const fn with_defaults() -> Self {
        let mut fs = Self::new();
        let mut p = [0u8; MAX_PATH_LEN];
        let mut i = 0usize;
        while i < OS_RELEASE_PATH.len() {
            p[i] = OS_RELEASE_PATH[i];
            i += 1;
        }
        fs.entries[0] = MemFsEntry {
            active: true,
            granted: false,
            path: p,
            path_len: OS_RELEASE_PATH.len(),
            data: OS_RELEASE_DATA,
        };
        fs
    }

    pub fn add_file(
        &mut self,
        path: &[u8],
        data: &'static [u8],
        granted: bool,
    ) -> Result<usize, i64> {
        if path.len() > MAX_PATH_LEN || path_has_traversal(path) {
            return Err(-errno::EINVAL);
        }
        if let Some(idx) = self.entries.iter().position(|e| e.matches(path)) {
            self.entries[idx].data = data;
            self.entries[idx].granted = granted;
            return Ok(idx);
        }
        let idx = self
            .entries
            .iter()
            .position(|e| !e.active)
            .ok_or(-errno::ENOMEM)?;
        let mut buf = [0u8; MAX_PATH_LEN];
        buf[..path.len()].copy_from_slice(path);
        self.entries[idx] = MemFsEntry {
            active: true,
            granted,
            path: buf,
            path_len: path.len(),
            data,
        };
        Ok(idx)
    }

    pub fn grant(&mut self, path: &[u8]) -> Result<usize, i64> {
        if path_has_traversal(path) {
            return Err(-errno::EACCES);
        }
        let idx = self
            .entries
            .iter()
            .position(|e| e.matches(path))
            .ok_or(-errno::ENOENT)?;
        self.entries[idx].granted = true;
        Ok(idx)
    }

    pub fn lookup(&self, path: &[u8], write_requested: bool) -> Result<(usize, &'static [u8]), i64> {
        if path_has_traversal(path) {
            return Err(-errno::EACCES);
        }
        let idx = self
            .entries
            .iter()
            .position(|e| e.matches(path))
            .ok_or(-errno::ENOENT)?;
        if !self.entries[idx].granted || write_requested {
            return Err(-errno::EACCES);
        }
        Ok((idx, self.entries[idx].data))
    }

    pub fn get(&self, idx: usize) -> Option<&'static [u8]> {
        self.entries
            .get(idx)
            .filter(|e| e.active && e.granted)
            .map(|e| e.data)
    }
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}
