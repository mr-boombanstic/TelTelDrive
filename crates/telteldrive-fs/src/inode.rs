//! Virtual path <-> inode table shared by FUSE and filesystem tests.

use std::collections::HashMap;
use std::sync::RwLock;

/// Root inode number (matches POSIX/FUSE `FUSE_ROOT_ID = 1`).
pub const ROOT_INO: u64 = 1;

struct Inner {
    next_ino: u64,
    path_to_ino: HashMap<String, u64>,
    ino_to_path: HashMap<u64, String>,
}

/// Thread-safe bidirectional mapping between normalized virtual paths and stable 64-bit inodes.
pub struct InodeTable {
    inner: RwLock<Inner>,
}

impl Default for InodeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl InodeTable {
    pub fn new() -> Self {
        let mut path_to_ino = HashMap::new();
        let mut ino_to_path = HashMap::new();
        path_to_ino.insert("/".to_string(), ROOT_INO);
        ino_to_path.insert(ROOT_INO, "/".to_string());
        Self {
            inner: RwLock::new(Inner {
                next_ino: 2,
                path_to_ino,
                ino_to_path,
            }),
        }
    }

    pub fn get_or_insert(&self, path: &str) -> u64 {
        if let Some(ino) = self.inner.read().unwrap().path_to_ino.get(path).copied() {
            return ino;
        }
        let mut inner = self.inner.write().unwrap();
        if let Some(ino) = inner.path_to_ino.get(path).copied() {
            return ino;
        }
        let ino = inner.next_ino;
        inner.next_ino += 1;
        inner.path_to_ino.insert(path.to_string(), ino);
        inner.ino_to_path.insert(ino, path.to_string());
        ino
    }

    pub fn path_of(&self, ino: u64) -> Option<String> {
        self.inner.read().unwrap().ino_to_path.get(&ino).cloned()
    }

    pub fn rename_prefix(&self, old_path: &str, new_path: &str) {
        let mut inner = self.inner.write().unwrap();
        let old_prefix = format!("{old_path}/");
        let updates: Vec<(String, String, u64)> = inner
            .path_to_ino
            .iter()
            .filter_map(|(k, &ino)| {
                if k == old_path {
                    Some((k.clone(), new_path.to_string(), ino))
                } else {
                    k.strip_prefix(&old_prefix)
                        .map(|rest| (k.clone(), format!("{new_path}/{rest}"), ino))
                }
            })
            .collect();

        for (old_k, new_k, ino) in updates {
            inner.path_to_ino.remove(&old_k);
            inner.path_to_ino.insert(new_k.clone(), ino);
            inner.ino_to_path.insert(ino, new_k);
        }
    }

    pub fn remove(&self, path: &str) {
        let mut inner = self.inner.write().unwrap();
        if let Some(ino) = inner.path_to_ino.remove(path)
            && ino != ROOT_INO
        {
            inner.ino_to_path.remove(&ino);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_table_maps_and_renames() {
        let tbl = InodeTable::new();
        assert_eq!(tbl.path_of(ROOT_INO).as_deref(), Some("/"));
        let dir = tbl.get_or_insert("/docs");
        let file = tbl.get_or_insert("/docs/a.txt");
        assert_eq!(tbl.get_or_insert("/docs"), dir);

        tbl.rename_prefix("/docs", "/archive");
        assert_eq!(tbl.path_of(dir).as_deref(), Some("/archive"));
        assert_eq!(tbl.path_of(file).as_deref(), Some("/archive/a.txt"));

        tbl.remove("/archive/a.txt");
        assert_eq!(tbl.path_of(file), None);
    }
}
