use std::io;
use std::path::{Path, PathBuf};

use crate::claim::{bundle_link, read_claim, Claim};

/// An opened subject file: its path, SHA-256 digest, embedded claim, and bundle link.
///
/// Hashed via streamed file read, with claim and bundle link read from a single mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    path: PathBuf,
    digest: String,
    claim: Claim,
    bundle_link: Option<String>,
}

impl Subject {
    /// Open and hash the file, reading the claim and bundle link.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Ok(Self::open_with(path, |_| true)?.expect("callback never stops"))
    }

    /// Like [`open`], but calls `keep_going(bytes_hashed)` per 1 MiB chunk during hashing.
    /// Returns `Ok(None)` if `keep_going` returned false.
    pub fn open_with(
        path: impl AsRef<Path>,
        keep_going: impl FnMut(u64) -> bool,
    ) -> io::Result<Option<Self>> {
        let path = path.as_ref().to_path_buf();
        let digest = match crate::sha256_file_with(&path, keep_going)? {
            Some(d) => d,
            None => return Ok(None),
        };

        let (claim, bundle_link) = if std::fs::metadata(&path)
            .map(|m| m.len() == 0)
            .unwrap_or(false)
        {
            (Claim::Absent, None)
        } else if let Ok(map) = pelite::FileMap::open(&path) {
            let bytes = map.as_ref();
            let claim = Claim::from_read(read_claim(bytes));
            let file_name = path.file_name().and_then(|n| n.to_str());
            let link = bundle_link(bytes, file_name);
            (claim, link)
        } else {
            let claim = Claim::from_read(crate::read_claim_file(&path));
            let link = crate::bundle_link_file(&path);
            (claim, link)
        };

        Ok(Some(Self {
            path,
            digest,
            claim,
            bundle_link,
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn claim(&self) -> &Claim {
        &self.claim
    }

    pub fn bundle_link(&self) -> Option<&str> {
        self.bundle_link.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_file_subject() {
        let dir = std::env::temp_dir().join(format!("pc-subject-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let empty = dir.join("empty.bin");
        std::fs::write(&empty, b"").unwrap();

        let s = Subject::open(&empty).unwrap();
        assert_eq!(
            s.digest(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(s.claim(), &Claim::Absent);
        assert_eq!(s.bundle_link(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn procfs_special_file_hashes_correctly() {
        let path = Path::new("/proc/version");
        if path.exists() {
            let expected = crate::sha256_file(path).unwrap();
            let s = Subject::open(path).unwrap();
            assert_eq!(s.digest(), expected);
            assert_ne!(
                s.digest(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
        }
        let status = Path::new("/proc/self/status");
        if status.exists() {
            let s = Subject::open(status).unwrap();
            assert_ne!(
                s.digest(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
        }
    }

    #[test]
    fn cancel_stops_hashing() {
        let dir = std::env::temp_dir().join(format!("pc-subject-cancel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data.bin");
        std::fs::write(&file, vec![0u8; 2 << 20]).unwrap();

        let s = Subject::open_with(&file, |_| false).unwrap();
        assert!(s.is_none());
    }

    #[test]
    fn unreadable_file_claim_preserves_error_details() {
        let dir =
            std::env::temp_dir().join(format!("pc-subject-unreadable-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("corrupt.exe");
        std::fs::write(&file, b"MZ_corrupt").unwrap();

        let s = Subject::open(&file).unwrap();
        match s.claim() {
            Claim::Unreadable(reason) => assert!(reason.contains("not a readable PE file")),
            other => panic!("expected Claim::Unreadable, got: {other:?}"),
        }
    }
}
