//! Read an exe's claimed repo, look up its Sigstore attestation by hash and verify it.
//!
//! The identity in a [`Report`] always comes from the verified certificate; the repo
//! embedded in the file is only a claim to compare against.

mod bundle_file;
pub mod cache;
pub mod check;
mod claim;
mod claim_format;
mod elf;
mod github;
mod http;
mod identity;
mod pe;
mod provider;
mod rekor;
pub mod settings;
mod subject;
mod verify;
mod web_bundle;
mod zone;

pub use bundle_file::BundleFile;
pub use cache::Cache;
pub use check::{
    check, check_with, format_epoch, now_secs, plan_providers, remember, CheckError, CheckRequest,
    CheckResult, Hooks, NoteHook, Phase, CACHED_NOTE,
};
pub use claim::{
    bundle_link, bundle_link_file, read_bundle_url, read_bundle_url_file, read_claim,
    read_claim_file, Claim, ClaimError,
};
pub use claim_format::{ELF_NOTE_NAME, ELF_NOTE_TYPE, ELF_SECTION, PE_KEY};
#[cfg(feature = "test-fixtures")]
pub use elf::fixture as elf_fixture;
pub use github::{valid_repo, GithubProvider};
pub use identity::Identity;
#[cfg(feature = "test-fixtures")]
pub use pe::fixture;
pub use provider::{Fetched, Provider, ProviderError, RateLimit, StoredBundle};
pub use rekor::RekorProvider;
pub use settings::Settings;
pub use sigstore_verify::trust_root::TrustedRoot;
pub use sigstore_verify::types::Bundle;
pub use subject::Subject;
pub use verify::{
    load_embedded_root, load_trusted_root, load_trusted_root_offline,
    load_trusted_root_offline_with_policy, load_trusted_root_with_policy, reset_clock,
    verdict_text, verify_digest, verify_digest_keeping_bundle, verify_file, Judgement, Options,
    Outcome, Report, RootPolicy, Status, TrustRootSource, CACHED_FALLBACK_NOTE,
    EXIT_CACHED_FALLBACK, EXIT_CLAIM_OVERRIDDEN, EXIT_LOOKUP_FAILED, EXIT_MISMATCH,
    EXIT_NOT_CHECKED, EXIT_NO_ATTESTATION, EXIT_SIGNATURE_ONLY, EXIT_UNCONSTRAINED,
    EXIT_VERIFICATION_FAILED, EXIT_VERIFIED,
};
pub use web_bundle::{guess_release_bundle_url, WebBundle};
pub use zone::{referrer_from_zone_identifier, MAX_ZONE_BYTES};

/// The release version, from RELEASE_VERSION at build time (the crate version for a local build).
pub const VERSION: &str = env!("SIGSTORE_SHELL_VERSION");
/// The commit the binary was built from, or "unknown".
pub const COMMIT: &str = env!("SIGSTORE_SHELL_COMMIT");
/// What `--version` prints after the program name.
pub const VERSION_LONG: &str = concat!(
    env!("SIGSTORE_SHELL_VERSION"),
    " (commit ",
    env!("SIGSTORE_SHELL_COMMIT"),
    ")"
);

use sha2::{Digest, Sha256};
use std::io;
use std::path::Path;

/// Lower-case hex SHA-256 of a file, streamed.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    Ok(sha256_file_with(path, |_| true)?.expect("callback never stops"))
}

/// Streamed SHA-256 that calls `keep_going(bytes_hashed_so_far)` per chunk; `None` if it returned false.
pub fn sha256_file_with(
    path: &Path,
    mut keep_going: impl FnMut(u64) -> bool,
) -> io::Result<Option<String>> {
    use io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut done = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(Some(hex::encode(hasher.finalize())));
        }
        hasher.update(&buf[..n]);
        done += n as u64;
        if !keep_going(done) {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_known_input() {
        let dir = std::env::temp_dir().join(format!("pc-sha-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("abc");
        std::fs::write(&file, b"abc").unwrap();
        assert_eq!(
            sha256_file(&file).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(sha256_file_with(&file, |_| false).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
