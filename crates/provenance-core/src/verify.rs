use crate::identity::Identity;
use crate::provider::{Provider, ProviderError, RateLimit};
use serde::{Deserialize, Serialize};
use sigstore_verify::trust_root::{TrustedRoot, TufConfig, SIGSTORE_PRODUCTION_TRUSTED_ROOT};
use sigstore_verify::types::{Bundle, Sha256Hash, SignatureContent};
use sigstore_verify::{VerificationPolicy, Verifier};
#[cfg(test)]
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Verified,
    /// Providers answered and found nothing. Not a statement that the file is unsafe.
    NoAttestation,
    /// Verified, but the certificate names a different repo than the file or `--repo` claimed.
    Mismatch,
    LookupFailed,
    /// An attestation was returned but did not verify against the Sigstore trust root.
    VerificationFailed,
    /// No repo to ask about and no search provider enabled.
    NotChecked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TrustRootSource {
    /// Fetched and validated through Sigstore's TUF repository.
    Tuf,
    /// Compiled into the sigstore-trust-root crate; may be stale.
    Embedded,
}

#[derive(Debug, Default)]
pub struct Options {
    /// Repo to ask about instead of the one embedded in the file.
    pub repo: Option<String>,
    /// GitHub's id of the repository the certificate must name; the name alone is not an identity.
    pub repo_id: Option<String>,
    pub owner_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub status: Status,
    pub file_sha256: String,
    pub claimed_repo: Option<String>,
    pub queried_repo: Option<String>,
    pub provider: Option<String>,
    /// Present for `verified` and `mismatch`, from the certificate only.
    pub identity: Option<Identity>,
    /// Whether the verified attestation is SLSA build provenance (true) or a plain message signature (false).
    #[serde(default)]
    pub is_provenance: bool,
    /// Whether the file embedded a repo claim that conflicts with the queried/verified repo.
    #[serde(default)]
    pub claim_conflict: bool,
    /// GitHub's page id for the attestation, from where the bundle was downloaded; a link hint, not verified.
    #[serde(default)]
    pub attestation_id: Option<u64>,
    /// Rekor log index of the verified bundle's first transparency-log entry, if it has one.
    #[serde(default)]
    pub log_index: Option<u64>,
    pub rate_limit: Option<RateLimit>,
    pub trust_root: TrustRootSource,
    pub notes: Vec<String>,
    /// Providers that answered with no attestation, in the order asked.
    #[serde(default)]
    pub searched: Vec<String>,
    /// The repository id the certificate was required to carry, when one was given.
    #[serde(default)]
    pub expected_repo_id: Option<String>,
    #[serde(default)]
    pub expected_owner_id: Option<String>,
}

/// Shown with every result checked against the root compiled into this build.
pub const EMBEDDED_ROOT_NOTE: &str = "Checked against the Sigstore trust root built into this program (because --allow-embedded-root was given), not one fetched from Sigstore's TUF repository; it may be out of date.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RootPolicy {
    #[default]
    Tuf,
    TufOrEmbedded,
}

impl From<bool> for RootPolicy {
    fn from(allow_embedded: bool) -> Self {
        if allow_embedded {
            Self::TufOrEmbedded
        } else {
            Self::Tuf
        }
    }
}

pub async fn load_root(
    offline: bool,
    policy: RootPolicy,
) -> Result<(TrustedRoot, TrustRootSource), String> {
    let res = if offline {
        TrustedRoot::from_tuf(TufConfig::production().offline()).await
    } else {
        TrustedRoot::production().await
    };
    match res {
        Ok(root) => Ok((root, TrustRootSource::Tuf)),
        Err(_) if policy == RootPolicy::TufOrEmbedded => load_embedded_root(),
        Err(e) => Err(format!("could not establish the Sigstore trust root: {e}")),
    }
}

#[cfg(test)]
pub async fn load_trusted_root() -> Result<(TrustedRoot, TrustRootSource), String> {
    load_root(false, RootPolicy::Tuf).await
}

/// For re-checking a stored bundle with no network: the TUF cache from an earlier online run, which
/// sigstore-tuf re-verifies from the compiled-in TUF root on every load.
#[cfg(test)]
pub async fn load_trusted_root_offline() -> Result<(TrustedRoot, TrustRootSource), String> {
    load_root(true, RootPolicy::Tuf).await
}

#[cfg(test)]
pub async fn load_trusted_root_offline_with_policy(
    policy: RootPolicy,
) -> Result<(TrustedRoot, TrustRootSource), String> {
    load_root(true, policy).await
}

pub fn load_embedded_root() -> Result<(TrustedRoot, TrustRootSource), String> {
    TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT)
        .map(|root| (root, TrustRootSource::Embedded))
        .map_err(|e| format!("no usable Sigstore trust root: {e}"))
}

/// Note added to a report when a cached bundle is served because the live lookup failed.
pub const CACHED_FALLBACK_NOTE: &str = "Cached result used because live lookup could not answer.";

const LOW_REMAINING: u64 = 10;

pub const EXIT_VERIFIED: u8 = 0;
pub const EXIT_NO_ATTESTATION: u8 = 10;
pub const EXIT_MISMATCH: u8 = 11;
pub const EXIT_LOOKUP_FAILED: u8 = 12;
pub const EXIT_VERIFICATION_FAILED: u8 = 13;
pub const EXIT_NOT_CHECKED: u8 = 14;
/// Exit code for "verified, but no repo was expected": the signature is valid, yet nothing was
/// compared with it, so a script that tests for 0 must not read it as a provenance check.
pub const EXIT_UNCONSTRAINED: u8 = 15;
/// Exit code for "verified, but the file embedded a different repo claim than the verified attestation".
pub const EXIT_CLAIM_OVERRIDDEN: u8 = 16;
/// Exit code for "verified, but the signature is a plain message signature, not build provenance".
pub const EXIT_SIGNATURE_ONLY: u8 = 17;
/// Exit code for "verified from the local cache because the live lookup failed".
pub const EXIT_CACHED_FALLBACK: u8 = 18;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Good,
    Neutral,
    Warn,
    Bad,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    pub outcome: Outcome,
    pub headline: String,
    pub exit_code: u8,
    pub notes: Vec<String>,
}

pub fn reset_clock(epoch: u64, tz: &jiff::tz::TimeZone) -> Option<String> {
    let ts = jiff::Timestamp::from_second(i64::try_from(epoch).ok()?).ok()?;
    Some(
        ts.to_zoned_datetime(tz.clone())
            .strftime("%H:%M")
            .to_string(),
    )
}

impl Report {
    pub fn claim_overridden(&self) -> bool {
        self.status == Status::Verified && self.claim_conflict
    }

    pub fn signature_only(&self) -> bool {
        self.status == Status::Verified && !self.is_provenance
    }

    pub fn unconstrained(&self) -> bool {
        self.status == Status::Verified
            && self.queried_repo.is_none()
            && self.expected_repo_id.is_none()
            && self.expected_owner_id.is_none()
    }

    /// What differs when the repository name matched but an id the certificate carries did not.
    pub fn id_mismatch(&self) -> Option<String> {
        let id = self.identity.as_ref()?;
        let check = |what: &str, want: &Option<String>, got: &Option<String>| {
            let want = want.as_deref()?;
            match got.as_deref() {
                Some(got) if got == want => None,
                Some(got) => Some(format!("its {what} id is {got}, not the expected {want}")),
                None => Some(format!(
                    "its certificate carries no {what} id, so the expected {want} cannot be confirmed"
                )),
            }
        };
        check("repository", &self.expected_repo_id, &id.repo_id)
            .or_else(|| check("owner", &self.expected_owner_id, &id.owner_id))
    }

    pub fn is_cached_fallback(&self) -> bool {
        self.notes.iter().any(|n| n == CACHED_FALLBACK_NOTE)
    }

    pub fn judge(&self) -> Judgement {
        self.judge_in(&jiff::tz::TimeZone::system())
    }

    pub fn judge_in(&self, tz: &jiff::tz::TimeZone) -> Judgement {
        let exit_code = if self.claim_overridden() {
            EXIT_CLAIM_OVERRIDDEN
        } else if self.signature_only() {
            EXIT_SIGNATURE_ONLY
        } else if self.unconstrained() {
            EXIT_UNCONSTRAINED
        } else if self.status == Status::Verified && self.is_cached_fallback() {
            EXIT_CACHED_FALLBACK
        } else {
            match self.status {
                Status::Verified => EXIT_VERIFIED,
                Status::NoAttestation => EXIT_NO_ATTESTATION,
                Status::Mismatch => EXIT_MISMATCH,
                Status::LookupFailed => EXIT_LOOKUP_FAILED,
                Status::VerificationFailed => EXIT_VERIFICATION_FAILED,
                Status::NotChecked => EXIT_NOT_CHECKED,
            }
        };

        let verdict = verdict_text(self, self.claimed_repo.as_deref());
        let (outcome, headline) = match self.status {
            Status::Verified => {
                let names_repo = self.identity.as_ref().is_some_and(|i| i.repo.is_some());
                let outcome = if self.claim_overridden() || self.is_cached_fallback() {
                    Outcome::Warn
                } else if self.unconstrained() || !names_repo || !self.is_provenance {
                    Outcome::Neutral
                } else {
                    Outcome::Good
                };
                (outcome, verdict.clone().unwrap_or_default())
            }
            Status::Mismatch => (Outcome::Bad, verdict.clone().unwrap_or_default()),
            Status::NoAttestation => (Outcome::Neutral, verdict.clone().unwrap_or_default()),
            Status::LookupFailed => {
                let rate = self.rate_limit.as_ref();
                let left = rate.and_then(|r| r.remaining);
                let headline = match left {
                    Some(0) => {
                        let again = rate
                            .and_then(|r| r.reset_epoch)
                            .and_then(|e| reset_clock(e, tz))
                            .map_or(String::new(), |t| format!(" after {t}"));
                        format!(
                            "Lookup failed: GitHub's request limit is used up. Try again{again}."
                        )
                    }
                    Some(n) if n <= LOW_REMAINING => format!(
                        "Lookup failed: could not tell whether an attestation exists. \
                         Only {n} GitHub requests are left this hour for this IP."
                    ),
                    _ => "Lookup failed: could not tell whether an attestation exists.".to_string(),
                };
                (Outcome::Warn, headline)
            }
            Status::VerificationFailed => (
                Outcome::Bad,
                "Verification failed: an attestation exists but did not verify. Do not rely on it."
                    .to_string(),
            ),
            Status::NotChecked => (Outcome::Neutral, "Nothing was looked up.".to_string()),
        };

        let notes = self
            .notes
            .iter()
            .filter(|n| verdict.as_deref() != Some(n.as_str()))
            .cloned()
            .collect();

        Judgement {
            outcome,
            headline,
            exit_code,
            notes,
        }
    }
}

/// Index 0 is what an omitted index parses as, and is Rekor's first entry, never ours.
fn log_index(bundle: &Bundle) -> Option<u64> {
    bundle
        .verification_material
        .tlog_entries
        .first()
        .map(|e| e.log_index.get())
        .filter(|i| *i > 0)
}

fn same_repo(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The statement types that say how a file was built. Another type signed for the same bytes, such as an
/// SBOM or a scan result, verifies like any attestation but does not say who built the file.
const BUILD_PROVENANCE_TYPES: [&str; 3] = [
    "https://slsa.dev/provenance/v1",
    "https://slsa.dev/provenance/v0.2",
    "https://slsa.dev/provenance/v0.1",
];

enum BundleProblem {
    Invalid(String),
    NotProvenance(String),
}

fn check_predicate_type(bundle: &Bundle) -> Result<bool, String> {
    let SignatureContent::DsseEnvelope(envelope) = &bundle.content else {
        return Ok(false);
    };
    let statement: serde_json::Value = serde_json::from_slice(envelope.payload.as_bytes())
        .map_err(|e| format!("the attested statement is not JSON: {e}"))?;
    match statement.get("predicateType").and_then(|t| t.as_str()) {
        Some(t) if BUILD_PROVENANCE_TYPES.contains(&t) => Ok(true),
        Some(t) => Err(format!("it attests {t}, not build provenance")),
        None => Err("it names no predicate type, so it is not build provenance".into()),
    }
}

fn verify_bundle(
    verifier: &Verifier,
    digest: Sha256Hash,
    bundle: &Bundle,
) -> Result<(Identity, bool), BundleProblem> {
    let result = verifier
        .verify(digest, bundle, &VerificationPolicy::any_identity())
        .map_err(|e| BundleProblem::Invalid(e.to_string()))?;
    let cert = result
        .certificate()
        .filter(|_| result.certificate_verified())
        .ok_or_else(|| {
            BundleProblem::Invalid("bundle carries no verified signing certificate".into())
        })?;
    let is_prov = check_predicate_type(bundle).map_err(BundleProblem::NotProvenance)?;
    let signed_at = result
        .verified_timestamps()
        .iter()
        .min()
        .copied()
        .or(result.integrated_time())
        .map(|t| t.to_string());
    Ok((Identity::from_certificate(cert, signed_at), is_prov))
}

#[cfg(test)]
pub async fn verify_file(
    path: &Path,
    options: &Options,
    providers: &[Box<dyn Provider>],
    root: &TrustedRoot,
    root_source: TrustRootSource,
) -> Result<Report, String> {
    let subject = crate::Subject::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut notes = Vec::new();

    let claimed_repo = match subject.claim() {
        crate::Claim::Repo(r) => Some(r.clone()),
        crate::Claim::Invalid(claim) => {
            notes.push(format!(
                "embedded claim '{claim}' is not an owner/repo; ignoring it"
            ));
            None
        }
        crate::Claim::Unreadable(e) => {
            notes.push(e.clone());
            None
        }
        crate::Claim::Absent => None,
    };
    verify_digest(
        subject.digest(),
        claimed_repo,
        notes,
        options,
        providers,
        root,
        root_source,
    )
    .await
}

/// Looks up and verifies an already-hashed file. `claimed_repo` must already be validated.
pub async fn verify_digest(
    digest_hex: &str,
    claimed_repo: Option<String>,
    notes: Vec<String>,
    options: &Options,
    providers: &[Box<dyn Provider>],
    root: &TrustedRoot,
    root_source: TrustRootSource,
) -> Result<Report, String> {
    verify_digest_keeping_bundle(
        digest_hex,
        claimed_repo,
        notes,
        options,
        providers,
        root,
        root_source,
    )
    .await
    .map(|(report, _)| report)
}

/// Like [`verify_digest`], also returning the bundle that verified (for `verified` and `mismatch`).
pub async fn verify_digest_keeping_bundle(
    digest_hex: &str,
    claimed_repo: Option<String>,
    notes: Vec<String>,
    options: &Options,
    providers: &[Box<dyn Provider>],
    root: &TrustedRoot,
    root_source: TrustRootSource,
) -> Result<(Report, Option<Bundle>), String> {
    let digest = Sha256Hash::from_hex(digest_hex).map_err(|e| e.to_string())?;
    let queried_repo = options.repo.clone().or_else(|| claimed_repo.clone());
    let claim_conflict = match (claimed_repo.as_deref(), queried_repo.as_deref()) {
        (Some(claimed), Some(queried)) => !same_repo(claimed, queried),
        _ => false,
    };

    let mut report = Report {
        status: Status::NotChecked,
        file_sha256: digest_hex.to_string(),
        claimed_repo: claimed_repo.clone(),
        queried_repo: queried_repo.clone(),
        provider: None,
        identity: None,
        is_provenance: false,
        claim_conflict,
        attestation_id: None,
        log_index: None,
        rate_limit: None,
        trust_root: root_source,
        notes,
        searched: Vec::new(),
        expected_repo_id: options.repo_id.clone(),
        expected_owner_id: options.owner_id.clone(),
    };
    if root_source == TrustRootSource::Embedded {
        report.notes.push(EMBEDDED_ROOT_NOTE.into());
    }
    let verifier = Verifier::new(root).map_err(|e| format!("trust root unusable: {e}"))?;

    let mut answered_empty = false;
    let mut failed = false;
    let mut invalid = false;
    for provider in providers {
        match provider.fetch(digest_hex, queried_repo.as_deref()).await {
            Err(ProviderError::NotApplicable(why)) => {
                report.notes.push(format!("{}: {why}", provider.name()));
            }
            Err(ProviderError::Failed {
                message,
                rate_limit,
            }) => {
                failed = true;
                report.rate_limit = rate_limit.or(report.rate_limit.take());
                report.notes.push(format!("{}: {message}", provider.name()));
            }
            Ok(fetched) => {
                if fetched.rate_limit.is_some() {
                    report.rate_limit = fetched.rate_limit.clone();
                }
                if fetched.retried {
                    report.notes.push(format!(
                        "{}: the server returned an error; retried once",
                        provider.name()
                    ));
                }
                if fetched.skipped > 0 {
                    report.notes.push(format!(
                        "{}: ignored {} entries that could not be turned into a bundle",
                        provider.name(),
                        fetched.skipped
                    ));
                }
                if !fetched.failures.is_empty() {
                    failed = true;
                    for why in &fetched.failures {
                        report.notes.push(format!("{}: {why}", provider.name()));
                    }
                }
                if fetched.bundles.is_empty() {
                    answered_empty = true;
                    report.searched.push(provider.name().to_string());
                    continue;
                }
                // Every bundle is checked before one is chosen: another identity's attestation of
                // the same bytes must not hide one that names the expected repo.
                let expected = options.repo.as_deref().or(claimed_repo.as_deref());
                let mut rejected = Vec::new();
                let mut not_provenance = Vec::new();
                let mut verified = Vec::new();
                for (i, bundle) in fetched.bundles.iter().enumerate() {
                    match verify_bundle(&verifier, digest, bundle) {
                        Ok((identity, is_prov)) => verified.push((i, identity, is_prov)),
                        Err(BundleProblem::NotProvenance(e)) => not_provenance.push(e),
                        Err(BundleProblem::Invalid(e)) => {
                            invalid = true;
                            rejected.push(e);
                        }
                    }
                }
                for e in &not_provenance {
                    report.notes.push(format!(
                        "{}: ignored a signed attestation of this file: {e}",
                        provider.name()
                    ));
                }
                let chosen = {
                    let mismatch = |repo: Option<&str>, id: &Identity| {
                        is_mismatch(repo, expected) || ids_differ(id, options)
                    };
                    let repos: Vec<(Option<&str>, &Identity)> = verified
                        .iter()
                        .map(|(_, id, _)| (id.repo.as_deref(), id))
                        .collect();
                    pick_match(&repos, |(repo, id)| !mismatch(*repo, id))
                };
                if let Some(k) = chosen {
                    let (i, identity, is_prov) = verified.swap_remove(k);
                    if let Some(note) = other_issuer_note(provider.name(), &identity) {
                        report.notes.push(note);
                    }
                    if !rejected.is_empty() {
                        report.notes.push(format!(
                            "{}: {} other attestation(s) did not verify against the public Sigstore root: {}",
                            provider.name(),
                            rejected.len(),
                            rejected[0]
                        ));
                    }
                    let mismatched = is_mismatch(identity.repo.as_deref(), expected)
                        || ids_differ(&identity, options);
                    if mismatched && failed {
                        report.status = Status::LookupFailed;
                        return Ok((report, None));
                    }
                    report.provider = Some(provider.name().to_string());
                    report.status = if mismatched {
                        Status::Mismatch
                    } else {
                        Status::Verified
                    };
                    report.identity = Some(identity);
                    report.is_provenance = is_prov;
                    report.attestation_id = fetched.attestation_id(i);
                    report.log_index = log_index(&fetched.bundles[i]);
                    return Ok((report, Some(fetched.bundles[i].clone())));
                }
                for e in rejected {
                    report.notes.push(if provider.lenient() {
                        format!(
                            "{}: a bundle beside this file is for other bytes: {e}",
                            provider.name()
                        )
                    } else {
                        format!("{}: attestation did not verify: {e}", provider.name())
                    });
                }
                if !not_provenance.is_empty() {
                    answered_empty = true;
                    report.searched.push(provider.name().to_string());
                }
            }
        }
    }

    report.status = if invalid {
        Status::VerificationFailed
    } else if failed {
        Status::LookupFailed
    } else if answered_empty {
        Status::NoAttestation
    } else {
        Status::NotChecked
    };
    if let Some(text) =
        verdict_text(&report, None).filter(|_| report.status == Status::NoAttestation)
    {
        report.notes.push(text);
    }
    Ok((report, None))
}

/// Why a verified certificate names no repository, when the cause is that GitHub Actions did not issue it.
fn other_issuer_note(provider: &str, identity: &Identity) -> Option<String> {
    if identity.repo.is_some()
        || identity.issuer.as_deref() == Some(crate::identity::GITHUB_ACTIONS_ISSUER)
    {
        return None;
    }
    let who = identity
        .issuer
        .as_deref()
        .map_or("no issuer".to_string(), |i| format!("the issuer {i}"));
    Some(format!(
        "{provider}: the certificate comes from {who}, not GitHub Actions, so it names no GitHub repository"
    ))
}

/// Whether an identity's repo is not the expected one; a certificate with no repo never matches.
fn is_mismatch(actual: Option<&str>, expected: Option<&str>) -> bool {
    match (actual, expected) {
        (Some(actual), Some(want)) => !same_repo(actual, want),
        (None, Some(_)) => true,
        _ => false,
    }
}

/// Whether the certificate lacks an id that was required of it; a certificate without the id never matches.
fn ids_differ(identity: &Identity, options: &Options) -> bool {
    let differs = |want: &Option<String>, got: &Option<String>| {
        want.as_deref().is_some_and(|w| got.as_deref() != Some(w))
    };
    differs(&options.repo_id, &identity.repo_id) || differs(&options.owner_id, &identity.owner_id)
}

/// Which verified bundle to report: the first that matches, else the first.
fn pick_match<T>(items: &[T], is_match: impl Fn(&T) -> bool) -> Option<usize> {
    items
        .iter()
        .position(is_match)
        .or_else(|| (!items.is_empty()).then_some(0))
}

/// The headline for a verified, mismatched or empty result, shared by the CLI and the tab.
/// A verified result says two things: the file's hash is the one attested (unchanged), and the
/// certificate names the builder (came from there). `claimed` is the repo the file or the user named.
pub fn verdict_text(report: &Report, claimed: Option<&str>) -> Option<String> {
    let repo = report.identity.as_ref().and_then(|i| i.repo.as_deref());
    let signer = report
        .identity
        .as_ref()
        .and_then(|i| i.san.as_deref())
        .unwrap_or("the signer shown below");
    let headline = match report.status {
        // Only a certificate that names a repository says where the file was built; one from a
        // personal identity is a signature on these bytes and nothing more.
        Status::Verified => {
            let base = match (report.is_provenance, repo) {
                (true, Some(repo)) => format!(
                    "Verified: this file is unchanged since it was built, and it was built by {repo}."
                ),
                _ => format!(
                    "Signed by {signer}. This is a signature on this file, not build provenance."
                ),
            };
            Some(if report.unconstrained() {
                format!("{base} No repo was expected, so the signer was compared with nothing.")
            } else {
                base
            })
        }
        Status::Mismatch => {
            let claimed = claimed.or(report.queried_repo.as_deref()).unwrap_or("?");
            Some(match repo {
                Some(repo) if report.id_mismatch().is_some() && report.queried_repo.as_deref().is_none_or(|q| same_repo(repo, q)) => {
                    let why = report.id_mismatch().unwrap_or_default();
                    if report.queried_repo.is_some() {
                        format!("Mismatch: this file is unchanged since it was built, and it was built by a repository named {repo}, but {why}. The name matches; the repository behind it is not the one expected.")
                    } else {
                        format!("Mismatch: this file is unchanged since it was built, and it was built by {repo}, but {why}.")
                    }
                }
                Some(repo) => format!(
                    "Mismatch: this file is unchanged since it was built, but it was built by {repo}, not {claimed}."
                ),
                None => format!(
                    "Mismatch: this file is signed by {signer}, which names no repository, not {claimed}."
                ),
            })
        }
        Status::NoAttestation => {
            let places: Vec<String> = report
                .searched
                .iter()
                .map(|name| match (name.as_str(), &report.queried_repo) {
                    ("github", Some(repo)) => format!("GitHub for {repo}"),
                    ("github", None) => "GitHub".to_string(),
                    ("rekor-v1", _) => "the Rekor v1 log".to_string(),
                    (other, _) => other.to_string(),
                })
                .collect();
            let searched = if places.is_empty() {
                "the places asked".to_string()
            } else {
                places.join(" and ")
            };
            Some(format!(
                "No attestation found (this is not a sign the file is unsafe). Searched {searched}; \
                 that cannot tell a file never attested from one changed since its build, or one \
                 attested where the search did not look. A bundle file for this release settles it."
            ))
        }
        _ => None,
    };
    headline.map(|h| {
        if report.is_cached_fallback() {
            format!("Cached answer (live lookup failed): {h}")
        } else {
            h
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Fetched;

    const BUNDLE: &str =
        include_str!("../tests/fixtures/cli-2.102.0-windows-amd64-zip.bundle.json");
    const DIGEST: &str = "ae64e556ecc240b200f7eba60d550e4bb60d78e860e69dd88c449405b86067f4";

    enum Mock {
        Bundle,
        BundleWithPageId(u64),
        Empty,
        Retried,
        Fail,
        CouldNotDownload,
        UnusableData,
    }

    #[async_trait::async_trait]
    impl Provider for Mock {
        fn name(&self) -> &'static str {
            "mock"
        }
        async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
            match self {
                Mock::Bundle => Ok(Fetched {
                    bundles: vec![Bundle::from_json(BUNDLE).unwrap()],
                    ..Fetched::default()
                }),
                Mock::BundleWithPageId(id) => Ok(Fetched {
                    bundles: vec![Bundle::from_json(BUNDLE).unwrap()],
                    attestation_ids: vec![Some(*id)],
                    ..Fetched::default()
                }),
                Mock::Empty => Ok(Fetched::default()),
                Mock::Retried => Ok(Fetched {
                    retried: true,
                    ..Fetched::default()
                }),
                Mock::Fail => Err(ProviderError::failed("offline")),
                Mock::CouldNotDownload => Ok(Fetched {
                    failures: vec!["could not download an attestation: HTTP 503".into()],
                    ..Fetched::default()
                }),
                Mock::UnusableData => Ok(Fetched {
                    skipped: 1,
                    ..Fetched::default()
                }),
            }
        }
    }

    async fn run(mock: Mock, digest: &str, claim: Option<&str>) -> Report {
        let (root, src) = (
            TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).unwrap(),
            TrustRootSource::Embedded,
        );
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(mock)];
        verify_digest(
            digest,
            claim.map(str::to_string),
            vec![],
            &Options::default(),
            &providers,
            &root,
            src,
        )
        .await
        .unwrap()
    }

    async fn run_expecting(claim: Option<&str>, options: Options) -> Report {
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).unwrap();
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Mock::Bundle)];
        verify_digest(
            DIGEST,
            claim.map(str::to_string),
            vec![],
            &options,
            &providers,
            &root,
            TrustRootSource::Embedded,
        )
        .await
        .unwrap()
    }

    fn report_for_test() -> Report {
        Report {
            status: Status::Mismatch,
            file_sha256: DIGEST.into(),
            claimed_repo: None,
            queried_repo: None,
            provider: None,
            identity: None,
            is_provenance: true,
            claim_conflict: false,
            attestation_id: None,
            log_index: None,
            rate_limit: None,
            trust_root: TrustRootSource::Embedded,
            notes: vec![],
            searched: vec![],
            expected_repo_id: None,
            expected_owner_id: None,
        }
    }

    fn pinned(repo_id: Option<&str>, owner_id: Option<&str>) -> Options {
        Options {
            repo_id: repo_id.map(str::to_string),
            owner_id: owner_id.map(str::to_string),
            ..Options::default()
        }
    }

    #[tokio::test]
    async fn a_pinned_repository_and_owner_id_that_the_certificate_carries_verify() {
        let r = run_expecting(Some("cli/cli"), pinned(Some("212613049"), Some("59704711"))).await;
        assert_eq!(r.status, Status::Verified);
        assert_eq!(r.id_mismatch(), None);
        assert!(!r.unconstrained());
        assert_eq!(r.judge().exit_code, EXIT_VERIFIED);
    }

    #[tokio::test]
    async fn another_repository_id_behind_the_same_name_is_a_mismatch_that_says_so() {
        let r = run_expecting(Some("cli/cli"), pinned(Some("999"), None)).await;
        assert_eq!(r.status, Status::Mismatch);
        let j = r.judge();
        assert_eq!(j.exit_code, EXIT_MISMATCH);
        assert_eq!(j.outcome, Outcome::Bad);
        assert!(
            j.headline.contains("built by a repository named cli/cli")
                && j.headline
                    .contains("its repository id is 212613049, not the expected 999"),
            "{}",
            j.headline
        );
        let r = run_expecting(Some("cli/cli"), pinned(None, Some("1"))).await;
        assert_eq!(r.status, Status::Mismatch);
        assert!(r
            .judge()
            .headline
            .contains("its owner id is 59704711, not the expected 1"));
    }

    #[tokio::test]
    async fn an_id_alone_is_an_expectation_and_a_wrong_one_is_a_mismatch() {
        let ok = run_expecting(None, pinned(Some("212613049"), None)).await;
        assert_eq!(ok.status, Status::Verified);
        assert!(
            !ok.unconstrained(),
            "an id was expected, so it was compared"
        );
        assert_eq!(ok.judge().exit_code, EXIT_VERIFIED);
        let bad = run_expecting(None, pinned(Some("7"), None)).await;
        assert_eq!(bad.status, Status::Mismatch);
        assert_eq!(bad.judge().exit_code, EXIT_MISMATCH);
        assert_eq!(
            bad.judge().headline,
            "Mismatch: this file is unchanged since it was built, and it was built by cli/cli, but its repository id is 212613049, not the expected 7."
        );
        let none = run_expecting(None, Options::default()).await;
        assert!(none.unconstrained());
    }

    #[test]
    fn a_certificate_without_the_pinned_id_never_matches_it() {
        let opts = pinned(Some("1"), None);
        assert!(ids_differ(&Identity::default(), &opts));
        let id = Identity {
            repo_id: Some("1".into()),
            ..Identity::default()
        };
        assert!(!ids_differ(&id, &opts));
        assert!(!ids_differ(&Identity::default(), &Options::default()));
        let no_id_report = Report {
            expected_repo_id: Some("1".into()),
            identity: Some(Identity::default()),
            ..report_for_test()
        };
        assert!(no_id_report
            .id_mismatch()
            .unwrap()
            .contains("carries no repository id"));
    }

    #[test]
    fn the_first_bundle_with_the_right_ids_is_chosen() {
        let a = Identity {
            repo: Some("o/r".into()),
            repo_id: Some("1".into()),
            ..Identity::default()
        };
        let b = Identity {
            repo: Some("o/r".into()),
            repo_id: Some("2".into()),
            ..Identity::default()
        };
        let opts = pinned(Some("2"), None);
        let items = [&a, &b];
        assert_eq!(
            pick_match(&items, |id| !is_mismatch(id.repo.as_deref(), Some("o/r"))
                && !ids_differ(id, &opts)),
            Some(1)
        );
    }

    fn with_payload(bundle: &Bundle, payload: &[u8]) -> Bundle {
        use sigstore_verify::types::PayloadBytes;
        let mut bundle = bundle.clone();
        let SignatureContent::DsseEnvelope(envelope) = &mut bundle.content else {
            panic!("the fixture is a DSSE bundle");
        };
        envelope.payload = PayloadBytes::from_bytes(payload);
        bundle
    }

    #[test]
    fn only_a_build_provenance_statement_counts_as_provenance() {
        let real = Bundle::from_json(BUNDLE).unwrap();
        assert!(check_predicate_type(&real).is_ok());
        for (predicate, ok) in [
            ("https://slsa.dev/provenance/v1", true),
            ("https://slsa.dev/provenance/v0.2", true),
            ("https://spdx.dev/Document", false),
            ("https://slsa.dev/provenance/v1/extra", false),
            ("", false),
        ] {
            let statement = format!(
                r#"{{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"{predicate}","predicate":{{}}}}"#
            );
            let bundle = with_payload(&real, statement.as_bytes());
            assert_eq!(check_predicate_type(&bundle).is_ok(), ok, "{predicate}");
        }
        assert!(check_predicate_type(&with_payload(&real, br#"{"subject":[]}"#)).is_err());
        assert!(check_predicate_type(&with_payload(&real, b"not json")).is_err());
    }

    #[tokio::test]
    async fn a_result_checked_against_the_built_in_root_says_so() {
        let embedded = run(Mock::Empty, DIGEST, Some("cli/cli")).await;
        assert!(embedded.notes.iter().any(|n| n == EMBEDDED_ROOT_NOTE));

        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).unwrap();
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Mock::Empty)];
        let fetched = verify_digest(
            DIGEST,
            Some("cli/cli".into()),
            vec![],
            &Options::default(),
            &providers,
            &root,
            TrustRootSource::Tuf,
        )
        .await
        .unwrap();
        assert!(!fetched.notes.iter().any(|n| n == EMBEDDED_ROOT_NOTE));
    }

    #[test]
    fn only_a_github_actions_certificate_names_a_repository_and_its_ids() {
        let root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).unwrap();
        let verifier = Verifier::new(&root).unwrap();
        let bundle = Bundle::from_json(BUNDLE).unwrap();
        let digest = Sha256Hash::from_hex(DIGEST).unwrap();
        let result = verifier
            .verify(digest, &bundle, &VerificationPolicy::any_identity())
            .unwrap();
        let mut cert = result.certificate().unwrap().clone();

        let real = Identity::from_certificate(&cert, None);
        assert_eq!(real.repo.as_deref(), Some("cli/cli"));
        assert_eq!(real.owner.as_deref(), Some("cli"));
        assert_eq!(real.repo_id.as_deref(), Some("212613049"));
        assert_eq!(real.owner_id.as_deref(), Some("59704711"));

        for issuer in [
            Some("https://accounts.google.com"),
            Some("https://token.actions.githubusercontent.com.evil.example"),
            None,
        ] {
            cert.issuer = issuer.map(str::to_string);
            let other = Identity::from_certificate(&cert, None);
            assert_eq!(other.repo, None, "{issuer:?}");
            assert_eq!(other.owner, None, "{issuer:?}");
            assert_eq!(other.repo_id, None, "{issuer:?}");
            assert_eq!(other.owner_id, None, "{issuer:?}");
            assert_eq!(other.issuer.as_deref(), issuer);
            assert!(is_mismatch(other.repo.as_deref(), Some("cli/cli")));
        }
    }

    #[test]
    fn a_certificate_from_another_issuer_gets_a_note_naming_it() {
        let other = Identity {
            issuer: Some("https://accounts.google.com".into()),
            ..Identity::default()
        };
        assert_eq!(
            other_issuer_note("github", &other).as_deref(),
            Some("github: the certificate comes from the issuer https://accounts.google.com, not GitHub Actions, so it names no GitHub repository")
        );
        let none = Identity::default();
        assert!(other_issuer_note("github", &none)
            .unwrap()
            .contains("no issuer"));
        let gh = Identity {
            repo: Some("cli/cli".into()),
            issuer: Some(crate::identity::GITHUB_ACTIONS_ISSUER.into()),
            ..Identity::default()
        };
        assert_eq!(other_issuer_note("github", &gh), None);
        let gh_without_repo = Identity {
            issuer: Some(crate::identity::GITHUB_ACTIONS_ISSUER.into()),
            ..Identity::default()
        };
        assert_eq!(other_issuer_note("github", &gh_without_repo), None);
    }

    #[tokio::test]
    async fn real_bundle_verifies_and_identity_comes_from_certificate() {
        let r = run(Mock::Bundle, DIGEST, Some("CLI/cli")).await;
        assert_eq!(r.status, Status::Verified);
        let id = r.identity.unwrap();
        assert_eq!(id.repo.as_deref(), Some("cli/cli"));
        assert_eq!(id.owner.as_deref(), Some("cli"));
        assert_eq!(id.repo_id.as_deref(), Some("212613049"));
        assert_eq!(id.owner_id.as_deref(), Some("59704711"));
        assert_eq!(
            id.issuer.as_deref(),
            Some("https://token.actions.githubusercontent.com")
        );
        assert_eq!(
            id.workflow.as_deref(),
            Some(".github/workflows/deployment.yml")
        );
        assert_eq!(
            id.commit.as_deref(),
            Some("fc4b137cdef0a6bd28fd461b7cf9c84a5812a8cd")
        );
        assert!(id.signed_at.is_some());
    }

    #[tokio::test]
    async fn report_carries_the_log_index_and_the_page_id_of_the_verified_bundle() {
        let r = run(Mock::BundleWithPageId(53_806_567), DIGEST, Some("cli/cli")).await;
        assert_eq!(r.status, Status::Verified);
        assert_eq!(r.attestation_id, Some(53_806_567));
        assert_eq!(r.log_index, Some(3_010_358_693));
        let plain = run(Mock::Bundle, DIGEST, Some("cli/cli")).await;
        assert_eq!(plain.attestation_id, None);
    }

    #[test]
    fn no_tlog_entry_or_index_zero_gives_no_log_index() {
        let mut bundle = Bundle::from_json(BUNDLE).unwrap();
        assert_eq!(log_index(&bundle), Some(3_010_358_693));
        bundle.verification_material.tlog_entries[0].log_index = Default::default();
        assert_eq!(log_index(&bundle), None);
        bundle.verification_material.tlog_entries.clear();
        assert_eq!(log_index(&bundle), None);
    }

    #[test]
    fn reports_from_before_the_new_fields_still_parse() {
        let old = r#"{"status":"verified","file_sha256":"ab","claimed_repo":null,"queried_repo":null,
            "provider":null,"identity":null,"rate_limit":null,"trust_root":"tuf","notes":[]}"#;
        let r: Report = serde_json::from_str(old).unwrap();
        assert_eq!((r.attestation_id, r.log_index), (None, None));
    }

    #[test]
    fn a_matching_repo_is_chosen_over_an_earlier_foreign_one() {
        let want = Some("non7top/sigstore-shell");
        assert_eq!(
            pick_match(&[Some("evil/fork"), Some("non7top/sigstore-shell")], |r| {
                !is_mismatch(*r, want)
            }),
            Some(1)
        );
        assert_eq!(
            pick_match(&[None, Some("Non7top/Sigstore-Shell")], |r| !is_mismatch(
                *r, want
            )),
            Some(1)
        );
        assert_eq!(
            pick_match(&[Some("a/b"), Some("c/d")], |r| !is_mismatch(*r, want)),
            Some(0)
        );
        assert_eq!(
            pick_match(&[None], |r: &Option<&str>| !is_mismatch(*r, want)),
            Some(0)
        );
        assert_eq!(
            pick_match(&[], |r: &Option<&str>| !is_mismatch(*r, want)),
            None
        );
    }

    #[test]
    fn with_nothing_expected_the_first_verified_bundle_is_reported() {
        assert_eq!(
            pick_match(&[Some("a/b"), Some("c/d")], |r| !is_mismatch(*r, None)),
            Some(0)
        );
        assert!(!is_mismatch(None, None));
        assert!(!is_mismatch(Some("a/b"), None));
        assert!(is_mismatch(None, Some("a/b")));
        assert!(is_mismatch(Some("a/c"), Some("a/b")));
        assert!(!is_mismatch(Some("A/B"), Some("a/b")));
    }

    #[tokio::test]
    async fn claim_for_another_repo_is_a_mismatch() {
        let r = run(Mock::Bundle, DIGEST, Some("evil/repo")).await;
        assert_eq!(r.status, Status::Mismatch);
        assert_eq!(r.identity.unwrap().repo.as_deref(), Some("cli/cli"));
    }

    #[tokio::test]
    async fn bundle_for_a_different_digest_does_not_verify() {
        let other = "00".repeat(32);
        let r = run(Mock::Bundle, &other, Some("cli/cli")).await;
        assert_eq!(r.status, Status::VerificationFailed);
        assert!(r.identity.is_none());
    }

    #[tokio::test]
    async fn a_stored_bundle_verifies_like_a_fresh_one_with_no_other_provider() {
        let (root, src) = load_embedded_root().unwrap();
        let bundle = Bundle::from_json(BUNDLE).unwrap();
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(crate::StoredBundle::new(
            "github",
            bundle,
            Some(5),
        ))];
        let (report, kept) = verify_digest_keeping_bundle(
            DIGEST,
            Some("cli/cli".into()),
            vec![],
            &Options::default(),
            &providers,
            &root,
            src,
        )
        .await
        .unwrap();
        assert_eq!(report.status, Status::Verified);
        assert_eq!(report.provider.as_deref(), Some("github"));
        assert_eq!(report.attestation_id, Some(5));
        assert!(kept.is_some());
        let other = "00".repeat(32);
        let (report, kept) = verify_digest_keeping_bundle(
            &other,
            Some("cli/cli".into()),
            vec![],
            &Options::default(),
            &providers,
            &root,
            TrustRootSource::Embedded,
        )
        .await
        .unwrap();
        assert_eq!(report.status, Status::VerificationFailed);
        assert!(kept.is_none());
    }

    #[tokio::test]
    async fn an_unknown_stored_provider_name_is_reported_as_cache() {
        let bundle = Bundle::from_json(BUNDLE).unwrap();
        let name = crate::StoredBundle::new("evil <b>", bundle, None);
        assert_eq!(name.name(), "cache");
    }

    /// Needs the network once: an online load fills the TUF cache, the offline load must then
    /// serve it through full re-verification. Run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "needs network"]
    async fn the_offline_root_comes_from_the_verified_tuf_cache_after_an_online_load() {
        let (_, online) = load_trusted_root().await.unwrap();
        assert_eq!(online, TrustRootSource::Tuf);
        let (_, offline) = load_trusted_root_offline().await.unwrap();
        assert_eq!(offline, TrustRootSource::Tuf);
    }

    /// A planted trusted_root.json in the TUF cache must be rejected, not served.
    #[tokio::test]
    #[ignore = "needs network"]
    async fn a_tampered_tuf_cache_is_not_served_as_the_trust_root() {
        let dir = std::env::temp_dir().join(format!("pc-tuf-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("XDG_CACHE_HOME", &dir);
        let (_, online) = load_trusted_root().await.unwrap();
        assert_eq!(online, TrustRootSource::Tuf);
        let mut planted = 0;
        let mut stack = vec![dir.clone()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path
                    .file_name()
                    .is_some_and(|n| n.to_string_lossy().contains("trusted_root"))
                {
                    std::fs::write(&path, br#"{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1","tlogs":[],"certificateAuthorities":[],"ctlogs":[],"timestampAuthorities":[]}"#).unwrap();
                    planted += 1;
                }
            }
        }
        assert!(planted > 0, "no cached trusted_root found to tamper with");
        let offline = load_trusted_root_offline().await;
        assert!(
            offline.is_err(),
            "tampered TUF cache must fail closed, not fall back to embedded root: {offline:?}"
        );
        let (_, repaired) = load_trusted_root().await.unwrap();
        assert_eq!(repaired, TrustRootSource::Tuf);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn root_policy_from_bool() {
        assert_eq!(RootPolicy::from(false), RootPolicy::Tuf);
        assert_eq!(RootPolicy::from(true), RootPolicy::TufOrEmbedded);
    }

    #[tokio::test]
    async fn offline_tuf_load_with_no_cache_fails_closed_instead_of_falling_back_to_embedded() {
        let dir = std::env::temp_dir().join(format!("pc-tuf-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        std::env::set_var("XDG_CACHE_HOME", &dir);
        let default_result = load_trusted_root_offline().await;
        assert!(
            default_result.is_err(),
            "TUF load with no cache must error, not fall back to embedded root: {default_result:?}"
        );

        let opt_in = load_trusted_root_offline_with_policy(RootPolicy::TufOrEmbedded).await;
        assert_eq!(
            opt_in.unwrap().1,
            TrustRootSource::Embedded,
            "opt-in policy must fall back to embedded root"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn verified_says_unchanged_and_names_the_builder_from_the_certificate() {
        let r = run(Mock::Bundle, DIGEST, Some("someone/else")).await;
        let r = Report {
            status: Status::Verified,
            ..r
        };
        assert_eq!(
            verdict_text(&r, None).unwrap(),
            "Verified: this file is unchanged since it was built, and it was built by cli/cli."
        );
    }

    #[tokio::test]
    async fn mismatch_says_the_hash_matched_but_the_builder_is_not_the_claimed_repo() {
        let r = run(Mock::Bundle, DIGEST, Some("evil/repo")).await;
        assert_eq!(r.status, Status::Mismatch);
        let text = verdict_text(&r, Some("evil/repo")).unwrap();
        assert!(text.starts_with("Mismatch: this file is unchanged since it was built"));
        assert!(text.contains("built by cli/cli, not evil/repo"));
    }

    #[tokio::test]
    async fn no_attestation_names_where_it_looked_and_how_to_settle_it() {
        let r = run(Mock::Empty, DIGEST, Some("cli/cli")).await;
        assert_eq!(r.searched, ["mock"]);
        let text = verdict_text(&r, None).unwrap();
        assert!(text.contains("Searched mock;"), "{text}");
        assert!(text.contains("changed since its build"));
        assert!(text.contains("bundle file"));
        assert!(!text.contains("most files"));
        assert!(r.notes.contains(&text));

        let github = Report {
            searched: vec!["github".into(), "rekor-v1".into()],
            expected_repo_id: None,
            expected_owner_id: None,
            ..r
        };
        let text = verdict_text(&github, None).unwrap();
        assert!(text.contains("Searched GitHub for cli/cli and the Rekor v1 log;"));
    }

    fn report_with(status: Status, repo: Option<&str>, san: Option<&str>) -> Report {
        Report {
            status,
            file_sha256: String::new(),
            claimed_repo: None,
            queried_repo: Some("o/r".into()),
            provider: Some("rekor-v1".into()),
            identity: Some(crate::Identity {
                repo: repo.map(str::to_string),
                san: san.map(str::to_string),
                ..crate::Identity::default()
            }),
            is_provenance: repo.is_some(),
            claim_conflict: false,
            attestation_id: None,
            log_index: None,
            rate_limit: None,
            trust_root: TrustRootSource::Embedded,
            notes: vec![],
            searched: vec![],
            expected_repo_id: None,
            expected_owner_id: None,
        }
    }

    #[test]
    fn a_personal_signature_is_not_described_as_a_build() {
        let verified = report_with(Status::Verified, None, Some("someone@example.org"));
        assert_eq!(
            verdict_text(&verified, None).unwrap(),
            "Signed by someone@example.org. This is a signature on this file, not build provenance."
        );
        let anonymous = report_with(Status::Verified, None, None);
        assert!(verdict_text(&anonymous, None)
            .unwrap()
            .starts_with("Signed by the signer shown below."));
        let mismatch = report_with(Status::Mismatch, None, Some("someone@example.org"));
        let text = verdict_text(&mismatch, Some("o/r")).unwrap();
        assert!(
            text.contains("signed by someone@example.org") && text.contains("names no repository")
        );
        assert!(!text.contains("built by"), "{text}");
    }

    #[test]
    fn a_certificate_with_a_repo_still_says_built_by() {
        let r = report_with(
            Status::Verified,
            Some("o/r"),
            Some("https://github.com/o/r/.github/workflows/x.yml@refs/heads/master"),
        );
        assert_eq!(
            verdict_text(&r, None).unwrap(),
            "Verified: this file is unchanged since it was built, and it was built by o/r."
        );
    }

    #[tokio::test]
    async fn partial_download_failure_with_mismatching_bundle_is_lookup_failed() {
        struct PartialFail;
        #[async_trait::async_trait]
        impl Provider for PartialFail {
            fn name(&self) -> &'static str {
                "github"
            }
            async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
                let bundle = Bundle::from_json(include_str!(
                    "../tests/fixtures/cli-2.102.0-windows-amd64-zip.bundle.json"
                ))
                .unwrap();
                Ok(Fetched {
                    bundles: vec![bundle],
                    failures: vec!["could not download an attestation: HTTP 503".into()],
                    ..Fetched::default()
                })
            }
        }
        let root = load_embedded_root().unwrap().0;
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(PartialFail)];
        let r = verify_digest(
            DIGEST,
            Some("other/repo".into()),
            vec![],
            &Options::default(),
            &providers,
            &root,
            TrustRootSource::Embedded,
        )
        .await
        .unwrap();
        assert_eq!(r.status, Status::LookupFailed);
    }

    #[tokio::test]
    async fn message_signature_bundle_with_repo_says_signed_by_not_built_by() {
        let bundle =
            Bundle::from_json(include_str!("../tests/fixtures/SHA256SUMS.cosign.bundle")).unwrap();
        let digest = "d514b7ce1e3d3d82647a0c312c114a544edd52b2afd134eb3b93c77b5c5c7a33";
        let provider = crate::StoredBundle::new("github", bundle, None);
        let root = load_embedded_root().unwrap().0;
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(provider)];
        let r = verify_digest(
            digest,
            Some("non7top/sigstore-shell".into()),
            vec![],
            &Options::default(),
            &providers,
            &root,
            TrustRootSource::Embedded,
        )
        .await
        .unwrap();
        assert_eq!(r.status, Status::Verified);
        let text = verdict_text(&r, None).unwrap();
        assert!(
            !text.contains("built by"),
            "message signature should not say built by: {text}"
        );
        assert!(
            text.contains("Signed by") && text.contains("not build provenance"),
            "{text}"
        );
    }

    #[test]
    fn other_statuses_have_no_shared_verdict_text() {
        let r = Report {
            status: Status::LookupFailed,
            file_sha256: String::new(),
            claimed_repo: None,
            queried_repo: None,
            provider: None,
            identity: None,
            is_provenance: false,
            claim_conflict: false,
            attestation_id: None,
            log_index: None,
            rate_limit: None,
            trust_root: TrustRootSource::Embedded,
            notes: vec![],
            searched: vec![],
            expected_repo_id: None,
            expected_owner_id: None,
        };
        assert!(verdict_text(&r, None).is_none());
    }

    #[tokio::test]
    async fn an_attestation_that_could_not_be_downloaded_is_a_failed_lookup_not_none() {
        let r = run(Mock::CouldNotDownload, DIGEST, Some("cli/cli")).await;
        assert_eq!(r.status, Status::LookupFailed);
        assert!(r.notes.iter().any(|n| n.contains("HTTP 503")));
        assert!(!r
            .notes
            .iter()
            .any(|n| n.starts_with("No attestation found")));
    }

    #[tokio::test]
    async fn data_that_arrived_unusable_is_still_no_attestation_with_a_note() {
        let r = run(Mock::UnusableData, DIGEST, Some("cli/cli")).await;
        assert_eq!(r.status, Status::NoAttestation);
        assert!(r.notes.iter().any(|n| n.contains("ignored 1 entries")));
    }

    #[tokio::test]
    async fn empty_answer_is_no_attestation() {
        let r = run(Mock::Empty, DIGEST, Some("cli/cli")).await;
        assert_eq!(r.status, Status::NoAttestation);
    }

    #[tokio::test]
    async fn a_retry_is_noted_in_the_report() {
        let r = run(Mock::Retried, DIGEST, Some("cli/cli")).await;
        assert!(r.notes.iter().any(|n| n.contains("retried once")));
    }

    #[tokio::test]
    async fn provider_error_is_lookup_failed_not_no_attestation() {
        let r = run(Mock::Fail, DIGEST, Some("cli/cli")).await;
        assert_eq!(r.status, Status::LookupFailed);
    }

    #[tokio::test]
    async fn claim_conflict_is_computed_when_repo_differs_from_claim() {
        let (root, src) = (
            TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).unwrap(),
            TrustRootSource::Embedded,
        );
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Mock::Empty)];

        let rep_conflict = verify_digest(
            DIGEST,
            Some("victim/repo".into()),
            vec![],
            &Options {
                repo: Some("attacker/repo".into()),
                ..Options::default()
            },
            &providers,
            &root,
            src,
        )
        .await
        .unwrap();
        assert!(rep_conflict.claim_conflict);
        assert!(!rep_conflict.claim_overridden());

        let rep_same_case = verify_digest(
            DIGEST,
            Some("victim/repo".into()),
            vec![],
            &Options {
                repo: Some("VICTIM/REPO".into()),
                ..Options::default()
            },
            &providers,
            &root,
            src,
        )
        .await
        .unwrap();
        assert!(!rep_same_case.claim_conflict);

        let rep_no_claim = verify_digest(
            DIGEST,
            None,
            vec![],
            &Options {
                repo: Some("attacker/repo".into()),
                ..Options::default()
            },
            &providers,
            &root,
            src,
        )
        .await
        .unwrap();
        assert!(!rep_no_claim.claim_conflict);

        let mut verified_rep = rep_conflict;
        verified_rep.status = Status::Verified;
        assert!(verified_rep.claim_overridden());
    }

    #[tokio::test]
    async fn unreadable_claim_preserves_error_note_in_verify_file() {
        let dir = std::env::temp_dir().join(format!("pc-unreadable-claim-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("bad_mz.exe");
        std::fs::write(&file, b"MZ_bad_header").unwrap();

        let (root, src) = load_embedded_root().unwrap();
        let providers: Vec<Box<dyn Provider>> = vec![];
        let report = verify_file(&file, &Options::default(), &providers, &root, src)
            .await
            .unwrap();
        assert!(
            report
                .notes
                .iter()
                .any(|n| n.contains("not a readable PE file")),
            "expected note about unreadable PE file, got: {:?}",
            report.notes
        );
    }

    #[test]
    fn judge_covers_status_repo_cert_provider_matrix() {
        let statuses = [
            Status::Verified,
            Status::Mismatch,
            Status::NoAttestation,
            Status::LookupFailed,
            Status::VerificationFailed,
            Status::NotChecked,
        ];
        let queried_repos = [None, Some("o/r")];
        let cert_repos = [None, Some("o/r")];
        let providers = [None, Some("github"), Some("rekor-v1"), Some("bundle-file")];

        for status in statuses {
            for queried in queried_repos {
                for cert in cert_repos {
                    for provider in providers {
                        let rep = Report {
                            status,
                            file_sha256: "ab".repeat(32),
                            claimed_repo: queried.map(str::to_string),
                            queried_repo: queried.map(str::to_string),
                            provider: provider.map(str::to_string),
                            identity: cert.map(|r| Identity {
                                repo: Some(r.to_string()),
                                ..Identity::default()
                            }),
                            is_provenance: true,
                            claim_conflict: false,
                            attestation_id: None,
                            log_index: None,
                            rate_limit: None,
                            trust_root: TrustRootSource::Tuf,
                            notes: vec![],
                            searched: vec![],
                            expected_repo_id: None,
                            expected_owner_id: None,
                        };
                        let j = rep.judge_in(&jiff::tz::TimeZone::UTC);
                        assert!(!j.headline.is_empty());
                        match status {
                            Status::Verified => {
                                if queried.is_none() {
                                    assert_eq!(j.exit_code, EXIT_UNCONSTRAINED);
                                    assert_eq!(j.outcome, Outcome::Neutral);
                                } else if cert.is_some() {
                                    assert_eq!(j.exit_code, EXIT_VERIFIED);
                                    assert_eq!(j.outcome, Outcome::Good);
                                } else {
                                    assert_eq!(j.exit_code, EXIT_VERIFIED);
                                    assert_eq!(j.outcome, Outcome::Neutral);
                                }
                            }
                            Status::Mismatch => {
                                assert_eq!(j.exit_code, EXIT_MISMATCH);
                                assert_eq!(j.outcome, Outcome::Bad);
                            }
                            Status::NoAttestation => {
                                assert_eq!(j.exit_code, EXIT_NO_ATTESTATION);
                                assert_eq!(j.outcome, Outcome::Neutral);
                            }
                            Status::LookupFailed => {
                                assert_eq!(j.exit_code, EXIT_LOOKUP_FAILED);
                                assert_eq!(j.outcome, Outcome::Warn);
                            }
                            Status::VerificationFailed => {
                                assert_eq!(j.exit_code, EXIT_VERIFICATION_FAILED);
                                assert_eq!(j.outcome, Outcome::Bad);
                            }
                            Status::NotChecked => {
                                assert_eq!(j.exit_code, EXIT_NOT_CHECKED);
                                assert_eq!(j.outcome, Outcome::Neutral);
                            }
                        }
                    }
                }
            }
        }

        // Cached fallback must never exit 0 or be judged Good (#107).
        let cached_rep = Report {
            status: Status::Verified,
            file_sha256: "ab".repeat(32),
            claimed_repo: Some("o/r".into()),
            queried_repo: Some("o/r".into()),
            provider: Some("github".into()),
            identity: Some(Identity {
                repo: Some("o/r".into()),
                ..Identity::default()
            }),
            is_provenance: true,
            claim_conflict: false,
            attestation_id: None,
            log_index: None,
            rate_limit: None,
            trust_root: TrustRootSource::Tuf,
            notes: vec![CACHED_FALLBACK_NOTE.to_string()],
            searched: vec!["github".into()],
            expected_repo_id: None,
            expected_owner_id: None,
        };
        let cached_j = cached_rep.judge_in(&jiff::tz::TimeZone::UTC);
        assert_eq!(cached_j.exit_code, EXIT_CACHED_FALLBACK);
        assert_eq!(cached_j.outcome, Outcome::Warn);
    }
}
