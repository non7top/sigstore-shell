use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cache::Cache;
use crate::claim::Claim;
use crate::settings::Settings;
use crate::verify::{load_root, verify_digest, verify_digest_keeping_bundle, CACHED_FALLBACK_NOTE};
use crate::{
    Bundle, BundleFile, GithubProvider, Judgement, Options, Provider, RekorProvider, Report,
    RootPolicy, Status, StoredBundle, Subject, TrustRootSource, TrustedRoot, WebBundle,
};

pub const CACHED_NOTE: &str = "Result cached from a check on ";

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn format_time(s: &str) -> String {
    let body = match s.strip_suffix('Z') {
        Some(b) => b,
        None => s,
    };
    let body = body.split('.').next().unwrap_or(body);
    format!("{} UTC", body.replacen('T', " ", 1))
}

pub fn format_epoch(secs: u64) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(|| secs.to_string(), |t| format_time(&t.to_string()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Hashing { percent: u8 },
    Lookup,
}

#[derive(Debug, Clone)]
pub struct CheckRequest {
    pub path: PathBuf,
    pub repo: Option<String>,
    /// GitHub's id of the repository the certificate must name; the name alone is not an identity.
    pub repo_id: Option<String>,
    pub owner_id: Option<String>,
    pub bundle: Option<PathBuf>,
    pub bundle_url: Option<String>,
    pub rekor: Option<bool>,
    pub web_bundle: Option<bool>,
    pub refresh: bool,
    pub allow_embedded_root: bool,
    pub cache_dir: Option<PathBuf>,
    pub github_token: Option<String>,
}

impl CheckRequest {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            repo: None,
            repo_id: None,
            owner_id: None,
            bundle: None,
            bundle_url: None,
            rekor: None,
            web_bundle: None,
            refresh: false,
            allow_embedded_root: false,
            cache_dir: None,
            github_token: None,
        }
    }
}

pub type NoteHook<'a> = Box<dyn Fn(&str) + Send + Sync + 'a>;

#[derive(Default)]
pub struct Hooks<'a> {
    pub on_progress: Option<Box<dyn Fn(Phase) + Send + Sync + 'a>>,
    pub on_note: Option<NoteHook<'a>>,
    pub is_cancelled: Option<Box<dyn Fn() -> bool + Send + Sync + 'a>>,
}

pub struct ProviderPlan {
    pub providers: Vec<Box<dyn Provider>>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CheckResult {
    pub report: Report,
    pub judgement: Judgement,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CheckError {
    #[error("cancelled")]
    Cancelled,
    #[error("{0}")]
    Failed(String),
}

/// Plan the provider list for a check.
#[cfg(test)]
pub fn plan_providers(
    path: &Path,
    bundle: Option<&Path>,
    bundle_url: Option<&str>,
    rekor: bool,
    web_url: Option<&str>,
    token: Option<String>,
) -> Result<Vec<Box<dyn Provider>>, String> {
    plan_providers_with_notes(
        path,
        bundle,
        bundle_url,
        rekor,
        web_url.is_some(),
        web_url,
        token,
    )
    .map(|plan| plan.providers)
}

/// Plan the provider list and any user-facing consent/skip notices for a check.
pub fn plan_providers_with_notes(
    path: &Path,
    bundle: Option<&Path>,
    bundle_url: Option<&str>,
    rekor: bool,
    web_bundle: bool,
    web_url: Option<&str>,
    token: Option<String>,
) -> Result<ProviderPlan, String> {
    if let Some(bundle) = bundle {
        return Ok(ProviderPlan {
            providers: vec![Box::new(BundleFile::new(bundle))],
            notes: Vec::new(),
        });
    }
    if let Some(url) = bundle_url {
        let web = WebBundle::new(url)?;
        let notes = vec![format!("downloading the bundle from {}", web.host())];
        return Ok(ProviderPlan {
            providers: vec![Box::new(web)],
            notes,
        });
    }
    let mut notes = Vec::new();
    let mut providers: Vec<Box<dyn Provider>> = vec![Box::new(GithubProvider::new(token))];
    if let Some(sidecar) = BundleFile::beside(path) {
        providers.push(Box::new(sidecar));
    }
    if web_bundle {
        match web_url {
            Some(url) => match WebBundle::from_file_link(url) {
                Ok(web) => {
                    notes.push(format!(
                        "web-bundle downloads a bundle from {} only if the lookups before it do not verify the file",
                        web.host()
                    ));
                    providers.push(Box::new(web));
                }
                Err(e) => notes.push(format!(
                    "web-bundle skipped, the file's link is unusable: {e}"
                )),
            },
            None => {
                notes.push("web-bundle skipped, the file has no bundle link to try".to_string())
            }
        }
    }
    if rekor {
        providers.push(Box::new(RekorProvider::default()));
    }
    Ok(ProviderPlan { providers, notes })
}

pub const UNAUTHENTICATED_GITHUB_NOTE: &str =
    "GitHub lookup was unauthenticated (60 requests/hour per IP).";

fn pick_token(
    explicit: Option<String>,
    gh: Option<String>,
    github: Option<String>,
) -> Option<String> {
    [explicit, gh, github]
        .into_iter()
        .flatten()
        .find(|t| !t.is_empty())
}

fn resolve_github_token(explicit: Option<String>) -> Option<String> {
    pick_token(
        explicit,
        std::env::var("GH_TOKEN").ok(),
        std::env::var("GITHUB_TOKEN").ok(),
    )
}

/// GitHub's repository and owner ids are plain integers.
fn valid_id(id: &str) -> bool {
    (1..=20).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// Remove any cached attestation entry for `sha` from the user's cache directory.
pub fn clear_cached_result(sha: &str) -> bool {
    Cache::user().is_some_and(|c| c.remove(sha).is_ok())
}

/// Run a complete check: hash file, plan providers, check live lookup with fallback to cache.
pub async fn check(
    mut request: CheckRequest,
    hooks: &Hooks<'_>,
) -> Result<CheckResult, CheckError> {
    request.github_token = resolve_github_token(request.github_token);
    let allow_embedded = request.allow_embedded_root;
    check_with(
        request,
        hooks,
        move |offline| async move { load_root(offline, RootPolicy::from(allow_embedded)).await },
        None,
    )
    .await
}

pub async fn check_with<F, Fut>(
    request: CheckRequest,
    hooks: &Hooks<'_>,
    load_root: F,
    custom_providers: Option<&[Box<dyn Provider>]>,
) -> Result<CheckResult, CheckError>
where
    F: Fn(bool) -> Fut + Sync,
    Fut: Future<Output = Result<(TrustedRoot, TrustRootSource), String>>,
{
    for (what, id) in [
        ("repository", &request.repo_id),
        ("owner", &request.owner_id),
    ] {
        if let Some(id) = id.as_deref().filter(|id| !valid_id(id)) {
            return Err(CheckError::Failed(format!(
                "the expected {what} id must be 1 to 20 digits, got '{id}'"
            )));
        }
    }

    let total = std::fs::metadata(&request.path)
        .map_err(|e| CheckError::Failed(format!("{}: {e}", request.path.display())))?
        .len()
        .max(1);

    let subject = Subject::open_with(&request.path, |done| {
        if let Some(on_progress) = &hooks.on_progress {
            on_progress(Phase::Hashing {
                percent: u8::try_from(done.min(total) * 100 / total).unwrap_or(100),
            });
        }
        !hooks.is_cancelled.as_ref().is_some_and(|f| f())
    })
    .map_err(|e| CheckError::Failed(format!("{}: {e}", request.path.display())))?
    .ok_or(CheckError::Cancelled)?;

    let settings = Settings::load_default();
    let rekor = request.rekor.unwrap_or(settings.rekor);
    let web_bundle = request.web_bundle.unwrap_or(settings.web_bundle);
    let web_url = if web_bundle {
        subject.bundle_link()
    } else {
        None
    };

    let has_token = request.github_token.as_ref().is_some_and(|t| !t.is_empty());
    let mut plan_notes = Vec::new();
    let planned_providers: Vec<Box<dyn Provider>>;
    let providers = match custom_providers {
        Some(p) => p,
        None => {
            let plan = plan_providers_with_notes(
                &request.path,
                request.bundle.as_deref(),
                request.bundle_url.as_deref(),
                rekor,
                web_bundle,
                web_url,
                request.github_token,
            )
            .map_err(CheckError::Failed)?;
            planned_providers = plan.providers;
            plan_notes = plan.notes;
            &planned_providers
        }
    };

    if let Some(on_note) = &hooks.on_note {
        for note in &plan_notes {
            on_note(note);
        }
    }

    let cache = request.cache_dir.map(Cache::new).or_else(Cache::user);
    let expect = Options {
        repo: request.repo.clone(),
        repo_id: request.repo_id.clone(),
        owner_id: request.owner_id.clone(),
    };

    let mut notes = plan_notes;
    let claimed_repo = match subject.claim() {
        Claim::Repo(r) => Some(r.clone()),
        Claim::Invalid(claim) => {
            notes.push(format!(
                "embedded claim '{claim}' is not an owner/repo; ignoring it"
            ));
            None
        }
        Claim::Unreadable(e) => {
            notes.push(e.clone());
            None
        }
        Claim::Absent => None,
    };

    let mut report = resolve(
        subject.digest(),
        claimed_repo.as_deref(),
        notes,
        &expect,
        request.refresh,
        cache.as_ref(),
        providers,
        &load_root,
        hooks,
    )
    .await?;

    let github_planned = providers.iter().any(|p| p.name() == "github");
    if !has_token
        && !report.is_cached_fallback()
        && github_planned
        && report.status != Status::NotChecked
    {
        report.notes.push(UNAUTHENTICATED_GITHUB_NOTE.to_string());
    }

    let judgement = report.judge();
    Ok(CheckResult { report, judgement })
}

async fn wait_cancelled(hooks: &Hooks<'_>) {
    loop {
        if hooks.is_cancelled.as_ref().is_some_and(|f| f()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve<F, Fut>(
    sha: &str,
    claimed: Option<&str>,
    initial_notes: Vec<String>,
    expect: &Options,
    refresh: bool,
    cache: Option<&Cache>,
    providers: &[Box<dyn Provider>],
    load_root: &F,
    hooks: &Hooks<'_>,
) -> Result<Report, CheckError>
where
    F: Fn(bool) -> Fut + Sync,
    Fut: Future<Output = Result<(TrustedRoot, TrustRootSource), String>>,
{
    let provider_names: Vec<&str> = providers.iter().map(|p| p.name()).collect();

    if let Some(on_progress) = &hooks.on_progress {
        on_progress(Phase::Lookup);
    }

    let lookup = async {
        let (root, source) = load_root(false).await?;
        verify_digest_keeping_bundle(
            sha,
            claimed.map(str::to_string),
            initial_notes.clone(),
            expect,
            providers,
            &root,
            source,
        )
        .await
    };

    let live_res = tokio::select! {
        r = lookup => r,
        () = wait_cancelled(hooks) => return Err(CheckError::Cancelled),
    };

    match live_res {
        Ok((report, bundle)) => {
            if matches!(report.status, Status::Verified | Status::Mismatch) {
                if let Some(cache) = cache {
                    remember(cache, &report, bundle.as_ref(), &provider_names);
                }
                return Ok(report);
            }
            if report.status == Status::NoAttestation {
                if let Some(cache) = cache {
                    let _ = cache.remove(sha);
                }
                return Ok(report);
            }
            if report.status == Status::LookupFailed && !refresh {
                if let Some(cache) = cache {
                    if let Some(mut cached) = from_cache(
                        cache,
                        sha,
                        claimed,
                        &initial_notes,
                        expect,
                        &provider_names,
                        load_root,
                    )
                    .await
                    {
                        cached.rate_limit = report.rate_limit;
                        for note in report.notes.into_iter().skip(initial_notes.len()) {
                            if !cached.notes.contains(&note) {
                                cached.notes.push(note);
                            }
                        }
                        cached.notes.push(CACHED_FALLBACK_NOTE.to_string());
                        return Ok(cached);
                    }
                }
            }
            Ok(report)
        }
        Err(e) => {
            if !refresh {
                if let Some(cache) = cache {
                    if let Some(mut cached) = from_cache(
                        cache,
                        sha,
                        claimed,
                        &initial_notes,
                        expect,
                        &provider_names,
                        load_root,
                    )
                    .await
                    {
                        cached.notes.push(e);
                        cached.notes.push(CACHED_FALLBACK_NOTE.to_string());
                        return Ok(cached);
                    }
                }
            }
            Err(CheckError::Failed(e))
        }
    }
}

async fn from_cache<F, Fut>(
    cache: &Cache,
    sha: &str,
    claimed: Option<&str>,
    initial_notes: &[String],
    expect: &Options,
    providers: &[&str],
    load_root: &F,
) -> Option<Report>
where
    F: Fn(bool) -> Fut + Sync,
    Fut: Future<Output = Result<(TrustedRoot, TrustRootSource), String>>,
{
    let queried_repo = expect.repo.as_deref().or(claimed);
    let stored = cache.get(sha, queried_repo, providers, now_secs())?;
    let (root, source) = load_root(true).await.ok()?;
    let from_disk: Vec<Box<dyn Provider>> = vec![Box::new(StoredBundle::new(
        &stored.provider,
        stored.bundle,
        stored.attestation_id,
    ))];
    let mut report = verify_digest(
        sha,
        claimed.map(str::to_string),
        initial_notes.to_vec(),
        expect,
        &from_disk,
        &root,
        source,
    )
    .await
    .ok()?;
    if matches!(report.status, Status::Verified | Status::Mismatch) {
        report
            .notes
            .push(format!("{CACHED_NOTE}{}.", format_epoch(stored.fetched_at)));
        Some(report)
    } else {
        let _ = cache.remove(sha);
        None
    }
}

pub fn remember(cache: &Cache, report: &Report, bundle: Option<&Bundle>, providers: &[&str]) {
    match (report.status, bundle) {
        (Status::Verified | Status::Mismatch, _)
            if matches!(
                report.provider.as_deref(),
                Some("bundle-file" | "web-bundle")
            ) => {}
        (Status::Mismatch, _) if report.provider.as_deref() != Some("github") => {}
        (Status::Verified | Status::Mismatch, Some(bundle)) => {
            let repo = report.queried_repo.as_deref();
            let provider = report.provider.as_deref().unwrap_or("github");
            let _ = cache.put(
                &report.file_sha256,
                repo,
                provider,
                providers,
                report.attestation_id,
                bundle,
                now_secs(),
            );
        }
        (Status::NoAttestation, _) => {
            let _ = cache.remove(&report.file_sha256);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Fetched, ProviderError};
    use std::sync::Arc;

    const BUNDLE: &str =
        include_str!("../tests/fixtures/cli-2.102.0-windows-amd64-zip.bundle.json");
    const SHA: &str = "ae64e556ecc240b200f7eba60d550e4bb60d78e860e69dd88c449405b86067f4";

    #[test]
    fn format_epoch_outputs_utc() {
        assert_eq!(format_epoch(0), "1970-01-01 00:00:00 UTC");
        assert!(now_secs() > 1_700_000_000);
    }

    #[test]
    fn check_request_defaults() {
        let req = CheckRequest::new("test.exe");
        assert_eq!(req.path, PathBuf::from("test.exe"));
        assert!(!req.refresh);
        assert!(!req.allow_embedded_root);
        assert!(req.repo.is_none());
        assert!(req.bundle.is_none());
        assert!(req.bundle_url.is_none());
        assert!(req.rekor.is_none());
        assert!(req.web_bundle.is_none());
    }

    #[test]
    fn plan_providers_order_and_overrides() {
        let dir = std::env::temp_dir().join(format!("pc-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.exe");
        std::fs::write(&file, b"test").unwrap();
        let bundle_file = dir.join("custom.bundle");
        std::fs::write(&bundle_file, b"{}").unwrap();

        // 1. Explicit bundle file overrides all other providers
        let p = plan_providers(
            &file,
            Some(&bundle_file),
            None,
            true,
            Some("https://example.com"),
            None,
        )
        .unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name(), "bundle-file");

        // 2. Explicit bundle URL overrides all other providers
        let p = plan_providers(
            &file,
            None,
            Some("https://example.com/b.bundle"),
            true,
            None,
            None,
        )
        .unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name(), "web-bundle");

        // Invalid bundle URL returns error
        assert!(plan_providers(&file, None, Some("not a url"), false, None, None).is_err());

        // 3. Default without sidecar, rekor=false, web_url=None
        let p = plan_providers(&file, None, None, false, None, None).unwrap();
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].name(), "github");

        // 4. Rekor enabled
        let p = plan_providers(&file, None, None, true, None, None).unwrap();
        let names: Vec<_> = p.iter().map(|x| x.name()).collect();
        assert_eq!(names, vec!["github", "rekor-v1"]);

        // 5. With web_url
        let p = plan_providers(
            &file,
            None,
            None,
            false,
            Some("https://github.com/o/r/releases/download/v1/a.bundle"),
            None,
        )
        .unwrap();
        let names: Vec<_> = p.iter().map(|x| x.name()).collect();
        assert_eq!(names, vec!["github", "web-bundle"]);

        // 6. Sidecar beside file
        let sidecar = dir.join("app.exe.sigstore");
        std::fs::write(&sidecar, b"{}").unwrap();
        let p = plan_providers(
            &file,
            None,
            None,
            true,
            Some("https://github.com/o/r/releases/download/v1/a.bundle"),
            None,
        )
        .unwrap();
        let names: Vec<_> = p.iter().map(|x| x.name()).collect();
        assert_eq!(
            names,
            vec!["github", "bundle-file", "web-bundle", "rekor-v1"]
        );
    }

    #[tokio::test]
    async fn check_fails_on_missing_file() {
        let req = CheckRequest::new("this-path-definitely-does-not-exist-12345");
        let hooks = Hooks::default();
        let res = check(req, &hooks).await;
        assert!(matches!(res, Err(CheckError::Failed(_))));
    }

    #[tokio::test]
    async fn check_cancels_during_hashing() {
        let dir = std::env::temp_dir().join(format!("pc-cancel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("large.bin");
        std::fs::write(&file, vec![0u8; 1024]).unwrap();

        let req = CheckRequest::new(&file);
        let hooks = Hooks {
            on_progress: None,
            on_note: None,
            is_cancelled: Some(Box::new(|| true)),
        };
        let res = check(req, &hooks).await;
        assert_eq!(res.unwrap_err(), CheckError::Cancelled);
    }

    #[tokio::test]
    async fn check_progresses_through_hashing_and_lookup() {
        let dir = std::env::temp_dir().join(format!("pc-prog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("target.bin");
        std::fs::write(&file, b"data to hash").unwrap();

        let phases = Arc::new(std::sync::Mutex::new(Vec::new()));
        let p = phases.clone();
        let hooks = Hooks {
            on_progress: Some(Box::new(move |phase| {
                p.lock().unwrap().push(phase);
            })),
            on_note: None,
            is_cancelled: None,
        };

        let req = CheckRequest::new(&file);
        let res = check_with(
            req,
            &hooks,
            |_| async { crate::load_embedded_root() },
            Some(&[]),
        )
        .await;

        assert!(res.is_ok());
        let recorded = phases.lock().unwrap().clone();
        assert!(recorded
            .iter()
            .any(|phase| matches!(phase, Phase::Hashing { .. })));
        assert!(recorded.contains(&Phase::Lookup));
    }

    #[test]
    fn remember_caches_and_evicts_appropriately() {
        let dir = std::env::temp_dir().join(format!("pc-rem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = Cache::new(dir.clone());
        let bundle = Bundle::from_json(BUNDLE).unwrap();

        let mut report = Report {
            status: Status::Verified,
            file_sha256: SHA.into(),
            claimed_repo: Some("cli/cli".into()),
            queried_repo: Some("cli/cli".into()),
            provider: Some("bundle-file".into()),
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
        };

        // 1. bundle-file is never cached
        remember(&cache, &report, Some(&bundle), &["bundle-file"]);
        assert!(cache
            .get(SHA, Some("cli/cli"), &["bundle-file"], now_secs())
            .is_none());

        // 2. web-bundle is never cached
        report.provider = Some("web-bundle".into());
        remember(&cache, &report, Some(&bundle), &["web-bundle"]);
        assert!(cache
            .get(SHA, Some("cli/cli"), &["web-bundle"], now_secs())
            .is_none());

        // 3. Rekor mismatch is not cached (only github mismatch is cached)
        report.status = Status::Mismatch;
        report.provider = Some("rekor-v1".into());
        remember(&cache, &report, Some(&bundle), &["rekor-v1"]);
        assert!(cache
            .get(SHA, Some("cli/cli"), &["rekor-v1"], now_secs())
            .is_none());

        // 4. Github verified is cached
        report.status = Status::Verified;
        report.provider = Some("github".into());
        remember(&cache, &report, Some(&bundle), &["github"]);
        assert!(cache
            .get(SHA, Some("cli/cli"), &["github"], now_secs())
            .is_some());

        // 5. NoAttestation evicts any existing cache entry
        report.status = Status::NoAttestation;
        remember(&cache, &report, None, &["github"]);
        assert!(cache
            .get(SHA, Some("cli/cli"), &["github"], now_secs())
            .is_none());
    }

    struct FailingProvider;

    #[async_trait::async_trait]
    impl Provider for FailingProvider {
        fn name(&self) -> &'static str {
            "github"
        }
        async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
            Err(ProviderError::failed("network unreachable"))
        }
    }

    #[tokio::test]
    async fn cached_fallback_respects_repo_override_and_misses_on_different_queried_repo() {
        let dir = std::env::temp_dir().join(format!("pc-ovr-miss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = Cache::new(dir.clone());
        let bundle = Bundle::from_json(BUNDLE).unwrap();

        let report = Report {
            status: Status::Verified,
            file_sha256: SHA.into(),
            claimed_repo: Some("cli/cli".into()),
            queried_repo: Some("cli/cli".into()),
            provider: Some("github".into()),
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
        };
        remember(&cache, &report, Some(&bundle), &["github"]);

        let providers: Vec<Box<dyn Provider>> = vec![Box::new(FailingProvider)];
        let hooks = Hooks::default();
        let res = resolve(
            SHA,
            Some("cli/cli"),
            Vec::new(),
            &Options {
                repo: Some("evil/repo".into()),
                ..Options::default()
            },
            false,
            Some(&cache),
            &providers,
            &|_| async { crate::load_embedded_root() },
            &hooks,
        )
        .await
        .unwrap();

        // Must NOT serve the cached cli/cli result! It should be LookupFailed because evil/repo was not in cache.
        assert_eq!(res.status, Status::LookupFailed);
        assert_ne!(res.queried_repo.as_deref(), Some("cli/cli"));
    }

    #[tokio::test]
    async fn cached_fallback_served_under_override_computes_claim_conflict_and_preserves_initial_notes(
    ) {
        let dir = std::env::temp_dir().join(format!("pc-ovr-hit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cache = Cache::new(dir.clone());
        let bundle = Bundle::from_json(BUNDLE).unwrap();

        // Seed cache for cli/cli
        let report = Report {
            status: Status::Verified,
            file_sha256: SHA.into(),
            claimed_repo: Some("other/repo".into()),
            queried_repo: Some("cli/cli".into()),
            provider: Some("github".into()),
            identity: None,
            is_provenance: true,
            claim_conflict: true,
            attestation_id: None,
            log_index: None,
            rate_limit: None,
            trust_root: TrustRootSource::Embedded,
            notes: vec![],
            searched: vec![],
            expected_repo_id: None,
            expected_owner_id: None,
        };
        remember(&cache, &report, Some(&bundle), &["github"]);

        let providers: Vec<Box<dyn Provider>> = vec![Box::new(FailingProvider)];
        let hooks = Hooks::default();
        let res = resolve(
            SHA,
            Some("other/repo"),
            vec!["initial note from unreadable claim".into()],
            &Options {
                repo: Some("cli/cli".into()),
                ..Options::default()
            },
            false,
            Some(&cache),
            &providers,
            &|_| async { crate::load_embedded_root() },
            &hooks,
        )
        .await
        .unwrap();

        // Served from cache for cli/cli override
        assert_eq!(res.status, Status::Verified);
        assert_eq!(res.queried_repo.as_deref(), Some("cli/cli"));
        assert_eq!(res.claimed_repo.as_deref(), Some("other/repo"));
        assert!(res.claim_conflict);
        assert!(res
            .notes
            .iter()
            .any(|n| n == "initial note from unreadable claim"));
        assert!(res.notes.iter().any(|n| n.starts_with(CACHED_NOTE)));
        assert!(res.notes.iter().any(|n| n == CACHED_FALLBACK_NOTE));
    }

    #[test]
    fn plan_providers_with_notes_emits_consent_and_skip_notices() {
        let dir = std::env::temp_dir().join(format!("pc-notes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.exe");
        std::fs::write(&file, b"test").unwrap();

        let plan = plan_providers_with_notes(
            &file,
            None,
            Some("https://example.org/app.bundle"),
            false,
            false,
            None,
            None,
        )
        .unwrap();
        assert_eq!(plan.notes, vec!["downloading the bundle from example.org"]);

        let plan = plan_providers_with_notes(
            &file,
            None,
            None,
            false,
            true,
            Some("https://github.com/o/r/releases/download/v1/a.bundle"),
            None,
        )
        .unwrap();
        assert_eq!(plan.notes.len(), 1);
        assert!(plan.notes[0].contains("github.com"));

        let plan = plan_providers_with_notes(&file, None, None, false, true, None, None).unwrap();
        assert_eq!(
            plan.notes,
            vec!["web-bundle skipped, the file has no bundle link to try"]
        );

        let plan =
            plan_providers_with_notes(&file, None, None, false, true, Some("http://bad"), None)
                .unwrap();
        assert_eq!(plan.notes.len(), 1);
        assert!(plan.notes[0].starts_with("web-bundle skipped, the file's link is unusable:"));
    }

    const OTHER: &str = "00000000000000000000000000000000000000000000000000000000000000aa";

    struct Counting {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        answer: fn() -> Result<Fetched, ProviderError>,
    }

    #[async_trait::async_trait]
    impl Provider for Counting {
        fn name(&self) -> &'static str {
            "github"
        }
        async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            (self.answer)()
        }
    }

    fn serves_the_bundle() -> Result<Fetched, ProviderError> {
        Ok(Fetched {
            bundles: vec![Bundle::from_json(BUNDLE).unwrap()],
            attestation_ids: vec![Some(53_806_567)],
            ..Fetched::default()
        })
    }

    fn serves_nothing() -> Result<Fetched, ProviderError> {
        Ok(Fetched::default())
    }

    fn counting(
        answer: fn() -> Result<Fetched, ProviderError>,
    ) -> (Vec<Box<dyn Provider>>, Arc<std::sync::atomic::AtomicUsize>) {
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Counting {
            calls: calls.clone(),
            answer,
        })];
        (providers, calls)
    }

    struct Panics;

    #[async_trait::async_trait]
    impl Provider for Panics {
        fn name(&self) -> &'static str {
            "github"
        }
        async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
            panic!("a cache hit must not ask a provider");
        }
    }

    struct Hang;

    #[async_trait::async_trait]
    impl Provider for Hang {
        fn name(&self) -> &'static str {
            "hang"
        }
        async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
            std::future::pending().await
        }
    }

    struct FailsWithRateLimit(u64);

    #[async_trait::async_trait]
    impl Provider for FailsWithRateLimit {
        fn name(&self) -> &'static str {
            "github"
        }
        async fn fetch(&self, _: &str, _: Option<&str>) -> Result<Fetched, ProviderError> {
            Err(ProviderError::Failed {
                message: "rate limit exceeded".into(),
                rate_limit: Some(crate::RateLimit {
                    limit: Some(60),
                    remaining: Some(self.0),
                    reset_epoch: Some(1700000000),
                    resource: None,
                }),
            })
        }
    }

    fn tmp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pc-check-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn embedded_root(_offline: bool) -> Result<(TrustedRoot, TrustRootSource), String> {
        crate::load_embedded_root()
    }

    async fn offline_only_root(offline: bool) -> Result<(TrustedRoot, TrustRootSource), String> {
        if !offline {
            return Err("offline: no online root".to_string());
        }
        crate::load_embedded_root()
    }

    async fn resolve_default<F, Fut>(
        sha: &str,
        claimed: Option<&str>,
        refresh: bool,
        cache: &Cache,
        providers: &[Box<dyn Provider>],
        load_root: F,
    ) -> Report
    where
        F: Fn(bool) -> Fut + Sync,
        Fut: Future<Output = Result<(TrustedRoot, TrustRootSource), String>>,
    {
        resolve(
            sha,
            claimed,
            Vec::new(),
            &Options::default(),
            refresh,
            Some(cache),
            providers,
            &load_root,
            &Hooks::default(),
        )
        .await
        .unwrap()
    }

    fn seed(cache: &Cache, sha: &str, repo: Option<&str>, fetched_at: u64) {
        let bundle = Bundle::from_json(BUNDLE).unwrap();
        cache
            .put(
                sha,
                repo,
                "github",
                &["github"],
                Some(53_806_567),
                &bundle,
                fetched_at,
            )
            .unwrap();
    }

    fn edit_entry(dir: &Path, sha: &str, edit: impl FnOnce(&mut serde_json::Value)) {
        let path = dir.join(format!("{sha}.json"));
        let mut v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        edit(&mut v);
        std::fs::write(path, v.to_string()).unwrap();
    }

    fn flip(v: &mut serde_json::Value, pointer: &str) {
        let text = v.pointer(pointer).unwrap().as_str().unwrap().to_string();
        let mid = text.len() / 2;
        let replacement = if text.as_bytes()[mid] == b'A' {
            "B"
        } else {
            "A"
        };
        let tampered = format!("{}{replacement}{}", &text[..mid], &text[mid + 1..]);
        *v.pointer_mut(pointer).unwrap() = tampered.into();
    }

    #[tokio::test]
    async fn verified_lookup_stores_bundle_and_next_failure_uses_cache() {
        let dir = tmp_dir("hit");
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        let (providers, calls) = counting(serves_the_bundle);

        let first = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(first.status, Status::Verified);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!first.notes.iter().any(|n| n.starts_with(CACHED_NOTE)));
        assert!(cache_dir.join(format!("{SHA}.json")).exists());

        let failing: Vec<Box<dyn Provider>> = vec![Box::new(FailsWithRateLimit(0))];
        let second =
            resolve_default(SHA, Some("cli/cli"), false, &cache, &failing, embedded_root).await;
        assert_eq!(second.status, Status::Verified);
        assert!(second.is_cached_fallback());
        assert_eq!(second.identity.unwrap().repo.as_deref(), Some("cli/cli"));
        assert_eq!(second.attestation_id, Some(53_806_567));
        assert_eq!(second.log_index, Some(3_010_358_693));
        assert_eq!(second.provider.as_deref(), Some("github"));
        assert_eq!(
            second.rate_limit.as_ref().and_then(|rl| rl.remaining),
            Some(0)
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cache_hit_verifies_old_bundle_offline() {
        let dir = tmp_dir("offline");
        let cache = Cache::new(dir.join("cache"));
        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Panics)];
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            offline_only_root,
        )
        .await;
        assert_eq!(r.status, Status::Verified);
        assert!(r.is_cached_fallback());
        assert_eq!(
            r.identity.unwrap().commit.as_deref(),
            Some("fc4b137cdef0a6bd28fd461b7cf9c84a5812a8cd")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cached_bundle_whose_cert_names_another_repo_is_mismatch() {
        let dir = tmp_dir("mismatch");
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        seed(&cache, SHA, Some("evil/repo"), now_secs());
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Panics)];
        let r = resolve_default(
            SHA,
            Some("evil/repo"),
            false,
            &cache,
            &providers,
            offline_only_root,
        )
        .await;
        assert_eq!(r.status, Status::Mismatch);
        assert!(r.is_cached_fallback());
        assert_eq!(r.identity.unwrap().repo.as_deref(), Some("cli/cli"));
        assert!(cache_dir.join(format!("{SHA}.json")).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    async fn assert_forgery_dropped(name: &str, edit: impl FnOnce(&mut serde_json::Value)) {
        let dir = tmp_dir(name);
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        seed(&cache, SHA, Some("cli/cli"), now_secs());
        edit_entry(&cache_dir, SHA, edit);
        let (providers, calls) = counting(serves_nothing);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(
            r.status,
            Status::NoAttestation,
            "{name}: not served from disk"
        );
        assert_eq!(
            calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "{name}: went online"
        );
        assert!(
            !cache_dir.join(format!("{SHA}.json")).exists(),
            "{name}: deleted"
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn forged_cache_entries_are_ignored_deleted_and_looked_up_online() {
        assert_forgery_dropped("cert", |v| {
            flip(v, "/bundle/verificationMaterial/certificate/rawBytes")
        })
        .await;
        assert_forgery_dropped("payload", |v| flip(v, "/bundle/dsseEnvelope/payload")).await;
        assert_forgery_dropped("signature", |v| {
            flip(v, "/bundle/dsseEnvelope/signatures/0/sig")
        })
        .await;
        assert_forgery_dropped("verdict_fields", |v| {
            v["status"] = "verified".into();
            v["identity"] = serde_json::json!({"repo": "evil/repo"});
        })
        .await;
        assert_forgery_dropped("emptied_bundle", |v| v["bundle"] = serde_json::json!({})).await;
    }

    #[tokio::test]
    async fn edited_bookkeeping_cannot_change_certificate_identity() {
        let dir = tmp_dir("bookkeeping");
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        seed(&cache, SHA, Some("cli/cli"), now_secs());
        edit_entry(&cache_dir, SHA, |v| {
            v["attestation_id"] = 1.into();
        });
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Panics)];
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            offline_only_root,
        )
        .await;
        assert_eq!(r.status, Status::Verified);
        assert!(r.is_cached_fallback());
        assert_eq!(r.identity.unwrap().repo.as_deref(), Some("cli/cli"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn bundle_under_wrong_hash_and_truncated_or_legacy_entries_are_dropped() {
        let dir = tmp_dir("bad-cache");
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        seed(&cache, OTHER, Some("cli/cli"), now_secs());
        let (providers, calls) = counting(serves_nothing);
        let r = resolve_default(
            OTHER,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(r.status, Status::NoAttestation);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!cache_dir.join(format!("{OTHER}.json")).exists());

        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let path = cache_dir.join(format!("{SHA}.json"));
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, &text[..text.len() / 2]).unwrap();
        let (providers, calls) = counting(serves_nothing);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(r.status, Status::NoAttestation);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(!path.exists());

        let legacy = format!(
            r#"{{"schema":1,"cached_at":{},"report":{{"status":"verified","file_sha256":"{SHA}"}}}}"#,
            now_secs()
        );
        std::fs::write(&path, &legacy).unwrap();
        let (providers, calls) = counting(serves_nothing);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(r.status, Status::NoAttestation);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn expired_entry_and_refresh_skip_cache_and_replace_it() {
        let dir = tmp_dir("ttl-refresh");
        let cache = Cache::new(dir.join("cache"));
        seed(&cache, SHA, Some("cli/cli"), now_secs() - 8 * 24 * 3600);
        let (providers, calls) = counting(serves_the_bundle);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(r.status, Status::Verified);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(cache
            .get(SHA, Some("cli/cli"), &["github"], now_secs())
            .is_some());

        let old = now_secs() - 3600;
        seed(&cache, SHA, Some("cli/cli"), old);
        let (providers, calls) = counting(serves_the_bundle);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            true,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(r.status, Status::Verified);
        assert!(!r.notes.iter().any(|n| n.starts_with(CACHED_NOTE)));
        assert!(
            cache
                .get(SHA, Some("cli/cli"), &["github"], now_secs())
                .unwrap()
                .fetched_at
                > old
        );

        let failing: Vec<Box<dyn Provider>> = vec![Box::new(FailsWithRateLimit(0))];
        let r = resolve_default(SHA, Some("cli/cli"), true, &cache, &failing, embedded_root).await;
        assert_eq!(r.status, Status::LookupFailed);
        assert!(!r.is_cached_fallback());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn no_attestation_evicts_and_unusable_root_keeps_or_fails() {
        let dir = tmp_dir("evict-root");
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let (providers, _) = counting(serves_nothing);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            true,
            &cache,
            &providers,
            embedded_root,
        )
        .await;
        assert_eq!(r.status, Status::NoAttestation);
        assert!(!cache_dir.join(format!("{SHA}.json")).exists());

        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let (providers, calls) = counting(serves_nothing);
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &providers,
            |offline| async move {
                if offline {
                    Err("no root".to_string())
                } else {
                    crate::load_embedded_root()
                }
            },
        )
        .await;
        assert_eq!(r.status, Status::NoAttestation);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let (providers, _) = counting(serves_nothing);
        let err = resolve(
            SHA,
            Some("cli/cli"),
            Vec::new(),
            &Options::default(),
            false,
            Some(&cache),
            &providers,
            &|_| async { Err("TUF root load failed".to_string()) },
            &Hooks::default(),
        )
        .await
        .unwrap_err();
        assert_eq!(err, CheckError::Failed("TUF root load failed".to_string()));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn live_verification_failed_not_replaced_by_cached_verified() {
        let dir = tmp_dir("tampered-live");
        let cache_dir = dir.join("cache");
        let cache = Cache::new(cache_dir.clone());
        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let (tampered, _) = counting(|| {
            let mut v: serde_json::Value = serde_json::from_str(BUNDLE).unwrap();
            flip(&mut v, "/dsseEnvelope/signatures/0/sig");
            Ok(Fetched {
                bundles: vec![Bundle::from_json(&v.to_string()).unwrap()],
                ..Fetched::default()
            })
        });
        let r = resolve_default(
            SHA,
            Some("cli/cli"),
            false,
            &cache,
            &tampered,
            embedded_root,
        )
        .await;
        assert_eq!(r.status, Status::VerificationFailed);
        assert!(!r.is_cached_fallback());
        assert!(cache_dir.join(format!("{SHA}.json")).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn cancel_aborts_hanging_lookup() {
        let dir = tmp_dir("cancel-net");
        let file = dir.join("a.exe");
        std::fs::write(&file, b"abc").unwrap();
        let providers: Vec<Box<dyn Provider>> = vec![Box::new(Hang)];
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = cancel.clone();
        let hooks = Hooks {
            on_progress: Some(Box::new(move |p| {
                if p == Phase::Lookup {
                    let flag = flag.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(50));
                        flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    });
                }
            })),
            on_note: None,
            is_cancelled: Some(Box::new(move || {
                cancel.load(std::sync::atomic::Ordering::Relaxed)
            })),
        };
        let mut req = CheckRequest::new(&file);
        req.cache_dir = Some(dir.join("cache"));
        let res = check_with(req, &hooks, embedded_root, Some(&providers)).await;
        assert_eq!(res.unwrap_err(), CheckError::Cancelled);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn same_request_produces_identical_provider_order_and_result() {
        let dir = tmp_dir("parity-req");
        let file = dir.join("app.exe");
        let pe = crate::pe::fixture::pe_with_version_strings(&[("ProvenanceRepo", "cli/cli")]);
        std::fs::write(&file, pe).unwrap();
        let sidecar = dir.join("app.exe.sigstore");
        std::fs::write(&sidecar, BUNDLE).unwrap();
        let link = "https://github.com/cli/cli/releases/download/v1.0/app.exe";

        let plan_cli =
            plan_providers_with_notes(&file, None, None, true, true, Some(link), None).unwrap();
        let plan_ext =
            plan_providers_with_notes(&file, None, None, true, true, Some(link), None).unwrap();
        let names_cli: Vec<&str> = plan_cli.providers.iter().map(|p| p.name()).collect();
        let names_ext: Vec<&str> = plan_ext.providers.iter().map(|p| p.name()).collect();
        assert_eq!(
            names_cli,
            vec!["github", "bundle-file", "web-bundle", "rekor-v1"]
        );
        assert_eq!(names_cli, names_ext);

        let mut req_cli = CheckRequest::new(&file);
        req_cli.bundle = Some(sidecar.clone());
        req_cli.rekor = Some(true);
        req_cli.web_bundle = Some(true);
        req_cli.cache_dir = Some(dir.join("cache-cli"));

        let mut req_ext = CheckRequest::new(&file);
        req_ext.bundle = Some(sidecar);
        req_ext.rekor = Some(true);
        req_ext.web_bundle = Some(true);
        req_ext.cache_dir = Some(dir.join("cache-ext"));

        // custom_providers = None exercises check_with's own plan_providers_with_notes path.
        let res_cli = check_with(req_cli, &Hooks::default(), embedded_root, None)
            .await
            .unwrap();
        let res_ext = check_with(req_ext, &Hooks::default(), embedded_root, None)
            .await
            .unwrap();

        assert_eq!(res_cli.report.status, Status::VerificationFailed);
        assert_eq!(res_cli.report.notes, res_ext.report.notes);
        assert_eq!(res_cli.judgement, res_ext.judgement);
        assert_eq!(res_cli.report.status, res_ext.report.status);
        assert_eq!(res_cli.report.file_sha256, res_ext.report.file_sha256);
        assert_eq!(res_cli.report.claimed_repo, res_ext.report.claimed_repo);
        assert_eq!(res_cli.report.queried_repo, res_ext.report.queried_repo);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn check_reads_updated_claim_after_file_changes() {
        let dir = tmp_dir("file-changed");
        let file = dir.join("app.exe");
        let old_pe = crate::pe::fixture::pe_with_version_strings(&[("ProvenanceRepo", "old/repo")]);
        let old_sha = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&old_pe))
        };
        std::fs::write(&file, old_pe).unwrap();

        let (providers, _) = counting(serves_nothing);
        let mut req_old = CheckRequest::new(&file);
        req_old.rekor = Some(false);
        req_old.web_bundle = Some(false);
        req_old.cache_dir = Some(dir.join("cache"));
        let res_old = check_with(req_old, &Hooks::default(), embedded_root, Some(&providers))
            .await
            .unwrap();
        assert_eq!(res_old.report.claimed_repo.as_deref(), Some("old/repo"));
        assert_eq!(res_old.report.file_sha256, old_sha);

        let new_pe = crate::pe::fixture::pe_with_version_strings(&[("ProvenanceRepo", "new/repo")]);
        let new_sha = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&new_pe))
        };
        std::fs::write(&file, new_pe).unwrap();

        let mut req_new = CheckRequest::new(&file);
        req_new.rekor = Some(false);
        req_new.web_bundle = Some(false);
        req_new.cache_dir = Some(dir.join("cache"));

        let res_new = check_with(req_new, &Hooks::default(), embedded_root, Some(&providers))
            .await
            .unwrap();
        assert_eq!(res_new.report.claimed_repo.as_deref(), Some("new/repo"));
        assert_eq!(res_new.report.queried_repo.as_deref(), Some("new/repo"));
        assert_eq!(res_new.report.file_sha256, new_sha);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn unauthenticated_github_lookup_is_noted_in_report() {
        let dir = tmp_dir("unauth-note");
        let file = dir.join("app.exe");
        let pe = crate::pe::fixture::pe_with_version_strings(&[("ProvenanceRepo", "cli/cli")]);
        std::fs::write(&file, pe).unwrap();

        let (providers, _) = counting(serves_nothing);
        let mut req = CheckRequest::new(&file);
        req.rekor = Some(false);
        req.web_bundle = Some(false);
        req.cache_dir = Some(dir.join("cache"));
        let res_unauth = check_with(req, &Hooks::default(), embedded_root, Some(&providers))
            .await
            .unwrap();
        assert!(res_unauth
            .report
            .notes
            .iter()
            .any(|n| n == UNAUTHENTICATED_GITHUB_NOTE));

        let mut req_auth = CheckRequest::new(&file);
        req_auth.rekor = Some(false);
        req_auth.web_bundle = Some(false);
        req_auth.github_token = Some("ghp_testtoken".into());
        req_auth.cache_dir = Some(dir.join("cache"));
        let res_auth = check_with(req_auth, &Hooks::default(), embedded_root, Some(&providers))
            .await
            .unwrap();
        assert!(!res_auth
            .report
            .notes
            .iter()
            .any(|n| n == UNAUTHENTICATED_GITHUB_NOTE));

        std::fs::remove_dir_all(dir).unwrap();
    }

    fn serves_sums_bundle() -> Result<Fetched, ProviderError> {
        let json = include_str!("../tests/fixtures/SHA256SUMS.cosign.bundle");
        Ok(Fetched {
            bundles: vec![Bundle::from_json(json).unwrap()],
            attestation_ids: vec![Some(1)],
            ..Fetched::default()
        })
    }

    #[tokio::test]
    async fn unauthenticated_github_verified_and_mismatch_and_cached_notes() {
        let dir = tmp_dir("unauth-verdict");
        let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/SHA256SUMS");
        let cache_dir = dir.join("cache");
        let (providers, _) = counting(serves_sums_bundle);

        // Verified via github without token: note must be present.
        let mut req_ver = CheckRequest::new(&file);
        req_ver.repo = Some("non7top/sigstore-shell".into());
        req_ver.rekor = Some(false);
        req_ver.web_bundle = Some(false);
        req_ver.cache_dir = Some(cache_dir.clone());
        let res_ver = check_with(req_ver, &Hooks::default(), embedded_root, Some(&providers))
            .await
            .unwrap();
        assert_eq!(res_ver.report.status, Status::Verified);
        assert_eq!(res_ver.report.provider.as_deref(), Some("github"));
        assert!(res_ver
            .report
            .notes
            .iter()
            .any(|n| n == UNAUTHENTICATED_GITHUB_NOTE));

        // Cached fallback without token: note must NOT be present.
        let failing: Vec<Box<dyn Provider>> = vec![Box::new(FailsWithRateLimit(0))];
        let mut req_cached = CheckRequest::new(&file);
        req_cached.repo = Some("non7top/sigstore-shell".into());
        req_cached.rekor = Some(false);
        req_cached.web_bundle = Some(false);
        req_cached.cache_dir = Some(cache_dir.clone());
        let res_cached = check_with(req_cached, &Hooks::default(), embedded_root, Some(&failing))
            .await
            .unwrap();
        assert!(res_cached.report.is_cached_fallback());
        assert!(!res_cached
            .report
            .notes
            .iter()
            .any(|n| n == UNAUTHENTICATED_GITHUB_NOTE));

        // Mismatch via github without token: note must be present.
        let mut req_mis = CheckRequest::new(&file);
        req_mis.repo = Some("other/repo".into());
        req_mis.rekor = Some(false);
        req_mis.web_bundle = Some(false);
        req_mis.cache_dir = Some(dir.join("cache-mis"));
        let res_mis = check_with(req_mis, &Hooks::default(), embedded_root, Some(&providers))
            .await
            .unwrap();
        assert_eq!(res_mis.report.status, Status::Mismatch);
        assert_eq!(res_mis.report.provider.as_deref(), Some("github"));
        assert!(res_mis
            .report
            .notes
            .iter()
            .any(|n| n == UNAUTHENTICATED_GITHUB_NOTE));

        // LookupFailed via github without token and no cache entry: note must be present.
        let mut req_fail = CheckRequest::new(&file);
        req_fail.repo = Some("non7top/sigstore-shell".into());
        req_fail.rekor = Some(false);
        req_fail.web_bundle = Some(false);
        req_fail.cache_dir = Some(dir.join("cache-empty"));
        let res_fail = check_with(req_fail, &Hooks::default(), embedded_root, Some(&failing))
            .await
            .unwrap();
        assert_eq!(res_fail.report.status, Status::LookupFailed);
        assert!(!res_fail.report.is_cached_fallback());
        assert!(res_fail
            .report
            .notes
            .iter()
            .any(|n| n == UNAUTHENTICATED_GITHUB_NOTE));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pick_token_precedence_and_empty_handling() {
        assert_eq!(
            pick_token(Some("exp".into()), Some("gh".into()), Some("github".into())).as_deref(),
            Some("exp")
        );
        assert_eq!(
            pick_token(None, Some("gh".into()), Some("github".into())).as_deref(),
            Some("gh")
        );
        assert_eq!(
            pick_token(
                Some(String::new()),
                Some(String::new()),
                Some("github".into())
            )
            .as_deref(),
            Some("github")
        );
        assert_eq!(
            pick_token(
                Some(String::new()),
                Some(String::new()),
                Some(String::new())
            ),
            None
        );
        assert_eq!(pick_token(None, None, None), None);
    }

    #[tokio::test]
    async fn an_expected_id_that_is_not_plain_digits_is_refused_before_anything_runs() {
        for (repo_id, owner_id, what) in [
            (Some("12x"), None, "repository"),
            (Some(""), None, "repository"),
            (Some("123456789012345678901"), None, "repository"),
            (None, Some("-1"), "owner"),
            (None, Some("1 2"), "owner"),
        ] {
            let mut req = CheckRequest::new("this-path-does-not-exist-pin");
            req.repo_id = repo_id.map(str::to_string);
            req.owner_id = owner_id.map(str::to_string);
            let err = check_with(req, &Hooks::default(), embedded_root, Some(&[]))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, CheckError::Failed(m) if m.starts_with(&format!("the expected {what} id must be 1 to 20 digits"))),
                "{repo_id:?} {owner_id:?}: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_pinned_id_also_applies_to_an_answer_served_from_the_cache() {
        let dir = tmp_dir("pin-cached");
        let cache = Cache::new(dir.join("cache"));
        seed(&cache, SHA, Some("cli/cli"), now_secs());
        let failing: Vec<Box<dyn Provider>> = vec![Box::new(FailsWithRateLimit(0))];
        let expect = |repo_id: &str| Options {
            repo: Some("cli/cli".into()),
            repo_id: Some(repo_id.into()),
            ..Options::default()
        };
        let right = resolve(
            SHA,
            Some("cli/cli"),
            Vec::new(),
            &expect("212613049"),
            false,
            Some(&cache),
            &failing,
            &|_| async { crate::load_embedded_root() },
            &Hooks::default(),
        )
        .await
        .unwrap();
        assert_eq!(right.status, Status::Verified);
        assert!(right.is_cached_fallback());

        let wrong = resolve(
            SHA,
            Some("cli/cli"),
            Vec::new(),
            &expect("999"),
            false,
            Some(&cache),
            &failing,
            &|_| async { crate::load_embedded_root() },
            &Hooks::default(),
        )
        .await
        .unwrap();
        assert_eq!(wrong.status, Status::Mismatch);
        assert!(wrong.is_cached_fallback());
        assert!(wrong
            .judge()
            .headline
            .contains("its repository id is 212613049, not the expected 999"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
