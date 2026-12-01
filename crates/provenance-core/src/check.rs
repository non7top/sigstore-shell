use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::cache::Cache;
use crate::claim::Claim;
use crate::settings::Settings;
use crate::verify::{
    load_trusted_root_offline_with_policy, load_trusted_root_with_policy, verify_digest,
    verify_digest_keeping_bundle, CACHED_FALLBACK_NOTE,
};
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

/// Run a complete check: hash file, plan providers, check live lookup with fallback to cache.
pub async fn check(request: CheckRequest, hooks: &Hooks<'_>) -> Result<CheckResult, CheckError> {
    let allow_embedded = request.allow_embedded_root;
    check_with(
        request,
        hooks,
        move |offline| async move {
            if offline {
                load_trusted_root_offline_with_policy(RootPolicy::from(allow_embedded)).await
            } else {
                load_trusted_root_with_policy(RootPolicy::from(allow_embedded)).await
            }
        },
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

    let report = resolve(
        subject.digest(),
        claimed_repo.as_deref(),
        notes,
        request.repo.as_deref(),
        request.refresh,
        cache.as_ref(),
        providers,
        &load_root,
        hooks,
    )
    .await?;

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
    repo_override: Option<&str>,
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
            &Options {
                repo: repo_override.map(str::to_string),
            },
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
                        repo_override,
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
                        repo_override,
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
    repo_override: Option<&str>,
    providers: &[&str],
    load_root: &F,
) -> Option<Report>
where
    F: Fn(bool) -> Fut + Sync,
    Fut: Future<Output = Result<(TrustedRoot, TrustRootSource), String>>,
{
    let queried_repo = repo_override.or(claimed);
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
        &Options {
            repo: repo_override.map(str::to_string),
        },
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
        };
        remember(&cache, &report, Some(&bundle), &["github"]);

        let providers: Vec<Box<dyn Provider>> = vec![Box::new(FailingProvider)];
        let hooks = Hooks::default();
        let res = resolve(
            SHA,
            Some("cli/cli"),
            Vec::new(),
            Some("evil/repo"),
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
        };
        remember(&cache, &report, Some(&bundle), &["github"]);

        let providers: Vec<Box<dyn Provider>> = vec![Box::new(FailingProvider)];
        let hooks = Hooks::default();
        let res = resolve(
            SHA,
            Some("other/repo"),
            vec!["initial note from unreadable claim".into()],
            Some("cli/cli"),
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
}
