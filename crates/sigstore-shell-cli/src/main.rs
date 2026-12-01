include!(concat!(env!("OUT_DIR"), "/elf_claim.rs"));

use clap::Parser;
use provenance_core::{check, CheckRequest, CheckResult, Hooks, Status};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    version = provenance_core::VERSION_LONG,
    about = "Check where an exe came from, using its Sigstore attestation"
)]
enum Cli {
    /// Look up and verify the attestation for a file
    Verify {
        file: PathBuf,
        /// owner/repo to ask GitHub about (default: ProvenanceRepo in the file)
        #[arg(long)]
        repo: Option<String>,
        /// GitHub's numeric id of the repository the certificate must name (renames and transfers keep it; a name can be taken over)
        #[arg(long, value_name = "ID")]
        repo_id: Option<String>,
        /// GitHub's numeric id of the owner (user or organization) the certificate must name
        #[arg(long, value_name = "ID")]
        owner_id: Option<String>,
        /// Verify against this bundle file instead of asking GitHub (no network lookup)
        #[arg(long, conflicts_with_all = ["bundle_url", "rekor", "web_bundle"])]
        bundle: Option<PathBuf>,
        /// Verify against a bundle downloaded from this https URL instead of asking GitHub (sends a request to that host)
        #[arg(long, conflicts_with_all = ["bundle", "rekor", "web_bundle"])]
        bundle_url: Option<String>,
        /// Also download the bundle that the file itself names (its embedded link), after the other lookups (sends a request to that host)
        #[arg(long)]
        web_bundle: bool,
        /// Also search the public Rekor v1 log by hash (sends the hash to a second service)
        #[arg(long)]
        rekor: bool,
        /// Skip the local user cache and query providers now
        #[arg(long)]
        refresh: bool,
        /// Allow fallback to the embedded trust root if TUF loading fails
        #[arg(long)]
        allow_embedded_root: bool,
        #[arg(long)]
        json: bool,
    },
}

fn print_text(result: &CheckResult, already_shown: &[String]) {
    let report = &result.report;
    let judgement = &result.judgement;
    println!("{}", judgement.headline);
    if report.claim_overridden() {
        println!(
            "CLAIM OVERRIDDEN: this file claims a different repo than the verified attestation (exit {})",
            judgement.exit_code
        );
    }
    if report.signature_only() {
        println!(
            "NOT BUILD PROVENANCE: this is a signature on this file, not build provenance (exit {})",
            judgement.exit_code
        );
    }
    if report.unconstrained() {
        println!("pass --repo owner/repo to check it");
    }
    if report.status == Status::Verified && report.is_cached_fallback() {
        println!(
            "CACHED FALLBACK: live lookup failed; pass --refresh to skip the cache (exit {})",
            judgement.exit_code
        );
    }
    if report.status == Status::NotChecked {
        println!("pass --repo, --bundle, --bundle-url, --web-bundle or --rekor");
    }
    println!("sha256:  {}", report.file_sha256);
    match &report.claimed_repo {
        Some(c) => println!("claimed: {c} (embedded in the file, not verified)"),
        None => println!("claimed: none"),
    }
    if let Some(p) = &report.provider {
        println!("answered by: {p}");
    }
    if let Some(id) = &report.identity {
        println!("-- from the certificate --");
        let rows = [
            ("repo", &id.repo),
            ("owner", &id.owner),
            ("repo id", &id.repo_id),
            ("owner id", &id.owner_id),
            ("workflow", &id.workflow),
            ("ref", &id.git_ref),
            ("commit", &id.commit),
            ("signed", &id.signed_at),
            ("trigger", &id.trigger),
            ("runner", &id.runner),
            ("run", &id.run_url),
            ("issuer", &id.issuer),
            ("signer", &id.san),
        ];
        for (name, value) in rows {
            if let Some(v) = value {
                println!("{name:<9}{v}");
            }
        }
    }
    for note in judgement
        .notes
        .iter()
        .filter(|n| !already_shown.contains(n))
    {
        println!("note: {note}");
    }
    if let Some(r) = &report.rate_limit {
        println!(
            "rate limit: {}/{} remaining ({}), resets at epoch {}",
            r.remaining.map_or("?".into(), |v| v.to_string()),
            r.limit.map_or("?".into(), |v| v.to_string()),
            r.resource.as_deref().unwrap_or("?"),
            r.reset_epoch.map_or("?".into(), |v| v.to_string()),
        );
    }
}

async fn run() -> Result<u8, String> {
    let Cli::Verify {
        file,
        repo,
        repo_id,
        owner_id,
        bundle,
        bundle_url,
        web_bundle,
        rekor,
        refresh,
        allow_embedded_root,
        json,
    } = Cli::parse();
    let mut request = CheckRequest::new(file);
    request.repo = repo;
    request.repo_id = repo_id;
    request.owner_id = owner_id;
    request.bundle = bundle;
    request.bundle_url = bundle_url;
    request.rekor = rekor.then_some(true);
    request.web_bundle = web_bundle.then_some(true);
    request.refresh = refresh;
    request.allow_embedded_root = allow_embedded_root;

    let shown_notes = std::sync::Mutex::new(Vec::new());
    let hooks = Hooks {
        on_note: Some(Box::new(|note| {
            eprintln!("note: {note}");
            shown_notes.lock().unwrap().push(note.to_string());
        })),
        ..Hooks::default()
    };
    let result = check(request, &hooks).await.map_err(|e| e.to_string())?;
    if json {
        let mut value = serde_json::to_value(&result.report).map_err(|e| e.to_string())?;
        value["built_by"] = serde_json::json!({
            "name": "sigstore-shell-cli",
            "version": provenance_core::VERSION,
            "commit": provenance_core::COMMIT,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?
        );
    } else {
        let shown = shown_notes.lock().unwrap();
        print_text(&result, &shown);
    }
    Ok(result.judgement.exit_code)
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use provenance_core::{
        Report, TrustRootSource, EXIT_CACHED_FALLBACK, EXIT_CLAIM_OVERRIDDEN, EXIT_SIGNATURE_ONLY,
        EXIT_UNCONSTRAINED,
    };

    fn report(status: Status, queried_repo: Option<&str>) -> Report {
        Report {
            status,
            file_sha256: String::new(),
            claimed_repo: None,
            queried_repo: queried_repo.map(str::to_string),
            provider: None,
            identity: None,
            is_provenance: true,
            claim_conflict: false,
            attestation_id: None,
            log_index: None,
            rate_limit: None,
            trust_root: TrustRootSource::Tuf,
            notes: Vec::new(),
            searched: Vec::new(),
            expected_repo_id: None,
            expected_owner_id: None,
        }
    }

    #[test]
    fn verified_with_an_expected_repo_exits_0() {
        assert_eq!(report(Status::Verified, Some("o/r")).judge().exit_code, 0);
    }

    #[test]
    fn verified_with_overridden_repo_does_not_exit_0() {
        let mut rep = report(Status::Verified, Some("attacker/repo"));
        rep.claimed_repo = Some("victim/repo".to_string());
        rep.claim_conflict = true;
        // A verified result for an overridden repo must NOT exit 0 (#103)
        assert_eq!(rep.judge().exit_code, EXIT_CLAIM_OVERRIDDEN);
    }

    #[test]
    fn verified_with_nothing_expected_does_not_exit_0() {
        let r = report(Status::Verified, None);
        assert!(r.unconstrained());
        assert_eq!(r.judge().exit_code, EXIT_UNCONSTRAINED);
    }

    #[test]
    fn verified_signature_only_does_not_exit_0() {
        let mut rep = report(Status::Verified, Some("o/r"));
        rep.is_provenance = false;
        assert_eq!(rep.judge().exit_code, EXIT_SIGNATURE_ONLY);
    }

    #[test]
    fn other_outcomes_keep_their_codes() {
        for (status, code) in [
            (Status::NoAttestation, 10),
            (Status::Mismatch, 11),
            (Status::LookupFailed, 12),
            (Status::VerificationFailed, 13),
            (Status::NotChecked, 14),
        ] {
            assert_eq!(report(status, None).judge().exit_code, code);
            assert_eq!(report(status, Some("o/r")).judge().exit_code, code);
        }
    }

    #[test]
    fn cli_flags_support_allow_embedded_root() {
        let cli = Cli::try_parse_from([
            "sigstore-shell-cli",
            "verify",
            "foo.exe",
            "--allow-embedded-root",
        ])
        .unwrap();
        match cli {
            Cli::Verify {
                allow_embedded_root,
                ..
            } => assert!(allow_embedded_root),
        }
        let cli_default = Cli::try_parse_from(["sigstore-shell-cli", "verify", "foo.exe"]).unwrap();
        match cli_default {
            Cli::Verify {
                allow_embedded_root,
                refresh,
                ..
            } => {
                assert!(!allow_embedded_root);
                assert!(!refresh);
            }
        }
        let cli_refresh =
            Cli::try_parse_from(["sigstore-shell-cli", "verify", "foo.exe", "--refresh"]).unwrap();
        match cli_refresh {
            Cli::Verify { refresh, .. } => assert!(refresh),
        }
    }

    #[test]
    fn cached_fallback_exits_18() {
        let mut rep = report(Status::Verified, Some("o/r"));
        rep.notes
            .push(provenance_core::CACHED_FALLBACK_NOTE.to_string());
        assert_eq!(rep.judge().exit_code, EXIT_CACHED_FALLBACK);
    }

    #[test]
    fn explicit_bundle_flags_reject_conflicting_providers() {
        for args in [
            [
                "sigstore-shell-cli",
                "verify",
                "f.exe",
                "--bundle",
                "b",
                "--bundle-url",
                "https://e.org/b",
            ],
            [
                "sigstore-shell-cli",
                "verify",
                "f.exe",
                "--bundle",
                "b",
                "--rekor",
                "",
            ],
            [
                "sigstore-shell-cli",
                "verify",
                "f.exe",
                "--bundle",
                "b",
                "--web-bundle",
                "",
            ],
            [
                "sigstore-shell-cli",
                "verify",
                "f.exe",
                "--bundle-url",
                "https://e.org/b",
                "--rekor",
                "",
            ],
            [
                "sigstore-shell-cli",
                "verify",
                "f.exe",
                "--bundle-url",
                "https://e.org/b",
                "--web-bundle",
                "",
            ],
        ] {
            let trimmed: Vec<&str> = args.into_iter().filter(|s| !s.is_empty()).collect();
            assert!(
                Cli::try_parse_from(&trimmed).is_err(),
                "expected conflict error for {:?}",
                trimmed
            );
        }
    }
}
