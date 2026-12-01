# Details

Command line, Explorer extension, build, install and verification status. The overview is in the [README](../README.md); the design and the embedded-claim format are in [project.md](../project.md).

## Command line

```sh
make build                      # dist/sigstore-shell-cli (everything runs in containers)
make dist                       # dist/: the DLL, the Windows CLI and the Linux CLI
make lint test                  # clippy, rustfmt, unit tests

sigstore-shell-cli verify app.exe                    # repo from the embedded claim (PE version string or ELF note)
sigstore-shell-cli verify app.exe --repo owner/repo  # ask about a specific repo
sigstore-shell-cli verify app.exe --rekor            # also search Rekor v1 by hash (sends the hash to a second service)
sigstore-shell-cli verify app.exe --allow-embedded-root # accept the root compiled into the program when TUF cannot be loaded (result carries a note; the tab has no such option)
sigstore-shell-cli verify app.exe --bundle app.exe.cosign.bundle  # verify a bundle file in hand, no GitHub lookup
sigstore-shell-cli verify app.exe --bundle-url https://example.org/app.exe.cosign.bundle  # download the bundle, no GitHub lookup
sigstore-shell-cli verify app.exe --web-bundle       # also download the bundle the file itself links to, after the other lookups
sigstore-shell-cli verify app.exe --refresh          # skip the local user cache and query providers now
sigstore-shell-cli verify app.exe --json
```

Without `--bundle`, the `app.exe.sigstore` and `app.exe.cosign.bundle` next to the file (each one that exists) are tried after the GitHub lookup. A bundle file is a candidate like any other: it must verify for the file's SHA-256 against the public Sigstore root, and the identity still comes only from the certificate. A bundle you name with `--bundle` (or pick in the tab) that is for other bytes gives "verification failed". One that was only found beside the file is not something you asked for, so if it is unreadable it is ignored with a note; one that is for other bytes gives "verification failed". Both bundle kinds work: `cosign sign-blob` (message signature) and attestations (DSSE). A DSSE attestation counts only if its statement is SLSA build provenance (`https://slsa.dev/provenance/v1`, `v0.2` or `v0.1`); a signed SBOM, scan result or other statement about the same bytes is ignored with a note, so it cannot be shown as "built by".

`--bundle-url` downloads the bundle from an https URL you give and verifies it the same way; the URL and the host prove nothing. The request goes to that host only (the CLI prints its name first), at most 4 MiB is read, redirects must stay on https and stop after 5, and a URL with a user name or password is refused. A URL you give may point anywhere, including your own network. Like `--bundle`, it replaces the GitHub lookup. `--web-bundle` is the same download from the link the file embeds (`ProvenanceBundle`, see [project.md](../project.md#embedded-claim)); for a PE with a repo claim but no link (a release made before the link existed) it guesses `https://github.com/<repo>/releases/download/v<ProductVersion>/<file name>.cosign.bundle`, the common release layout, which is wrong for a renamed file or another tag style and then fails as an ordinary lookup error. It is off unless given, runs after the GitHub lookup and the bundle file beside the file, and before Rekor, and the CLI names the host first. Release builds embed the link to the cosign bundle of their own release asset; a file without one skips `--web-bundle` with a note. Because the link comes from the file, `--web-bundle` and the tab's web-bundle setting never connect to a loopback, private, link-local or otherwise non-public address: a link with such an address in it is skipped, a host name is resolved and only its public addresses are used, and a redirect to such an address is refused. With an HTTP proxy configured in the environment, the proxy resolves the target name itself, so only the address check on literals applies to the target; a proxy given by a name that resolves to a private address is refused the same way, and `--bundle-url` (a URL you typed, not checked) works there.

`GH_TOKEN` or `GITHUB_TOKEN` is used for the GitHub API if set; without one the unauthenticated limit (60 requests per hour per IP) applies. GitHub requests use a 30-second timeout and follow at most 5 redirects (matching `--bundle-url` and `--web-bundle`). The report prints the rate-limit headers. When `--rekor` or `--web-bundle` are omitted, the CLI defaults to the user's `settings.json` configuration, and queries the local user cache as a fallback if the live lookup fails. Passing `--bundle` or `--bundle-url` replaces all other lookups; they cannot be combined with each other or with `--rekor` or `--web-bundle`.

The repository and owner come from the certificate, and only when it was issued for GitHub Actions (`https://token.actions.githubusercontent.com`). A certificate from any other issuer, or without one, names no repository: it never matches an expected repo, and a note names the issuer. The report also shows GitHub's repository id and owner id from the certificate (`repo id`, `owner id`). They survive a rename or transfer; a name does not identify anyone, because a deleted repository's name can be taken by another account. `--repo-id` and `--owner-id` (digits only) require the certificate to carry exactly those ids: a different id, or a certificate that carries none, is a mismatch (exit 11) even when the name matches, whichever provider or bundle answered and also for a result served from the cache. An id given alone counts as the expectation, so a verified result with only `--repo-id` is exit 0, not 15. Get the ids while you trust the repository: `gh api repos/OWNER/REPO --jq '.id, .owner.id'`. The Explorer tab has no way to give ids yet.

Outcomes and exit codes:

| Outcome | Exit | Meaning |
| --- | --- | --- |
| verified | 0 | The attestation verifies against the public Sigstore root; identity is read from the certificate |
| no attestation | 10 | Providers answered and found none. Not a statement that the file is unsafe |
| mismatch | 11 | Verified, but the certificate's repo differs from the embedded claim or `--repo` |
| lookup failed | 12 | Offline, rate-limited or an error; says nothing about whether an attestation exists |
| verification failed | 13 | An attestation was returned but did not verify |
| not checked | 14 | No repo to ask about and none of `--bundle`, `--bundle-url` and `--rekor` given |
| verified, nothing expected | 15 | A bundle verifies, but the file has no embedded repo and `--repo` was not given, so the signer was compared with nothing. Pass `--repo owner/repo` to get 0 or 11 |
| claim overridden | 16 | Verified, but `--repo` was provided and overrode an embedded file claim that named a different repository |
| signature only | 17 | Verified, but the signature is a plain message signature (e.g. from cosign sign-blob), not build provenance |
| cached fallback | 18 | Verified from the local user cache because the live lookup failed (pass `--refresh` to skip the cache) |

Code lives in `crates/provenance-core` (PE and ELF claim reader, SHA-256, `Provider` trait with GitHub and Rekor v1 implementations, verification through [sigstore-verify](https://crates.io/crates/sigstore-verify)) and `crates/sigstore-shell-cli`.

## Explorer extension

A native 64-bit COM DLL (`crates/sigstore-shell-ext`, Rust) that adds a **Provenance** tab to the Properties of a single selected `.exe`.

- Opening the tab reads `ProvenanceRepo` from the file and shows it as "claimed, not verified", or "no provenance information in this file". No hashing, no network.
- **Verify** hashes the file, asks GitHub for the attestation and verifies it. It runs on a worker thread with a progress bar and a Cancel button. Pressing it is the consent to send the file's SHA-256 to `api.github.com` (and to download Sigstore's trust root). After a result the consent sentence goes away and the button reads **Verify again**.
- **Bundle file...** is always shown. It always opens a file picker, starting in the file's folder, for the bundle you choose, even when a `FILE.sigstore` or `FILE.cosign.bundle` sits beside the file. It sends nothing to GitHub or Rekor (the trust root is still downloaded), and the result says it was answered by a bundle file. **Verify** also tries a bundle file beside the file, after the GitHub lookup. Results from a bundle file are not cached.
- The tab opens with one muted line explaining the word "provenance" (where the file came from: which repo and which workflow published it), then the claimed repository in bold with **Verify** at the top right. The consent sentence sits under it until a result exists.
- The button shows GitHub's request count (`Verify  52/60`) only after a lookup in that tab, taken from that response's headers. It is never stored, so a freshly opened tab says plain `Verify`; a cached answer leaves it unchanged. The count is per IP and shared with other tools; the button's tooltip says so. Under the result a muted line gives the reset time. For a result that came from the cache as a fallback when live lookup could not answer, it reads `Cached result from <local time> - Check online - Clear cache` instead: **Check online** skips the cache fallback, asks GitHub now (the counter updates) and replaces the cached bundle; **Clear cache** deletes this file's entry only and leaves the result on screen with a note that the cache was cleared. **Verify** always queries live lookups first and falls back to the cache only when the live lookup fails or is unavailable.
- After a result the repository shown is the one in the certificate (bold, red if it differs from the file's claim, with the claim named below it), with the outcome icon (green tick, red cross, grey dash for "no attestation", which does not mean unsafe, grey warning for a failed lookup) and the verdict. When GitHub's limit is nearly used up or used up, the verdict says so. The details box (owner, repository and owner id, workflow, full commit, ref, signing time, signer, who answered, SHA-256) is monospace and wrapped at path separators, so it needs no sideways scrolling. With high contrast on, the icon is replaced by a text symbol in the system text colour.
- Links open only when clicked, and only for a verified result: **Commit**, **Workflow file** (at that commit), **Build run**, **Attestation** and **Log entry**. Each URL is rebuilt from validated pieces, never passed through from the certificate: a validated `owner/repo`, a hex commit, a workflow path directly under `.github/workflows/`, a build-run URL accepted only if it is this repo's `actions/runs/<id>` page, and integer ids. Anything else gets no link.
  - **Attestation** is `github.com/<repo>/attestations/<id>`. GitHub's attestations API has no field for that id; it is the last path segment of the `bundle_url` blob address (`.../2026/10/08/53806567.json.sn?...`). It is parsed from the URL path only (never the query), digits only, at most 18 of them, and the blob URL is not opened. This is an observed layout, not a documented one: if GitHub changes it the id does not parse and the link is simply absent. It is not part of the signed bundle, so it is a navigation hint, not something the verification covers.
  - **Log entry** is `search.sigstore.dev/?logIndex=<n>`, with `n` the `logIndex` of the first transparency-log entry in the verified bundle; it is absent when the bundle has none (or an index of 0, which is what a missing index parses as). The `?logIndex=` form is the one Sigstore's own search page links to from its entry view and reads from its query string (checked in the page's published script; only that the page loads was confirmed, not what it renders for a given index).
  - The links sit in one row when their measured widths fit the page and wrap onto a second row otherwise.
  - **Copy SHA-256** and **Copy signer** put the full values on the clipboard.
- The bottom line says what the check rests on, with links to sigstore.dev and to this project. Icon sources and licences are in [resources/icons/README.md](../resources/icons/README.md).
- What is cached is the attestation bundle, not a verdict: `%LOCALAPPDATA%\sigstore-shell\cache\<sha256>.json` holds the bundle (about 14 KB), the fetch time, the repo asked about, active provider names and the answering provider's name. The cache is used strictly as a fallback when live lookup cannot answer (e.g. rate limit exhausted, network down). Every cache fallback hit verifies the bundle again, offline, before anything is shown (see [What is trusted on disk](#what-is-trusted-on-disk)). Only a bundle that just verified is stored, and a mismatch only when GitHub returned it (it is scoped to the claimed repo; a Rekor mismatch may be another identity's signature on the same bytes and would hide a genuine attestation published later); "no attestation", failed lookups and bundles that do not verify are never stored, and a live lookup that gets a clear "none" deletes the file's cached entry. Entries older than 7 days or cached under different active providers are ignored. A cached fallback answer still needs the file hashed again.
- The bundle a file links to is not downloaded by default. With `{"web_bundle": true}` in `settings.json` and a usable https link in the file, **Verify** also downloads it after the GitHub lookup and the bundle file beside the file, the consent text names the host, and the result says it was answered by a web bundle. Results from a web bundle are not cached.
- If the file carries a `Zone.Identifier` stream (a browser download on NTFS), the details show **Downloaded from (unverified)** with the GitHub `owner/repo` of its `ReferrerUrl`, or the referring site's host. It is only the page the user clicked from, so a mirror or any page linking to a release asset can name another repo; it is displayed and used for nothing else (no lookup, no effect on the result). `HostUrl`, the signed download link, is never read for display. The stream is absent for files fetched with curl or wget, copied off NTFS or updated by the program itself.
- Rekor v1 search is off. To enable it, create `%LOCALAPPDATA%\sigstore-shell\settings.json` containing `{"rekor": true}`. The tab then states that the hash also goes to `rekor.sigstore.dev`, and files with no embedded repo become verifiable. At most 25 entries per hash are read; an entry that cannot be fetched, or entries beyond 25, make the answer incomplete (lookup failed unless another entry verifies) instead of ending the search.
- Both frontends read `GH_TOKEN` or `GITHUB_TOKEN` from their process environment via `provenance-core`; when neither is set, the unauthenticated limit (60 requests per hour per IP) applies, and the report notes when a GitHub lookup was unauthenticated. The cache provides a verified fallback if the limit is reached or the network fails. A 5xx answer from GitHub is retried once after about a second (noted in the details); 4xx and rate limiting are not retried.

### CLI and Explorer tab differences

Both frontends call `provenance_core::check()` and render `Judgement`. The remaining differences cannot be unified without changing platform integration or interactive UX:

- `--json` output (CLI only): intended for machine-readable scripting output, whereas the Explorer tab renders a native Windows Properties dialog.
- `--rekor` and `--web-bundle` flags (CLI only): CLI flags allow per-invocation overrides of `settings.json`, whereas the Explorer Properties tab has no per-check toggle controls and reads `settings.json` only.
- `--repo`, `--bundle-url`, `--allow-embedded-root`, and `--refresh` flags (CLI only): omitting `--repo` override and `--bundle-url` inputs from the Explorer tab is a UI choice, not a technical limit (to keep the Properties UI focused; the missing `--repo` override is unrelated to issue #100, which is about pinning certificate repository/owner IDs, issuer, ref, and workflow rather than matching by repository name alone). The tab also keeps trust-root verification strictly fail-closed on TUF (no `--allow-embedded-root` option in Explorer) and exposes cache refresh via **Check online** on cached fallback results.
- **Downloaded from (unverified)** row from `Zone.Identifier` (tab only): reads Windows NTFS alternate data streams written by Windows browsers, which are not available on Linux or non-NTFS filesystems.
- **Clear cache** action (tab only): interactive button on cached fallback results (`provenance_core::clear_cached_result`), whereas the CLI is one-shot and skips the cache with `--refresh`.

### What is trusted on disk

Anyone who can write `%LOCALAPPDATA%` can write the cache, so nothing in it is believed on its own.

- **Trusted: nothing in the cache file.** On a fallback hit the bundle is verified exactly as a fresh download would be: its certificate chain and signed log timestamp against the Sigstore trusted root, its signature over the in-toto statement, and the statement's subject digests must contain this file's SHA-256. The identity (repo, workflow, commit, run) is read again from the certificate and the report is rebuilt, then compared with the file's own claim for the mismatch status. No verdict field exists on disk, and an entry with unknown fields, another schema, another hash than its file name, or an unparseable bundle is treated as corrupt. A corrupt, forged or unverifiable entry is ignored and deleted. An entry that cannot be judged because no trust root could be loaded is left alone.
- **Works with no network.** Old bundles verify because Fulcio certificates are short-lived and verification relies on the signed log timestamp, not on today's clock. The offline root is the TUF cache from an earlier online run; offline cache hits work while the TUF metadata in the local cache is still valid (Sigstore's metadata expires about a week after signing). After that the tab goes online, and with no network it shows "Could not verify: could not establish the Sigstore trust root". Tests verify offline cache fallback with simulated network and root failures; the tests were also run in a container with networking disabled.
- **Not covered by the signature:** `attestation_id` (the Attestation link target), `repo`, `provider` and `fetched_at`. Editing them cannot change the verdict or the identity; the worst case is an Attestation link to another attestation page of the same repository.
- **What the cache cannot do:** it cannot override or bypass a live lookup. Live lookups are always queried first; the cache serves only as a fallback when live lookup cannot answer (e.g. rate limit exhausted or network down). A live answer of "no attestation" immediately deletes any cached entry. When live lookup fails, an entry that verified when fetched will verify offline until the entry is older than 7 days, **Check online** is pressed, or settings change the active providers. A cache file cannot add or forge a verdict.
- **The trusted root's own cache.** `load_trusted_root` calls `TrustedRoot::production()`, which runs the TUF update against Sigstore's repository from a TUF `root.json` compiled into the binary and writes the metadata it verified to a cache directory (the `directories` crate's per-user cache path for `sigstore-rust`; I did not check where that resolves on Windows). Reading that cache back is not a plain file read: sigstore-tuf re-verifies every cached metadata file against the compiled-in root (signatures, rollback, expiry) and every target against the hashes in the verified metadata. If TUF metadata is invalid, expired, or tampered with, `load_trusted_root_offline()` fails closed with an error. Similarly, if an online TUF fetch fails, `load_trusted_root()` fails closed rather than silently falling back to the embedded root.

### Build

```sh
make dll          # dist/sigstore_shell_ext.dll, cross-compiled to x86_64-pc-windows-gnu in the container
make wine-smoke   # registers, loads and unloads the DLL under Wine (headless)
make wine-ui      # also builds the page under a virtual display and presses Verify (needs network)
make wine-demo    # screenshots the tab (dist/tab.after.bmp) for crates/sigstore-shell-ext/tests/fixtures/demo-report.json, no network
# the demo-report feature (test hook) lets SIGSTORE_SHELL_DEMO_REPORT=<report.json> show a fixed report in the tab without a lookup; releases never enable it.
```

CI builds on the runner instead of in the container: `.github/actions/setup-build` installs the same cross-compilation packages and the toolchain pinned in `rust-toolchain.toml` (the Dockerfile reads the same file), then `make lint CARGO=cargo`, `make test CARGO=cargo` and `scripts/build-dist.sh` run as they do locally. `release.yml` still builds with the container. To run the workflow locally with `act`, use an image that ships `rustup` (the default `act` image does not, hosted runners do): `act push -W .github/workflows/build.yml -j check -P ubuntu-latest=ghcr.io/catthehacker/ubuntu:rust-latest`. The cosign dry run in the `package` job needs GitHub's OIDC token and does not run under `act`.

The DLL imports only Windows system DLLs (checked with `objdump -p`); it needs no Rust or MinGW runtime. TLS is rustls with the platform verifier, so certificates are checked against the Windows certificate store and no OpenSSL or bundled root list is involved. It is 64-bit only, so 32-bit programs that show Properties will not load it.

### Download and verify a release

Releases are built by GitHub Actions from this repo and attested with `actions/attest-build-provenance`. The installer, the DLL and the Windows CLI carry `ProvenanceRepo = non7top/sigstore-shell` in their version resource, and the Linux CLI carries it as an ELF note, so each can verify itself (`sigstore-shell-cli verify sigstore-shell-cli`). Every binary reports the release version and the commit it was built from: `--version` prints both for the CLIs, and the Windows files keep them in the version resource (`FileVersion`, `ProductVersion` and `BuildCommit`, and the numeric file and product version that Explorer shows as File version; the installer also writes `BuildCommit` to its uninstall entry). The release workflow reads the CLIs, the DLL and the installer (not the zip or `SHA256SUMS`) and fails if a version differs from the tag or a commit differs from the tagged commit; `scripts/check-release.py` does the reading, by parsing the PE version resource and the ELF notes (not by searching the bytes), and also checks `ProvenanceRepo` and the bundle link of every file. A key that appears twice with different values (two languages, two notes) fails the check, and so does an empty repo argument. A manual rebuild (`workflow_dispatch`) of a commit other than the tagged one fails unless the `allow_commit_mismatch` input is set, and then the release notes say so. Uploading never replaces a published asset: an asset that exists with the same digest is skipped, one that differs fails the run, and so does a release whose assets cannot be listed or a missing built file. Because the builds and the cosign bundles are not byte-identical between runs, a backfill can only add assets when nothing already published would change; to replace a release, delete its assets first. The Scoop autoupdate job verifies the release's `SHA256SUMS` with `gh attestation verify`, pinned to the repository (`verify-repo`, default the caller's) and to its signing workflow (`verify-workflow`, default `.github/workflows/release.yml`), checks that the manifest's url is that release's asset, that the file lists the downloaded exe once with the hash the manifest names, and only then opens the PR. `make test` runs these workflow and script checks (`tests/test_release_ci.py`) next to the Rust tests. `bucket/sigstore-shell-cli.json` is a Scoop manifest for the Windows CLI, kept up to date by `.github/workflows/scoop-bucket.yml`, which calls the reusable `.github/workflows/scoop.yml`. When the Release workflow ends and the latest release is newer than the manifest, it opens the bump PR, runs the manifest tests and a Windows install check on the PR branch, and merges the PR if they pass; a 4-hourly run does the same if that one was missed. Each release has:

- `sigstore-shell-ext-<version>-windows-x64.zip`: the DLL, `register.ps1`, `unregister.ps1`, and install notes
- `sigstore-shell-Setup-<version>.exe`: installer (admin, Add/Remove Programs entry, registers the tab)
- `sigstore_shell_ext.dll`, `sigstore-shell-cli.exe` (Windows), `sigstore-shell-cli` (Linux x86-64)
- `SHA256SUMS`
- a `.cosign.bundle` next to each file above (keyless cosign signature)

```sh
gh release download v0.1.0 --repo non7top/sigstore-shell
gh attestation verify sigstore-shell-ext-0.1.0-windows-x64.zip --repo non7top/sigstore-shell

# or with cosign
cosign verify-blob --bundle sigstore-shell-cli.cosign.bundle \
  --certificate-identity-regexp '^https://github.com/non7top/sigstore-shell/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com sigstore-shell-cli
```

Then unzip and follow `INSTALL.md` in the zip, or the steps below. Releases are cut by merging the release-please PR; commits must follow [Conventional Commits](https://www.conventionalcommits.org/).

### Install and uninstall (Windows, as administrator)

```powershell
mkdir "C:\Program Files\sigstore-shell"
copy dist\sigstore_shell_ext.dll "C:\Program Files\sigstore-shell\"
copy installer\register.ps1, installer\unregister.ps1 "C:\Program Files\sigstore-shell\"
& "C:\Program Files\sigstore-shell\register.ps1"
```

Then open the Properties of an `.exe` and look for the Provenance tab. To remove it run `unregister.ps1`; Explorer keeps the DLL loaded until it restarts, so restart Explorer (or sign out) before deleting the file.

`register.ps1` calls `regsvr32`, which writes, under `HKLM\Software\Classes`, the CLSID with its `InprocServer32` and the handler key `exefile\shellex\PropertySheetHandlers\SigstoreShell`, and adds the CLSID to `HKLM\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved`. `installer/sigstore-shell.nsi` writes the same keys with NSIS registry instructions, so the installer never has to load the DLL; a unit test in `registration.rs` checks the script still names the same CLSID and handler key. `make installer` builds it with plain `makensis` on Linux, no Wine, because the uninstaller is only written, not run. Each release also ships `sigstore-shell-Setup-<version>.exe`, carrying the same `ProvenanceRepo` claim as the DLL.

### Signing

The DLL is not Authenticode-signed. Unsigned, it loads for a user who runs `register.ps1`, but SmartScreen and some endpoint-protection products will flag it, and a real release should be signed. Sign `sigstore_shell_ext.dll` and the installer with a timestamp, for example `signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256 /a sigstore_shell_ext.dll`, before packaging. SignPath Foundation offers free signing for open-source projects. Signing is not set up in this repository yet.

### Verification status

Verified here: the unit tests (`make test`), clippy for Linux and for the Windows target, the DLL's imports and exports, and under Wine 10 the registration, `DllGetClassObject`, `IShellExtInit`/`IShellPropSheetExt::AddPages`, `DllCanUnloadNow` and unregistration. Also run once in real Explorer on Windows: the Provenance tab appears in the Properties of the v0.1.0 installer and shows a verified result (screenshot in the [README](../README.md)). The Windows version, build and display scaling of that run were not recorded, so these stay open: Windows 10, the Windows 11 classic Properties dialog and DPI scaling. Wine's result is in [project.md](../project.md).
