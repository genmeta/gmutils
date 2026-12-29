# Changelog

## [Unreleased]

- Bridge HTTP/1.1 WebSocket upgrades for DHttp names to HTTP/3 extended CONNECT in `genmeta proxy`. Preserve the selected subprotocol, negotiated extensions and upstream handshake errors.

## [0.9.6] - 2026-12-28

- Bundle Jade 0.1.6. Build, deploy, sign and publish WAZ v2 packages with exact HTTP and HTTPS destinations. Existing projects without a declaration retain legacy addressing.
- Start API and fullstack projects with an empty outbound list and Pishoo SDK 0.2.1. Show the effective destinations when building. See the [Chinese developer guide](jade/NETWORK.zh-CN.md).

## [0.9.5] - 2026-12-28

- Verify the multicast DNS service name and initialize discovery with the packaged CLI before distribution.
- Query the exact local name in `genmeta discover NAME` so a quiet host can respond without another lookup.
- Resolve the configured H3 DNS server for curl and proxy while keeping application lookups on their selected sources.
- Read explicit HTTP and HTTPS origins including IP addresses and custom ports. Display the selected release’s declaration in genmeta. Jade 0.1.5 blocked building and publishing packages with new network declarations.
- Bundle Jade 0.1.5 with persistent deploy and undeploy commands and a published SDK for new projects.
- Use the authenticated host version for default package discovery on Pishoo 0.9.5 and later. Check the installed version before committing an independent update.
- Share WAZ parsing with Pishoo and Registry through jade-waz 0.1.0. Preserve exact v1 dependencies and Cargo-compatible v2 requirements.

## [0.9.4] - 2026-12-11

- Bundle Jade 0.1.4 and use the unified host package management API.

## [0.9.3] - 2026-12-10

- Bundle Jade 0.1.3.
- Use the published DHTTP 0.8.0 and dyns 0.9.0 crates for scoped connection and resolver management.
- Use the host package APIs for Jade development installs and expose the shared identity-home and OCSP behavior through the CLI.
- Publish the updated Genmeta command crates with stable versions.

## [0.9.2-preview.4] - Unreleased

- Bundle Jade 0.1.2-preview.4. Validate nested resource templates and the signed Group broadcast migration against its exact Message dependency before packaging.

## [0.9.2-preview.3] - Unreleased

- Use standard App URLs without the leading `std/` segment.
- Publish Jade previews directly to versioned App directories and roll back links owned by older previews.

## [0.9.2-preview.2] - 2026-11-19

- Display compact identities in discovery results, repository output, and server deletion prompts.
- Write short author names and the wasm and web fields in new WAZ v2 manifests. Accept existing v2 manifests with the backend and frontend fields.

## [0.9.2-preview.1] - 2026-11-18

- Build WAZ v2 packages with hierarchical names and embedded command components. Run versioned Jade previews from the identity’s installed package layout.
- Validate single-segment OpenAPI parameters and reject overlapping routes.
- Show compact identity names in CLI output and Jade diagnostics while preserving canonical identities in network requests.

## [0.9.1] - 2026-11-09

- Generate new Rust API/fullstack projects under `wasm/`; detect existing `wasm/`, `api/` and `lib/` layouts without changing frontend API modules.
- Release the launcher and utility crates with their independent stable versions; bundle Jade 0.1.1.
- Declare new Jade/WAZ dependencies using exact name/version and optional local path; preserve package authors and historical signed packages.
- Treat every repeated upload as a version conflict; reconcile uncertain results only against the exact saved bytes.
- Display certificate clientAuth/serverAuth/codeSigning usages together.
- Require Pishoo 0.9.1 for installation with the current package contract.
- Carry forward preview.1 developer identity setup, unified ssl credentials, local jade run, unsigned build and explicit signing/publication.


## [0.9.1-preview.1] - 2026-11-04

Changes since the published gmutils 0.9.0 release.

### Added

- Add `jade run` for local development with ordinary identity credentials, automatic
  rebuilds, recursive local `path` dependencies and exact store dependencies.
  Publish complete local directories atomically; Ctrl+C/SIGTERM removes only this
  watcher's code, retains data and preserves later publishers' replacements.
  `--fresh` explicitly archives previous development data.
- Guide first-time developer setup through interactive `jade publish`, including
  email verification, subscription checks, checkout links/QR codes and bounded
  payment polling. Keep initial key/CSR material in memory; JSON and noninteractive
  runs never start setup or purchase implicitly.
- Provide a bilingual fullstack starter with a `/whoami` API that reads the
  verified visitor identity through the pinned Pishoo SDK.

### Changed

- Separate Jade command responsibilities: `build` validates and writes an unsigned
  WAZ without credentials; `run` builds and watches using ordinary credentials;
  `publish` signs an existing unsigned snapshot and uploads it without rebuilding
  sources, saving the signed WAZ before upload. Valid signed packages upload unchanged.
  Move `--signing-sequence` to publish and remove `publish --prepare`.
- Remove Jade's `--id` option. Run and build both use `package.author`, otherwise
  the default name's development child. Require an identity when neither is
  configured instead of using a hardcoded fallback. Normalize short/full authors
  without adding or removing `dev.`. Record build authors only in the WAZ, and
  publish using that recorded author independently of later default changes.
- Unify ordinary and developer credentials in `ssl/fullchain.crt`, `ssl/privkey.pem`
  and `ssl/stapling.ocsp`. Developer issuance/renewal installs SSL through the normal
  identity transaction; signing and upload no longer select legacy credentials,
  create temporary upload identities or maintain separate OCSP caches. Historical
  files remain untouched.
- `genmeta identity apply` requests a new sequence and replaces local SSL. The
  server selects developer or ordinary TLS usage from the target name's actual
  binding and active entitlement; apply never buys developer entitlement implicitly.
  Renew preserves the installed sequence and purpose. Developer identities require
  explicit renewal and are excluded from `renew --all`.
- Resolve bare-name installs using the installed author, or search all authors
  for an exact package-name match on first installation. Select a unique author
  automatically; list ambiguous candidates and require `AUTHOR/NAME` without
  preferring the official author. Explicit authors never fall back to others.
  Preserve registered authors, including historical `std.dhttp.net`, without
  rewriting historical signed packages.
- Let `genmeta install` change versions within the same author, including exact
  older versions, and report an unchanged installation for the same version.
  Cross-author conflicts identify both packages and show identity-specific
  removal and installation commands while retaining data and access rules.
- Show the actual author in Jade output; abbreviate only historical
  `std.dhttp.net` as `std`. Accept Pishoo `0.9.1-preview.1` and newer for package
  installation, and report the host's version when it needs an upgrade.
- Print installed packages as a compact table; `install --list --verbose` and
  `install --info` show readable metadata, dependencies and API details.
- Move crate-owned tests and helpers under `tests/`, preserving private module
  boundaries. Run Jade signing integration tests with an isolated compiled test
  Root; exclude disposable fixture signing keys from the identity crate archive.

### Fixed

- Compile local-run helpers only on supported production platforms, keeping
  portable unit tests available and avoiding Windows release-build dead-code errors.

- Refresh the running proxy’s OCSP staple in the background and apply validated
  replacements to later requests, including existing HTTP keep-alive connections.
- Reject invalid signed packages before upload instead of re-signing them; check
  author, owner, developer chain and local revocation information, and require host
  signing support before install/update writes.
- Keep developer initial application in memory like ordinary apply, with no
  independent credential directory or pending apply file. Persist only renewal
  recovery state under the identity root; install through the normal SSL transaction.
  Never treat an unfulfilled paid invoice as active entitlement.
- Keep local development on normal `/app/`, `/std/` and API URLs, with data in the
  development identity's normal `.volume/` directories. Omit dependency `path`
  entries and nested local source trees from release metadata/content.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| genmeta | 0.9.0 | 0.9.1-preview.1 |
| genmeta-access | 0.5.0-preview.4 | 0.5.0-preview.5 |
| genmeta-curl | 0.8.0-preview.4 | 0.8.0-preview.5 |
| genmeta-discover | 0.5.0-preview.3 | 0.5.0-preview.4 |
| genmeta-doctor | 0.5.0-preview.3 | 0.5.0-preview.4 |
| genmeta-identity | 0.5.0 | 0.5.1-preview.1 |
| genmeta-nat | 0.6.0-preview.3 | 0.6.0-preview.4 |
| genmeta-nslookup | 0.6.0-preview.3 | 0.6.0-preview.4 |
| genmeta-proxy | 0.5.0-preview.3 | 0.5.0-preview.4 |

Jade remains 0.1.0 as a separately versioned bundled executable; this release
keeps it outside the crates.io publication list. gmutils package versions follow
`genmeta/Cargo.toml`.

## [0.9.0] - 2026-10-29

- Release genmeta 0.9.0 and genmeta-identity 0.5.0 on the stable channel.
- Use matching Pishoo 0.9.0 to initialize and update listening settings.
- Recover legacy service settings through Pishoo while preserving valid settings.
- Keep an installed identity usable when service configuration or activation fails.

Jade remains 0.1.0 and keeps the existing TLS identity signing workflow. Other
utility crates retain their published versions.

## [0.9.0-preview.5] - 2026-10-23

### Changed

- Discover frontend sources and static entries automatically, matching backend discovery; remove `[frontend]` configuration and use each frontend build project’s `dist/` output.

- Extract project creation, builds and publication into the independent `jade`
  Cargo package and executable: `jade create/build/publish`. Keep installation
  and host management in `genmeta`.
- Implement Jade's `jade.toml` workflow, native npm/pnpm/Bun and Rust API builds,
  automatic OpenAPI embedding, local signature verification and atomic package
  output in `build/`. Create needs no identity; publish uses the signed author.
  Human summaries are the default, with canonical JSON results via `--json`.
- Include both `genmeta` and `jade` executables in the gmutils Debian and Homebrew packages.
  Applications build and publish locally with Jade. Reject legacy store catalogues
  before uploading a package.
- Suppress runtime logs across all commands by default; require `--verb` to enable
  debug logging, independently of `RUST_LOG` and command-specific verbose output.
- After interactive identity application with the server enabled, offer to install
  Workspace, then reload Pishoo and wait for readiness before installing it.
- Abbreviate Genmeta package-management identities and URL hosts with `~`, and show standard
  package IDs as `std/name` in progress, diagnostics and JSON output.

### Fixed

- Read `author` metadata from store responses during package installation.
- Build standard ZIP `.waz` releases with a signed JSON manifest and optional
  root README.md/CHANGELOG.md, rejecting the previous WEBC release format.
- Default `jade create` to a working frontend and Rust API. Install frontend build
  dependencies, discover backend sources, and explain missing WASI toolchains.
- Keep the Workspace installation choice explicit and wait for host readiness
  without hiding the manual recovery command when activation fails.

### Release versions

- genmeta: 0.9.0-preview.4 → 0.9.0-preview.5.
- genmeta-access: 0.5.0-preview.3 → 0.5.0-preview.4.
- genmeta-curl: 0.8.0-preview.3 → 0.8.0-preview.4.
- genmeta-discover: 0.5.0-preview.2 → 0.5.0-preview.3.
- genmeta-doctor: 0.5.0-preview.2 → 0.5.0-preview.3.
- genmeta-identity: 0.5.0-preview.4 → 0.5.0-preview.5.
- genmeta-nat: 0.6.0-preview.2 → 0.6.0-preview.3.
- genmeta-nslookup: 0.6.0-preview.2 → 0.6.0-preview.3.
- genmeta-proxy: 0.5.0-preview.2 → 0.5.0-preview.3.
- Jade remains 0.1.0 and ships in gmutils DEB/Homebrew bundles; this release does not publish a Jade crate.

## [0.9.0-preview.4] - 2026-10-21

### Changed

- Offer Workspace installation after interactive identity application, defaulting
  to yes on Enter and using the applied name. Package installation and upgrades
  no longer install Workspace. Skipped or failed installs print a manual command
  without undoing the identity application.

- Manage unified signed `.pkg` packages through top-level build, publish, install,
  update and uninstall commands; installed queries use install --list/--info.
- Separate local listen internal/external/all/off from authenticated HTTP mount
  and unmount. Unmount matches both location and upstream and confirms deletion.
- Use query-based ACL management and one root GET policy per App.
- Use `.volume/sys/setting/database` for local listening configuration and stop
  creating a default welcome site during identity activation.

### Fixed

- Preserve certificate-log history when moving legacy logs into the current log directory.
- Consume both closing braces in curl `%{header{name}}` write-out tokens.
- Return `/app/<name>/` entry URLs after installation and unchanged-version checks.
- Validate ACL requests against the same pinned daccess revision as current Pishoo.
- Update command help and onboarding examples to current package, contact and ACL APIs.

### Release versions

- genmeta: 0.9.0-preview.3 → 0.9.0-preview.4.
- genmeta-identity: 0.5.0-preview.3 → 0.5.0-preview.4.
- genmeta-access: 0.5.0-preview.2 → 0.5.0-preview.3.
- genmeta-curl: 0.8.0-preview.2 → 0.8.0-preview.3.
- Other command crates keep their existing versions.

## [0.9.0-preview.3] - 2026-10-15

### Changed

- Create server configuration during identity apply only after explicit server
  activation. Browser-only and noninteractive applications leave config.db absent.
- Support enabled-aware ensite/dissite and direct local listen settings; preserve
  the saved scope when disabling and use pishoo reload to apply configuration.
- Add reverse-proxy management, local package upload/check and loaded-package
  queries through the existing authenticated Pishoo APIs.
- Build and sign packages directly in genmeta; use host APIs for build/publication
  validation instead of launching the removed Pishoo management commands.

### Fixed

- Handle Windows drive and UNC prefixes before inspecting complete filesystem
  paths, and keep invalid-name fixtures portable across supported platforms.
- Render reverse-proxy command help without unresolved rustdoc links.

### Release versions

- genmeta: 0.9.0-preview.2 → 0.9.0-preview.3.
- genmeta-identity: 0.5.0-preview.2 → 0.5.0-preview.3.
- Other command crates retain their published preview.2 versions.


## [0.9.0-preview.2] - 2026-10-15

### Added

- Unify App/Lib lifecycle commands under `genmeta package`: `build`, `publish`,
  `install`, `update`, `remove`, `list` and `info`, using `--type app|lib`.
  Remove the old top-level aliases.
- Build local recipes before signing through `pishoo-pack --build`; publish one
  verified signed snapshot to the pinned store without automatically retrying writes.
- Install exact recursive Lib dependencies through the selected running Pishoo;
  guard removal with the full installed package ID and report dependent packages.
- Document identity onboarding, Workspace installation and contact authorization.

### Fixed

- Generate upload-test OCSP staples using dhttp-home's shared cache filename.
- Wait for a target-compatible network path before short-lived curl requests;
  readiness and connection share the existing connect timeout.
- Keep pending package installations reachable with bounded probes, and report
  unknown outcomes after timeout or interruption without automatically retrying writes.

### Dependencies

- Require dhttp 0.7.1, dhttp-home 0.6.1 and daccess 0.1.1 from crates.io.
- Remove sibling QUIC and daccess patches; retain qrustls 0.23.45.
- Final registry lockfile refresh and locked release checks await upstream publication.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `genmeta` | 0.9.0-preview.1 | 0.9.0-preview.2 |
| `genmeta-access` | 0.5.0-preview.1 | 0.5.0-preview.2 |
| `genmeta-curl` | 0.8.0-preview.1 | 0.8.0-preview.2 |
| `genmeta-discover` | 0.5.0-preview.1 | 0.5.0-preview.2 |
| `genmeta-doctor` | 0.5.0-preview.1 | 0.5.0-preview.2 |
| `genmeta-identity` | 0.5.0-preview.1 | 0.5.0-preview.2 |
| `genmeta-nat` | 0.6.0-preview.1 | 0.6.0-preview.2 |
| `genmeta-nslookup` | 0.6.0-preview.1 | 0.6.0-preview.2 |
| `genmeta-proxy` | 0.5.0-preview.1 | 0.5.0-preview.2 |

## [0.9.0-preview.1] - 2026-10-12

### Changed

- Adapt command-line tools to dhttp 0.7.0, dyns 0.8.0 and daccess 0.1.0.
- Command-line tools use DHTTP endpoints directly; identity storage and OCSP preparation live in dhttp-home, and resolver setup lives in dyns.
- Manage Pishoo listening through config.db and update access path commands.
- Preserve curl progress while reducing default transport logs; restore help and version flags.
- Remove the SSH command and genmeta-ssh from this release.

### Release versions

| Package | Previous published version | Prepared version |
| --- | --- | --- |
| `genmeta` | 0.8.2 | 0.9.0-preview.1 |
| `genmeta-access` | 0.4.2 | 0.5.0-preview.1 |
| `genmeta-curl` | 0.7.1 | 0.8.0-preview.1 |
| `genmeta-discover` | 0.4.2 | 0.5.0-preview.1 |
| `genmeta-doctor` | 0.4.1 | 0.5.0-preview.1 |
| `genmeta-identity` | 0.4.2 | 0.5.0-preview.1 |
| `genmeta-nat` | 0.5.1 | 0.6.0-preview.1 |
| `genmeta-nslookup` | 0.5.1 | 0.6.0-preview.1 |
| `genmeta-proxy` | 0.4.1 | 0.5.0-preview.1 |


All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.8.2] - 2026-08-31

### Added

- Add aggregate automatic certificate renewal with `identity renew --all`.
- Add local `ensite` and `dissite` server configuration management.

### Changed

- Promote `genmeta`, `genmeta-access`, `genmeta-discover`, and
  `genmeta-identity` to stable releases.
- Request certificates for both client and server use during apply, and create
  server configurations disabled by default.
- Let `genmeta ssh` use the ordinary DDNS default when no certificate sequence
  is supplied, derive the authority from the connected peer certificate, and
  use `/shell/<username>` as its default path.
- Keep `genmeta ssh` connections alive for two minutes after effective traffic,
  using 20-second heartbeat PINGs and a 60-second QUIC idle timeout.

### Fixed

- Migrate existing access-rule stores while preserving rule priority.

### Dependencies

- Require stable `dhttp` v0.6.2, `dshell` v0.6.2, and `h3x` v0.6.2.

### Components

- `genmeta` v0.8.2
- `genmeta-access` v0.4.2
- `genmeta-curl` v0.7.1
- `genmeta-discover` v0.4.2
- `genmeta-doctor` v0.4.1
- `genmeta-identity` v0.4.2
- `genmeta-nat` v0.5.1
- `genmeta-nslookup` v0.5.1
- `genmeta-proxy` v0.4.1
- `genmeta-ssh` v0.7.2

## [0.8.2-beta.2] - 2026-08-24

### Changed

- Let `genmeta ssh` use the ordinary DDNS default when no certificate sequence
  is supplied, matching `genmeta nslookup` behavior.
- Derive the conversation authority from the connected peer certificate after
  the QUIC handshake while preserving an explicitly supplied sequence.
- Use `/shell/<username>` as the default SSH path and remove the previous
  certserver candidate-ranking flow.
- Keep `genmeta ssh` connections alive for two minutes after effective traffic,
  using 20-second heartbeat PINGs and a 60-second QUIC idle timeout.

### Dependencies

- Require stable `dhttp` v0.6.2, `dshell` v0.6.2, and `h3x` v0.6.2.

### Components

- `genmeta` v0.8.2-beta.2
- `genmeta-ssh` v0.7.2
- All other gmutils workspace member versions are unchanged from v0.8.2-beta.1.

## [0.8.2-beta.1] - 2026-08-19

### Added

- Add aggregate automatic certificate renewal with `identity renew --all`.
- Add local `ensite` and `dissite` server configuration management.

### Changed

- Request certificates for both client and server use during apply, and create
  server configurations disabled by default.
- Migrate existing access-rule stores while preserving rule priority.

### Dependencies

- Restore crates.io dependencies on `dhttp` v0.6.2 and `dshell` v0.6.2.

### Components

- `genmeta` v0.8.2-beta.1
- `genmeta-access` v0.4.2-beta.1
- `genmeta-discover` v0.4.2-beta.1
- `genmeta-identity` v0.4.2-beta.1
- `genmeta-ssh` v0.7.2-beta.1
- All other gmutils workspace member versions are unchanged from v0.8.1.

## [0.8.1-beta.4] - 2026-08-11

### Fixed

- Adapt `genmeta nslookup` to the latest `qresolve` contract without changing
  its CLI: use the default QUIC/DHTTP service and request all address families.
- Update local resolver implementations to the latest `qresolve` contract.

### Dependencies

- Release manifests and the binary lockfile target `dhttp` v0.6.1, `h3x`
  v0.6.1, `dquic` v0.7.1, and `qresolve` v0.8.0.

### Components

- `genmeta` v0.8.1-beta.4
- `genmeta-nslookup` v0.5.1-beta.2
- All other gmutils workspace member versions are unchanged from v0.8.1-beta.3.

## [0.8.1-beta.3] - 2026-08-10

### Fixed

- Preserve `.dhttp.net` logical names and numeric certificate sequence
  selectors when opening DHTTP/3 connections.
- Apply HTTP and HTTPS default ports to conventional DNS targets before they
  reach the system resolver.

### Dependencies

- Release manifests target `dhttp` v0.6.1-beta.3 and `h3x` v0.6.1-beta.2.

### Components

- `genmeta` v0.8.1-beta.3
- `genmeta-curl` v0.7.1-beta.2
- `genmeta-proxy` v0.4.1-beta.2
- `genmeta-ssh` v0.7.1-beta.3
- All other gmutils workspace member versions are unchanged from v0.8.1-beta.2.

## [0.8.1-beta.2] - 2026-08-07

### Added

- Persist certificate-renewal operations and schedule automatic renewal for
  user and global identity scopes.

### Changed

- Identity apply and renew flows retain renewal state and preserve the active
  certificate-server ports while renewal work is in progress.
- DHTTP service names and default endpoints now use the current deployment
  variables.

### Fixed

- Renewal edge cases are handled without leaving stale renewal records or
  legacy service-port routing behind.

### Dependencies

- Release manifests target `dhttp` v0.6.1-beta.2 and `h3x` v0.6.1-beta.1.

### Components

- `genmeta` v0.8.1-beta.2
- `genmeta-identity` v0.4.1-beta.2
- All other gmutils workspace member versions are unchanged from v0.8.1-beta.1.

## [0.8.1-beta.1] - 2026-08-05

### Fixed

- Split ordinary HTTPS and H3 certificate-server endpoints so configured H3
  ports are retained while ordinary HTTPS uses the default port.
- Access rule additions are idempotent, and access listings use `~` shorthand
  for canonical `.dhttp.net` client names.

### Dependencies

- Release manifests target `dhttp` v0.6.1-beta.1.

### Components

- `genmeta` v0.8.1-beta.1
- `genmeta-access` v0.4.1-beta.1
- `genmeta-curl` v0.7.1-beta.1
- `genmeta-discover` v0.4.1-beta.1
- `genmeta-doctor` v0.4.1-beta.1
- `genmeta-identity` v0.4.1-beta.1
- `genmeta-nat` v0.5.1-beta.1
- `genmeta-nslookup` v0.5.1-beta.1
- `genmeta-proxy` v0.4.1-beta.1
- `genmeta-ssh` v0.7.1-beta.1

## [0.8.0] - 2026-08-04

### Changed

- Promote genmeta and all gmutils workspace components to stable releases.
- Align runtime dependencies with dhttp 0.6.0, h3x 0.6.0, dshell 0.6.0,
  and rankey 0.2.2.
- Adapt NAT diagnostics to one STUN client per interface.

### Components

- `genmeta` v0.8.0
- `genmeta-access` v0.4.0
- `genmeta-curl` v0.7.0
- `genmeta-discover` v0.4.0
- `genmeta-doctor` v0.4.0
- `genmeta-identity` v0.4.0
- `genmeta-nat` v0.5.0
- `genmeta-nslookup` v0.5.0
- `genmeta-proxy` v0.4.0
- `genmeta-ssh` v0.7.0

## [0.8.0-beta.8] - 2026-07-26

### Added

- `genmeta access` accepts `--id` as a visible alias for `--identity`.

### Changed

- Identity renewal is skipped when the current certificate is still valid for
  15 days or more; the command reports the remaining validity instead, and
  `--force` still renews immediately.

### Fixed

- Access commands explicitly close the SQLite connection pool before the
  runtime shuts down, so WAL `-shm`/`-wal` files are no longer left behind.
- Welcome guidance on macOS prints the correct
  `sudo brew services reload pishoo` command.

### Dependencies

- Release manifests now target `dhttp` v0.6.0-beta.5.

### Components

- `genmeta` v0.8.0-beta.8
- `genmeta-access` v0.4.0-beta.4
- `genmeta-identity` v0.4.0-beta.8
- All other gmutils workspace member versions are unchanged from v0.8.0-beta.7.

## [0.8.0-beta.7] - 2026-07-22

### Fixed

- Retained successful local key-generation and certificate-request milestones
  in the identity transcript so later terminal redraws cannot erase them.
- Removed blank QR-code quiet-zone rows above identity payment instructions.
- Welcome-service guidance now tells users to add themselves to the required
  local service group before reloading pishoo: `dhttp` on Linux and `_www` on
  macOS.
- Scoped Linux-only device-name parsing to Linux builds, avoiding unused-code
  warnings on other platforms.

### Components

- `genmeta` v0.8.0-beta.7
- `genmeta-identity` v0.4.0-beta.7
- All other gmutils workspace member versions are unchanged from v0.8.0-beta.6.

## [0.8.0-beta.6] - 2026-07-17

### Changed

- Paid identity checkout guidance puts the payment deadline and action before
  the indented QR code and leaves the copyable payment link last.
- Identity apply and renew retain checkmarked local key generation, CSR request,
  and committed installation or renewal milestones. Non-interactive execution
  emits the same successful milestones without progress animation.
- New welcome services are mounted at `/welcome`. Immediately after default
  identity selection, onboarding prints a compact, consistently indented block
  with the platform-specific pishoo reload command and the copyable `genmeta
  curl` command for the new identity.

### Components

- `genmeta` v0.8.0-beta.6
- `genmeta-identity` v0.4.0-beta.6
- All other gmutils workspace member versions are unchanged from v0.8.0-beta.5.

## [0.8.0-beta.5] - 2026-07-17

### Changed

- Identity progress clears transient name, email, payment, renewal, and default
  operations. Interactive terminals retain only local key generation and
  locally generated CSR completion; non-interactive execution emits no progress
  copy.
- Scoop package metadata derives its `checkver` URL from the selected stable or
  preview channel and uses the canonical version-matching expression.

### Fixed

- Identity email validation rejects malformed local and domain boundaries before
  contacting certserver and uses the same validation for prompted and explicit
  email input.
- Certserver errors accept current numeric codes and legacy symbolic codes,
  preserve the server-provided message, display the original wire error code,
  and use the same normalized recovery decisions for both representations.
- Identity progress operations no longer inherit the display-only progress span,
  ensuring completion is finalized before subsequent output and prompts.

### Dependencies

- Release packaging uses `genmeta-xtask-release` v0.2.0-beta.9 for
  channel-aware Scoop metadata.

### Components

- `genmeta` v0.8.0-beta.5
- `genmeta-identity` v0.4.0-beta.5
- All other gmutils workspace member versions are unchanged from v0.8.0-beta.4.

## [0.8.0-beta.4] - 2026-07-16

### Added

- `genmeta id` is a visible alias for `genmeta identity`.
- `genmeta identity default -v` shows the default identity's full details.
- Successful identity apply, replacement, and renewal append a post-commit
  certificate audit record to the selected profile's `cert.log`; audit-write
  failures do not roll back installed identity material.

### Changed

- `genmeta ssh` now discovers all online primary sequences, preserves server ranking, and connects through the first online sequence unless an explicit selector is supplied.
- `genmeta identity apply [name]` is now the single create-or-update flow;
  the former `identity create` command has been removed.
- Existing identities, new root identities, and new direct sub-identities now
  share the same `identity apply` lifecycle. Names entered by an interactive
  prompt receive an early local and certserver availability check.
- Bare `genmeta identity renew` targets the configured default identity, and
  renew no longer accepts `--default`.
- Identity authentication selects the first usable proof from the target,
  direct parent, and email sequence. It skips expired, incomplete, and invalid
  local certificates with an actionable warning, while transport and server
  failures remain terminal instead of changing proof.
- Verification-code recovery keeps attempt limits at the code prompt without
  resending automatically, and treats blocked accounts as terminal.
- `apply`, `renew`, and `default` now give `--force` command-specific meanings:
  local replacement approval, recoverable renewal preflight, and non-ready
  default selection respectively. Force never bypasses authentication,
  certificate validation, payment confirmation, or a missing local target.
- Removed legacy public identity flow switches, including `--auth`,
  `--register-if-missing`, `--replace-local`, `--send-code`, and
  `--allow-nonready`.
- Compact identity output uses `(default)` and retains abnormal states. The
  shared detail renderer reports usage, sequence, profile directory, validity,
  reason, and warning fields; `default -v`, `info`, and `list -v` use the same
  format.
- Renewal preserves the original certificate-chain kind and sequence, performs
  strict local preflight, installs validated material transactionally, and
  prints a visible success result.

### Fixed

- Identity authentication now degrades only after unusable local material or
  explicit authorization rejection; transport, parsing, quota, and unknown
  failures remain terminal.
- Generated private keys stay in memory until a validated certificate can be
  installed, and local certificate/key replacement rolls back on commit
  failure without deleting service files.

### Fixed

- Identity fallback errors compile cleanly with the release workflow nightly toolchain.

### Dependencies

- Release manifests now target `dhttp` v0.6.0-beta.4, including
  `dhttp-access` v0.4.0-beta.2, `dhttp-home` v0.5.0-beta.1, and
  `dhttp-log` v0.1.0-beta.1 through the facade; discovery and transport
  dependencies target `dyns` v0.7.0-beta.2, `h3x` v0.6.0-beta.4,
  `dquic` v0.7.0-beta.4, and `dshell` v0.6.0-beta.3.

### Components

- `genmeta` v0.8.0-beta.4
- `genmeta-curl` v0.7.0-beta.4
- `genmeta-ssh` v0.7.0-beta.4
- `genmeta-access` v0.4.0-beta.3
- `genmeta-identity` v0.4.0-beta.4
- `genmeta-proxy` v0.4.0-beta.3
- `genmeta-discover` v0.4.0-beta.3
- `genmeta-doctor` v0.4.0-beta.3
- `genmeta-nat` v0.5.0-beta.3
- `genmeta-nslookup` v0.5.0-beta.3

## [0.8.0-beta.3] - 2026-07-09

### Added

- `genmeta access` supports explicit DHTTP identity shorthand in access-rule
  patterns through the `dhttp` access facade.

### Changed

- Access-control integration now consumes access APIs and access feature
  activation through the `dhttp` facade instead of a direct `dhttp-access`
  dependency.
- CLI progress integration remains opt-in so ordinary non-progress output is
  stable.

### Fixed

- Release workflows upload package assets from publish reports instead of broad
  local artifact globs.

### Dependencies

- Release manifests now target `dhttp` v0.5.0-beta.3, `dhttp-access`
  v0.4.0-beta.1 through the `dhttp` facade, `dhttp-home`
  v0.4.0-beta.1, `dhttp-identity` v0.3.0-beta.1, `dyns`
  v0.6.0-beta.3, `h3x` v0.6.0-beta.3, `dquic`
  v0.7.0-beta.2, `dshell` v0.6.0-beta.2, and `rankey` v0.2.1.

### Components

- `genmeta` v0.8.0-beta.3
- `genmeta-curl` v0.7.0-beta.3
- `genmeta-ssh` v0.7.0-beta.3
- `genmeta-access` v0.4.0-beta.2
- `genmeta-identity` v0.4.0-beta.3
- `genmeta-proxy` v0.4.0-beta.2
- `genmeta-discover` v0.4.0-beta.2
- `genmeta-doctor` v0.4.0-beta.2
- `genmeta-nat` v0.5.0-beta.2
- `genmeta-nslookup` v0.5.0-beta.2

## [0.8.0-beta.2] - 2026-07-06

### Added

- `genmeta curl` now reports HTTP/3 verbose metadata, redirect/upload verbose output, progress coordination, streamed response handling, and `--fail` flag clusters.
- `genmeta identity` now shows QR checkout codes and enriches generated device names.
- `genmeta ssh` now selects the SSH primary sequence before connecting.

### Fixed

- `genmeta curl` now rejects unsupported redirect schemes and invalid redirect locations, preserves verbose markers while decoding, and sends headers before upload bodies.

### Dependencies

- Release manifests now target `h3x` v0.6.0-beta.2, `dhttp`
  v0.5.0-beta.2, `dhttp-access` v0.3.0, `dshell` v0.6.0-beta.2,
  `dyns` v0.6.0-beta.2, and `rankey` v0.2.1.

### Components

- `genmeta` v0.8.0-beta.2
- `genmeta-curl` v0.7.0-beta.2
- `genmeta-ssh` v0.7.0-beta.2
- `genmeta-access` v0.4.0-beta.1
- `genmeta-identity` v0.4.0-beta.2
- `genmeta-proxy` v0.4.0-beta.1
- `genmeta-discover` v0.4.0-beta.1
- `genmeta-doctor` v0.4.0-beta.1
- `genmeta-nat` v0.5.0-beta.1
- `genmeta-nslookup` v0.5.0-beta.1

## [0.8.0-beta.1] - 2026-07-02

### Changed

- Prepared the CLI workspace for the DHTTP beta dependency line.
- Release packaging now resolves package destinations by stable/preview
  channel and pins the shared `genmeta-xtask-release` tooling to the
  reproducible `v0.1.0` git tag.

### Fixed

- Identity apply/create flows recover from owner-email mismatches and missing
  target identities during apply, then create the welcome service files for
  newly saved local identities.
- Certificate server quota/error parsing accepts the current V2 response
  shapes used by sub-identity registration.

### Dependencies

- Release manifests now target `h3x` v0.6.0-beta.1, `dhttp`
  v0.5.0-beta.1, `dhttp-access` v0.3.0, `dshell` v0.6.0-beta.1,
  `dyns` v0.6.0-beta.1, and `rankey` v0.2.1.
- Release tooling uses `genmeta-xtask-release` v0.1.0 from the public
  `v0.1.0` git tag.

### Components

- `genmeta` v0.8.0-beta.1
- `genmeta-curl` v0.7.0-beta.1
- `genmeta-ssh` v0.7.0-beta.1
- `genmeta-access` v0.4.0-beta.1
- `genmeta-identity` v0.4.0-beta.1
- `genmeta-proxy` v0.4.0-beta.1
- `genmeta-discover` v0.4.0-beta.1
- `genmeta-doctor` v0.4.0-beta.1
- `genmeta-nat` v0.5.0-beta.1
- `genmeta-nslookup` v0.5.0-beta.1

## [0.7.0] - 2026-06-26

### Added

- CLI tools now support scoped dhttp home selection across identity, access,
  curl, nslookup, NAT, proxy, and SSH flows.
- Release packaging now reads its build and destination contract from
  `xtask/release.toml`, including per-target build environment bindings.

### Changed

- Identity flows use explicit apply targets, replacement-aware default prompts,
  and selected-home local-state behavior for missing identity homes.
- Homebrew and S3/R2 package generation use the normalized manifest-first
  packaging contract.

### Fixed

- Identity `default` and `renew` commands now report missing selected-home state
  through user-facing business errors instead of raw filesystem/profile errors.
- CLI and package integration are aligned with the scoped dhttp home rollout.

### Dependencies

- Release manifests now target `h3x` v0.5.0, `dhttp` v0.4.0,
  `dhttp-access` v0.3.0, `dshell` v0.5.0, `dyns` v0.5.0, and `rankey` v0.2.1.

### Components

- `genmeta` v0.7.0
- `genmeta-curl` v0.6.0
- `genmeta-ssh` v0.6.1
- `genmeta-access` v0.3.0
- `genmeta-identity` v0.3.0
- `genmeta-proxy` v0.3.0
- `genmeta-discover` v0.3.1
- `genmeta-doctor` v0.3.1
- `genmeta-nat` v0.4.0
- `genmeta-nslookup` v0.4.0

## [0.6.0] - 2026-06-15

This release brings the command-line tool family onto the public DHTTP
endpoint stack. The launcher, client tools, identity flows, access
management, DShell integration, diagnostics, and packaging pipeline now line
up around the same DHTTP identity, trust, discovery, and transport crates
that are published for the broader ecosystem.

### Added

- `genmeta-identity` now speaks the certificate server V2 API for identity
  creation, application, renewal, approval selection, and checkout polling.
  It supports identity-based and email-based approval paths, staged email
  verification, local replacement confirmation, and server-assigned chain
  sequencing.
- Identity commands render transcript-style progress, chain summaries, and
  network wait feedback through `indicatif`, including spinners for long
  certificate and checkout operations.
- The release `xtask` now stages and verifies manifest-based packages for
  DEB, RPM, Scoop, and Homebrew outputs, then plans and publishes the
  corresponding S3/R2 metadata.
- CI now runs release dry-runs for the product package surfaces and has a
  separate crates.io publish workflow that skips package versions already
  present in the registry.

### Changed

- `genmeta`, `genmeta-curl`, `genmeta-discover`, `genmeta-doctor`,
  `genmeta-identity`, `genmeta-nat`, `genmeta-nslookup`, `genmeta-proxy`,
  and `genmeta-ssh` now build against the DHTTP endpoint facade and its
  published transport/discovery stack.
- `genmeta-ssh` now uses the `dshell` crate and WebTransport conversation
  API directly, keeping the compatibility CLI while moving protocol handling
  into the DShell crate.
- `genmeta-identity` now uses DHTTP identity metadata under `dhttp.net`,
  consumes `dhttp::trust::DHTTP_ROOT_CA`, and embeds the certificate server
  base URL from the build-time `DHTTP_CERT_SERVER_URL` environment variable.
  Runtime `CERT_SERVER_URL` overrides are no longer used.
- Identity CLI policy now requires explicit approval-path choices when
  non-interactive input would otherwise be ambiguous. `--auth identity` and
  `--auth email` remain; automatic guessing is removed from the user-facing
  flow.
- `genmeta-curl` normalizes bare DHTTP authorities before request
  construction, so inputs such as an identity authority resolve to an HTTPS
  root request.
- NAT diagnostics use deterministic bootstrap STUN selection, typed failure
  classification, streamed interface reports, and clearer bullet summaries.
- Access-control commands use the DHTTP access facade and a simplified path
  command shape.

### Removed

- The deprecated `genmeta-common` crate has been removed. Tool-specific
  crates now consume DHTTP endpoint types and helpers directly from the
  facade.
- Legacy root-CA bootstrap wiring and old Homebrew content snippets were
  removed in favor of the current DHTTP trust and package-manifest flows.

### Fixed

- Release packaging now forwards DHTTP bootstrap environment variables into
  package builds and passes the embedded root CA into DEB builds.
- Containerized package builds patch sibling dependencies correctly during
  local integrated runs while official release CI remains standalone.
- Windows MSVC packaging builds are supported, Scoop cross-builds are
  serialized where needed, and the S3 client avoids the aws-lc backend that
  fails on the i686 Windows toolchain.
- Linux packaging handles current target constraints: unsupported armv7 RPM
  output is skipped, and the temporary aarch64 Zig linker workaround filters
  the unsupported Cortex-A53 linker flag.
- The launcher installs the Rustls crypto provider before initializing tool
  subcommands.
- DHTTP client paths wait for WebTransport peer settings before using the
  connection, and the default connect-timeout path is bounded.
- `genmeta-nat` observes STUN clients from the active network state before
  classifying connectivity results.

### Dependencies

- Release manifests now target upstream crates from this release wave: `h3x`
  v0.4.0, `dhttp` v0.2.0, `dhttp-access` v0.2.0, `dshell` v0.4.0,
  `dyns` v0.4.0, and `rankey` v0.2.1.

### Components

- `genmeta` v0.6.0
- `genmeta-curl` v0.5.0
- `genmeta-ssh` v0.6.0
- `genmeta-access` v0.2.0
- `genmeta-identity` v0.2.0
- `genmeta-proxy` v0.2.0
- `genmeta-discover` v0.3.0
- `genmeta-doctor` v0.3.0
- `genmeta-nat` v0.3.0
- `genmeta-nslookup` v0.3.0

## [0.5.0] - 2026-04-20

Major release following the workspace-wide migration to the `h3x`
ecosystem and the introduction of the `dhttp-home` identity model.
Compared to v0.4.2, identity management, the DNS stack, several CLI
shapes, and the crate layout have all changed.

### Added

- **`genmeta-identity` crate** — the sole entry point for managing
  identities (`genmeta identity create | apply | renew | list | info |
  default`). Talks to the certificate server over DHTTP/3 with TLS
  certificate pinning. Supports `--captcha` and the `CERT_SERVER_URL`
  environment variable for non-interactive enrollment and renewal.
  Displays key usage and extended key usage, and manages the default
  identity explicitly.
- **`dhttp-home` as a first-class dependency** — a DHTTP home holds
  many identity homes. `genmeta identity` is the only writer; every
  other tool discovers identities from the same home.
- **Unified identity-lookup convention across every tool** —
  `-i/--id <name>` accepts either a partial or fully qualified name
  (expanded via `Name::try_expand_from`), otherwise the default
  identity is used. `--anonymous` skips identity loading entirely.
  The `GENMETA_HOME` environment variable selects an alternate home.
- **`genmeta-proxy` crate** — a new HTTP/1.1 forward proxy. Routes
  `.genmeta.net` hosts over DHTTP/3, tunnels `CONNECT` over TCP,
  supports `--daemon`/`--log`, TCP keepalive, a connection cap, and a
  header read timeout. Defaults to dual-stack `[::]:16080`.
- **`genmeta-access` crate** — identity-scoped access rules persisted
  in SQLite (replaces the former standalone `firewall-bin` CLI).
- **`xtask` crate** — packaging pipeline using
  `dpkg-buildpackage` + `debhelper`, cross-compiling to multiple
  targets in parallel with mounted cargo caches. `--sibling`
  bind-mounts sibling workspaces for integrated builds.
- **Dynamic interface rebinding** in `curl`, `ssh`, `nslookup`,
  `proxy`, and `discover` via `watch_bind_interfaces`, stabilised by
  `identity_key` so stable endpoints survive interface churn.
- **Minor CLI features** — `curl -4/-6` address-family selection;
  `ssh` native raw mode with SIGWINCH resize forwarding; `genmeta
  nat` resolves its STUN server via gmdns instead of a hard-coded
  address.

### Changed

- Workspace-wide migration to the **`h3x` ecosystem** (Network +
  QuicEndpoint API), replacing the previous `h3` / `gm-quic` stack.
  `dquic` is re-exported through `h3x::dquic`.
- Default DNS resolver: **`http` → `h3`**, with a system-resolver
  fallback.
- SSH URI scheme: **`ssh3://` → `https://`**.
- Terminology sweep: **`HTTP/3` → `DHTTP/3`** across the codebase.
- Identity CLI flags: `--domain`/`--domains` **→ `--suffix`/`--identities`**;
  the `.genmeta.net` suffix is hidden in display output.
- `genmeta-common` reorganised into `bind` / `dns` / `id` /
  `h3-client` features, with `bon`-based builder APIs for h3 client
  setup.
- A custom root CA (project `root.crt`) is **merged with** the system
  trust store instead of replacing it.
- Structured error types across `curl`, `ssh`, `nslookup`, `nat`,
  `discover`, and `identity`: `Whatever` replaced by named `Error`
  enums, with `snafu::Report` for consistent error rendering.

### Removed

- `genmeta-profile` crate — identity modelling has moved into
  `dhttp-home` plus `genmeta-identity`.
- `genmeta-ssh3` crate — renamed to **`genmeta-ssh`** alongside the
  URI-scheme change.
- The system DNS resolver helper in `genmeta-common`.
- The `STUN_SERVER` environment variable.
- The legacy buildx / Makefile packaging — superseded by `xtask`.

### Fixed

- Certificate-server client now enforces TLS certificate pinning.
- Proxy: rewrites upstream HTTP/3 responses to HTTP/1.1 before
  forwarding; uses the low-level `h3` API for correct stream
  lifecycle management.
- SSH: defers `connection.close()` while forwarding tasks are still
  active; moved stdin reads to a dedicated thread; PTY/flush fixes
  via updated `genmeta-ssh-core`.
- Removed panic risks from `unwrap`/`expect` on dynamic data paths.
- TTY detection gates ANSI colouring in `tracing` output so logs stay
  clean when redirected.

### Dependencies

- All git dependencies are pinned to specific revisions: `gmdns`,
  `rankey`, `firewall-base`/`-db`/`-migration`, and `genmeta-ssh-core`.
- `dhttp-home` tracks `branch = "main"` to stay unified with the
  transitive usage from `firewall-db`; `Cargo.lock` still locks it
  to a specific commit.
- `h3x` is pulled once: the direct dependency tracks `main` over
  `https://`, with a `[patch."https://github.com/genmeta/h3x.git"]`
  redirect to `ssh://` at a fixed revision. This unifies the direct
  dependency with transitive `h3x` uses from `gmdns` and
  `genmeta-ssh-core`, so exactly one copy is compiled.
- `h3x` is the only git dependency over `https://`; everything else
  uses `ssh://`.

### Components

- `genmeta` v0.5.0
- `genmeta-common` v0.2.0
- `genmeta-curl` v0.4.0
- `genmeta-discover` v0.2.0
- `genmeta-doctor` v0.2.0
- `genmeta-nat` v0.2.0
- `genmeta-nslookup` v0.2.0
- `genmeta-ssh` v0.5.0 (formerly `genmeta-ssh3`)
- `genmeta-identity` v0.1.0 (new)
- `genmeta-access` v0.1.0 (new)
- `genmeta-proxy` v0.1.0 (new)

### Policy

- Starting with v0.5.0, this CHANGELOG is written in English and
  follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).


## [0.4.2] - 2025-11-3

### Changed
- 更新traversal依赖

## [0.4.1] - 2025-9-30

### Changed
- 使用genmeta-buildx构建系统自动打包
- genmeta-ssh3和genmeta-curl支持connect timeout参数
- genmeta-ssh3解析命令行-o选项，优先级高于配置文件
- genmeta-ssh3协议更新（客户端传递环境变量，重命名）
- ssh3相关代码移动到单独仓库
- 其他诸多琐碎问题...

### Components
- genmeta v0.4.1
- genmeta-ssh3 v0.4.1
- genmeta-curl v0.3.1

## [0.4.0] - 2025-9-23

### Changed
- 新增genmeta-doctor，genmeta-nat 移入其中作为net子命令
- 新增ssh-config crate用于处理openssh和genmeta配置文件（ssh config语法）
- genmeta-ssh3h和curl支持--id参数携带身份，解析profile身份配置文件，发起带有client name参数和tls证书的quic连接
- 重构了错误处理，使用snafu::report宏自动打印错误栈
- 修复tracing初始化方式和默认日志级别

### Components
- genmeta v0.4.0 ?
- genmeta-ssh3 v0.4.0 ?
- genmeta-curl v0.2.0 ?
- genmeta-doctor v0.1.0
- ssh-config v0.1.0

## [0.3.2] - 2025-7-30

### Changed
- ssh3支持了windows平台

### Components
- genmeta v0.3.2
- genmeta-ssh3 v0.3.1

## [0.3.1] - 2025-7-30

### Changed
- 依赖：更新gm-quic-traversal，适配windows

### Components
- genmeta v0.3.1

## [0.3.0] - 2025-07-29

### Changed
- 依赖：适配gm-quic-traversal v0.3
- 新增：nat探测工具
- 重构：将tracing_subscriber初始化交给子模块
- 重构：结构化ssh3和ssh3-proto的错误
- 重构：优化ssh3的命令行参数解析
- 重构：修复ssh3-proto的一些typo

### Components
- genmeta v0.3.0
- genmeta-ssh3 v0.3.0
- genmeta-curl v0.1.6
- genmeta-nslookup v0.1.3
- genmeta-discover v0.1.2
- genmeta-nat v0.1.0
- ssh3-proto v0.2.0

## [0.2.8] - 2025-06-26

### Changed
- 重构：将 genmeta-request 重命名为 genmeta-curl，更好地反映工具的用途
- genmeta-nslookup: 优化输出格式，提升可读性
- genmeta-discover: 优化输出格式，提升可读性

### Fixed
- genmeta-nslookup: DNS 结果去重，避免重复显示
- genmeta-discover: DNS 结果去重，避免重复显示

### Components
- genmeta v0.2.8
- genmeta-ssh3 v0.2.7
- genmeta-curl v0.1.4 (formerly genmeta-request)
- genmeta-nslookup v0.1.2
- genmeta-discover v0.1.1

## [0.2.7] - 2025-06-11

### Added
- ssh3, request, nslookup 支持使用~省略.genmeta.net

### Changed
- 更新依赖，提升打洞能力

### Components
- genmeta v0.2.7
- genmeta-ssh3 v0.2.7  
- genmeta-request v0.1.4
- genmeta-nslookup v0.1.1

## [0.2.6] - 2025-06-04

### Added
- 新工具：genmeta-nslookup，支持DNS查询
- 新工具：genmeta-discover，支持发现局域网中的设备（mdns）
- genmeta-ssh3 和 genmeta-request 支持 http dns 和 mdns 解析

### Components
- genmeta v0.2.6
- genmeta-ssh3 v0.2.6
- genmeta-request v0.1.3
- genmeta-nslookup v0.1.0
- genmeta-discover v0.1.0

## [0.2.5] - 2025-05-30

### Added
- request 发送请求时设置 http 版本为 h3
- request 发送请求时设置 Host, User-Agent, Accept 头
- ssh 支持 -l（登录用户名）选项，更好支持 rsync

### Fixed
- ssh 修复进程退出时没有恢复终端

### Components
- genmeta v0.2.5
- genmeta-ssh3 v0.2.5
- genmeta-request v0.1.2

## [0.2.4] - 2025-05-26

### Added
- 提取 gateway 和 gmutils 关于 ssh 协议的共通代码
- 支持本地转发和远程转发，整理动态转发
- 发送心跳保活包保持连接活跃
- session 结束时结束程序
- server 返回进程退出的状态码

### Components
- genmeta v0.2.4
- genmeta-ssh3 v0.2.4
- ssh3-proto v0.1.0

## [0.2.3] - 2025-05-21

### Changed
- 自己实现配置解析而不是使用 ssh_config（修复了难以交叉编译的问题）
- 跟进 gm-quic-traversal 更新

### Components
- genmeta v0.2.3
- genmeta-ssh3 v0.2.3

## [0.2.2] - 2025-05-19

### Added
- 支持加载系统 ssh 配置文件
- 将 fake-ssh.sh（genmeta-ssh3.sh）打包进 deb

### Fixed
- 修复 mux 不正确退出，收包完全惰性的问题

### Components
- genmeta v0.2.2
- genmeta-ssh3 v0.2.2

## [0.2.1] - 2025-05-19

### Added
- 加上了这个 changelog

### Changed
- 优化 mux 的行为，更贴近标准的 ssh，只有多路复用的所有Channel结束ssh才结束
- 优化了日志打印
- 让 ssh 不处理 heredoc

### Components
- genmeta v0.2.1
- genmeta-ssh3 v0.2.1

## [0.2.0] - 2025-05-17

### Changed
- 完全重写 ssh

### Components
- genmeta v0.2
