<p align="center">
  <img src="https://media.dhttp.net/img/gmutils/gmutils.svg" width="900" alt="GMUTILS command-line tool family: identity, access, curl, nslookup, doctor, proxy, and discover">
</p>
<p align="center">
  <a href="https://github.com/genmeta/gmutils/releases"><img src="https://img.shields.io/badge/version-0.9.6-1f6feb?style=flat-square" alt="Version 0.9.6"></a>
  <a href="https://doc.rust-lang.org/edition-guide/rust-2024/"><img src="https://img.shields.io/badge/Rust-2024-dea584?style=flat-square&amp;logo=rust&amp;logoColor=black" alt="Rust 2024 edition"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-00a51a?style=flat-square&amp;logo=apache&amp;logoColor=white" alt="Apache-2.0 license"></a>
  <a href="#install"><img src="https://img.shields.io/badge/Cargo-supported-dea584?style=flat-square&amp;logo=rust&amp;logoColor=black" alt="Cargo package supported"></a>
  <a href="https://github.com/genmeta/homebrew-stable"><img src="https://img.shields.io/badge/Homebrew-supported-fbb040?style=flat-square&amp;logo=homebrew&amp;logoColor=black" alt="Homebrew package supported"></a>
  <a href="https://github.com/genmeta/gmutils/releases"><img src="https://img.shields.io/badge/DEB-supported-a81d33?style=flat-square&amp;logo=debian&amp;logoColor=white" alt="DEB package supported"></a>
  <a href="https://github.com/genmeta/gmutils/releases"><img src="https://img.shields.io/badge/RPM-supported-ee0000?style=flat-square&amp;logo=redhat&amp;logoColor=white" alt="RPM package supported"></a>
</p>


gmutils is the Genmeta command-line tool family for DHttp networking. It gives an endpoint the tools it needs to create and use a Unified Identity, publish or reach services, control access, diagnose connectivity, and manage DHttp-based remote sessions.

The `genmeta` launcher exposes the suite behind a consistent command surface: `genmeta <tool> [options]`. Most utilities are also published as individual crates for users who only need one command. [Jade](jade/README.md) is a separate project and executable for creating, running, building and publishing packages.

## Utils

Available commands:

| Command | Purpose |
| ------- | ------- |
| `genmeta identity` | Create, apply, inspect, and renew Unified Identities and certificates. |
| `genmeta access` | Manage DHttp API access-control rules. |
| `genmeta curl` | Send DHttp requests with a curl-like interface. |
| `genmeta listen` | Query or change internal/external/all listening; off stops an identity. |
| `genmeta mount` / `genmeta unmount` | List, configure or remove HTTP mounts on a running identity. |
| `genmeta proxy` | Forward HTTP requests and HTTP/1.1 WebSocket upgrades to DHttp endpoints. |
| `genmeta nslookup` | Resolve DDns names and discover reachable DHttp addresses. |
| `genmeta discover` | Discover nearby DHttp endpoints over mDNS. |
| `genmeta doctor` | Diagnose NAT and network connectivity. |
| `jade create/build/deploy/undeploy/publish` | Create projects, build WAZs, deploy or remove development releases, and publish signed packages. |
| `genmeta install/update/uninstall` | Manage installed packages; query with `install --list` or `install --info`. |

See [Pishoo command validation](docs/pishoo-validation.md) for the running-host acceptance matrix and release follow-up checks.

See the [中文命令使用指南](docs/commands.zh-CN.md) for the current command reference, options, examples, and common workflows. The [DHttp utilities documentation](https://docs.dhttp.net/en/docs/core-components/utils) is also available online.

## Install

Use the official package repository for a system installation. Both methods install the `gmutils` package, which provides the `genmeta` command.

Installing or upgrading gmutils does not install Workspace. After a successful
interactive `genmeta identity apply` with the server enabled, you are asked whether
to install Workspace for that name; press Enter to accept or answer `n` to skip.
Installation uses the newly applied identity and waits up to 30 seconds for
Pishoo to serve it. Running Pishoo discovers enabled identities automatically;
no reload or Homebrew/systemd service registration is required. Skipping
or an installation failure leaves the identity installed and prints the manual
command, `genmeta install workspace --id NAME`. Non-interactive applications skip
Workspace installation; there is no background retry.

### Linux (Debian/Ubuntu)

Use the following official DHttp APT repository setup:

```bash
# Add the package-signing key.
wget -qO- https://download.dhttp.net/ppa/key/public.key \
  | gpg --dearmor \
  | sudo tee /etc/apt/keyrings/genmeta.gpg > /dev/null

# Add the stable package channel.
sudo tee /etc/apt/sources.list.d/genmeta.list > /dev/null <<'EOF'
deb [signed-by=/etc/apt/keyrings/genmeta.gpg] https://download.dhttp.net/ppa/genmeta stable main
EOF

sudo apt update
sudo apt install gmutils
```

Install `pishoo` as well when this machine will expose local services through DHttp: `sudo apt install pishoo gmutils`. Refer to the [Linux guide](https://docs.dhttp.net/en/docs/getting-started/linux) for group, service, and gateway configuration.

### macOS

```bash
brew tap genmeta/stable https://github.com/genmeta/homebrew-stable
brew trust genmeta/stable
brew update
brew install gmutils
```

For a DHttp gateway, install `pishoo` alongside gmutils: `brew install pishoo gmutils`. The [macOS guide](https://docs.dhttp.net/en/docs/getting-started/macos) covers service management and configuration locations.

### Build from source

With a current Rust toolchain, build and install the launcher from this checkout:

```bash
cargo install --path genmeta --locked
```

Source installations use the same Workspace prompt during `genmeta identity apply`.
For an existing identity, start Pishoo and run `genmeta install workspace --id NAME`.

## Quick start

Create or apply an identity through the interactive flow, then inspect the available commands:

```bash
genmeta identity apply
genmeta --help
```

Identities are stored under the current user's `~/.dhttp` directory by default. Most client commands use the default identity automatically; pass `--id` to select another identity when a command supports it.

For `nslookup`, only an explicit trailing `~` expands to `.dhttp.net`:

```bash
genmeta nslookup 'alice.smith~' h3
genmeta nslookup example.com system
```

Ordinary query names retain their namespace. The CLI normalizes DNS labels and expands identities ending in `~`.

### Install a published package

```bash
genmeta install workspace
genmeta install dev.dhttp.net/workspace --version 0.2.0 --id alice.smith
genmeta install std.dhttp.net/message
```

Installation defaults to the latest host-compatible published version and the configured
default identity. It installs missing packages and changes versions using the
registered author. Pishoo checks same-version requests and can repair failed
packages or dependencies. Use `--version` to select an exact published version,
including an older version. `update` remains available
for packages that are already installed and preserves their registered author.
Bare installation names preserve the installed author. For a first installation,
the CLI searches all authors for an exact package-name match: one matching author
is selected automatically; multiple matching authors are listed and require
`AUTHOR/NAME`. Explicit package IDs select only that author, with no fallback.
Explicit `std.dhttp.net` package IDs remain supported for existing releases. Author names may omit `.dhttp.net`, so
`alice.smith/message` means `alice.smith.dhttp.net/message`. Update, uninstall and info resolve
bare names against the installed catalog and preserve the registered publisher.
The selected identity's Pishoo service must already be running and enabled.
Local credentials use the current account’s identity home. Installation accepts only published store releases; local package files, URLs and anonymous installation are not supported.

On Pishoo 0.9.5 and later, the CLI includes the authenticated host version in
catalog and latest-release requests. Pishoo resolves missing dependencies during
installation. For `genmeta update`, the host selects an independent upgrade
against installed versions. The CLI submits the observed default with the target
version. An explicit update version must be newer. A stale or rejected update
stops without retrying the ordinary installation API.
Earlier hosts keep their original installation protocol.
Successful output is JSON on stdout; progress and diagnostics go to stderr.
Package output abbreviates identities as `alice.smith~` and package IDs as
`alice.smith~/workspace`; the legacy `std.dhttp.net` publisher appears as `std/workspace`.
Packages containing static pages include `entry_url` in the result, mounted at
`https://IDENTITY/app/NAME/`.
Resolution has a 120-second deadline; installation waits up to 15 minutes.
An interruption or timeout reports an unknown outcome and never retries the
write automatically. On Pishoo 0.9.5 and later, a
failed installation leaves previously committed dependencies in place. New
dependencies and their parent are registered in one transaction.
Installation does not grant access permissions.

The store must support the current WAZ ZIP package and manifest metadata protocol. Older App
responses containing OpenAPI are rejected with a compatibility diagnostic.

## CLI help and identity listening

Use `genmeta --help`, `genmeta identity --help`, and `genmeta doctor --help`
for command groups. `--version` and `-V` are available for the launcher and
these groups; the `version` subcommand is also supported.

`genmeta listen --id NAME [internal|external|all|off]` queries or changes local listening. Omitting the mode reads existing configuration; explicit modes create missing configuration. `listen off` deletes the listen KV and leaves the identity stopped across restarts, preserving mounts. Stopping requires y/n confirmation; scripts use `--yes`. `genmeta mount [--id NAME] [PATH URL]` lists mounts or adds/updates one mount through `GET /std/sys/mount/list` and `PUT /std/sys/mount`. `genmeta unmount [--id NAME] PATH URL [--yes]` uses `DELETE /std/sys/mount?location=PATH&proxy_pass=URL`, checking both values before deletion.

A running Pishoo process automatically discovers and applies saved changes.
Interactive identity application creates missing listening configuration only
when the user accepts server activation. Declining, or noninteractive application,
creates no server configuration. Existing configuration is preserved. The current
configuration path is `.volume/sys/setting/database`; credentials alone do not
enable hosting. Install an App or mount a local service to serve content.
See [Identity to Workspace and contacts](docs/identity-workspace-contacts.md)
for the complete command sequence, readiness checks, and contact approval flow.

Commands suppress runtime logs by default, including background NAT messages.
Pass `--verb` to enable debug logs, for example `genmeta --verb nslookup alice.smith~`.
The flag also works on standalone tools. `RUST_LOG` alone does not enable logs.
Command results, progress and errors remain visible; curl's `--verbose`
request/response output is independent of debug logging.

## Build and publish a package

[中文教程 · 用 Jade 创建、部署和发布可访问 HTTP 服务的应用](jade/NETWORK.zh-CN.md)

`jade build PATH` reads `jade.toml`, runs native frontend or Rust API builds when
needed, and writes an unsigned package locally. Static resources and prebuilt
Components use the same command. A running Pishoo service is not required.
The default output is `build/NAME-VERSION.waz`. Build and deploy use `package.author`,
otherwise the default identity's development child; if neither is configured,
Jade asks you to configure an identity. Short and full author names are equivalent,
and configured names never gain or lose `dev.`. Build records the author in the
WAZ without updating `jade.toml`; publish uses that recorded author.
See [Jade](jade/README.md) for configuration, templates and JSON output.

## Access policies

`genmeta access` calls the selected identity's authenticated DHTTP management
API. `--id` selects both the local client credentials and the identity hosting
the API; otherwise the default identity is used. `--global` selects the home
scope for loading credentials. Pishoo must be running for that identity.

```bash
genmeta access --id alice.smith /api allow '*?' --method GET
genmeta access /api review '**' --method POST
genmeta access /api deny '?'
genmeta access /api list
genmeta access list --wide
genmeta access /api remove '*?' --method GET
genmeta access /api remove --all --method GET
genmeta access remove /api
```

The CLI reads rules from `GET /std/acl/rule/list` and filters for exact prefixes
locally. Use `list --grantee GRANTEE` for `GET /std/acl/rule/{grantee}`. Rule
writes and deletes use `PUT` and `DELETE /std/acl/rule/{grantee}/{method}/{resource...}`.
The CLI percent-encodes each segment and omits the resource for the root rule.
`genmeta access permission list` reads the host permission catalog.
`genmeta access review` provides `list`, `get ID`, `decide ID allow|deny`
and `remove ID`. Add `--remember` to a decision to save it as a rule.
For App visibility, set GET on `/app/NAME` for `*?`; the host applies that root
policy to App GET/HEAD resources and deep links.
The CLI never opens or migrates the access database. Pishoo/daccess owns
persistence, authorization and the live policy cache. HTTP errors and pending
approval responses are reported without treating the operation as completed.

Paths are literal API prefixes. Each `(API, method, grantee)` has one policy;
setting it again updates the effect. Writes and explicit grantee removal
default to method `*`; lists, `clear`, `remove --all` and global path removal
include all methods unless `--method` is supplied. Grantees are registered
contact names, `**` (named), `?` (anonymous), or `*?` (all).
Only a trailing `~` expands contact/issuer names to `.dhttp.net`; ordinary names
keep their namespace. A named contact must already exist in daccess, except
for the profile owner. API prefixes must begin with `/` and contain no query,
wildcard or fragment.
Removal uses grantees rather than database row IDs. Bulk removal lists current
rules and deletes them individually through the API; it is not an atomic batch.
Successful writes print a confirmation after the server responds. `list --wide`
and path-specific `list` print tab-separated `PATH`, `METHOD`, `EFFECT`, and
`GRANTEE` columns with a header; `list` prints just the API prefixes.

Access management uses only mDNS resolution and direct local network endpoints.
DHTTP owns interface watching and exposes active IPv4 and IPv6 bindings.
The CLI selects and registers resolver sources through `qdns::NameService`, and passes binding snapshots to dyns to synchronize mDNS instances.
Connection candidates are handled by the current DHTTP/QUIC runtime.
It can operate without Internet access while the service remains locally
reachable and its certificates and cached OCSP staples are valid. The DHTTP
runtime starts background STUN probes, but initialization does not
wait for them. Missing or stale client OCSP staples require an online refresh;
unrestricted offline operation is therefore not guaranteed. Each management
request has a 30-second timeout, configurable with `--timeout`.

## Release dependencies and development builds

The 0.9.6 suite includes genmeta 0.9.6 and Jade 0.1.6. DEB and Homebrew
ship both tools. RPM ships genmeta. `Cargo.lock` records the resolved versions. Publication order and lockfile preparation are
listed in [RELEASING.md](RELEASING.md). Run Cargo outside directories containing
ancestor path patches when preparing the release lockfile.

CLI settings, identity profiles and recoverable certificate installation are
managed by `genmeta-identity`. Online OCSP preparation is enabled explicitly when
loading an endpoint; ordinary DHTTP identity loading remains local-only.
Each CLI uses DHTTP endpoints directly and selects its dyns resolver sources.

The process-wide runtime manages all network interfaces. Curl, proxy and
nslookup accept the default `--interface '*'`; other outbound interface
patterns are rejected until the runtime exposes interface selection. NAT and
mDNS discovery accept interface names or local IPs as report/discovery filters.
Missing or stale local OCSP staples are fetched, validated and cached when an
identity is used. The proxy also renews its loaded identity's staple in the
background, halfway through its remaining validity and at least once per day.
Failed renewals retry after one minute; successful renewals update subsequent
requests, including requests on existing HTTP keep-alive connections.

## WebSocket forwarding

Run `genmeta proxy --listen 127.0.0.1:16080` and send an HTTP/1.1 WebSocket
upgrade with an absolute request target such as
`GET http://alice.smith.dhttp.net/chat?room=1 HTTP/1.1`. The proxy uses the
same identity and name resolution as ordinary HTTP requests. The DHttp service
must accept HTTP/3 extended CONNECT with `:protocol = websocket`.

The proxy returns `101 Switching Protocols` after the upstream accepts the
handshake, then relays WebSocket frames in both directions. For a public
`wss://` endpoint, terminate TLS at the gateway and pass the decrypted upgrade
with the absolute DHttp target to the proxy. Direct HTTP CONNECT requests to
DHttp names still return 502.

The handshake has a 30-second deadline. When one direction closes normally,
the proxy gives the other up to 5 seconds to finish, including a WebSocket
Close reply. This deadline does not apply while both directions remain open.

To exercise the full handshake, rejection, Ping/Pong, large binary frames
and independent stream closure over loopback, use
OpenSSL 3 and allow local TCP and UDP sockets. The test generates temporary
credentials and runs with its own DNS resolver.

```sh
cargo test --locked -p genmeta --test proxy_websocket -- --ignored
```

## Package management

Project creation, builds and publication use the independent [Jade project](jade/README.md)
and its `jade` executable. Use `jade deploy` to install a persistent development
build or `jade undeploy` to remove that release and retain data and dependencies.
Both accept `TARGET --id CALLER` for a remote identity that granted deployment
access. Only the caller needs local credentials. `jade publish` guides developer
certificate application when needed; `genmeta identity renew NAME` renews an installed developer identity. The gmutils Debian and Homebrew packages install both `genmeta`
and `jade`. For a source installation, use `cargo install --path jade --locked`
from this checkout. Installation, updates, queries and removal use `genmeta`.

The development workflow uses `jade.toml` and existing native build tools.

```sh
# Static starter; build needs no identity credentials.
jade create ./hello --template static
jade build ./hello
jade publish ./hello/build/hello-0.1.0.waz

# Rust API starter; Jade invokes Cargo, with no developer-written build script.
jade create ./service --template api
rustup target add wasm32-wasip2
jade build ./service
jade publish ./service/build/service-0.1.0.waz

# Default fullstack starter; the Vite frontend calls the generated Rust /hello API.
jade create ./application
rustup target add wasm32-wasip2
jade build ./application
jade publish ./application/build/application-0.1.0.waz

genmeta install dev.genmeta.tech.dhttp.net/workspace --id alice.smith
genmeta update workspace --id alice.smith
genmeta install --list --id alice.smith
genmeta install --list --verbose --id alice.smith
genmeta install --info message --id alice.smith
genmeta uninstall std/demo/message --version 0.3.17 --id alice.smith
genmeta uninstall alice.smith.dhttp.net/message --id alice.smith
```

Package identity is `author/name`. Each release keeps its App and Lib together. A `.waz` is a standard WAZ v2 ZIP and may contain a backend, static pages, or both, with one version and signature. Markdown manuals travel with the release and README and CHANGELOG links are declared in `[docs]`. See the [WAZ format](jade/FORMAT.md). `install --list`, `install --info` and `uninstall` query the selected identity's Pishoo service. Full package IDs must match the installed publisher.

`genmeta install --info NAME` and `genmeta install --list --verbose` show the network
declaration reported by Pishoo. Version 0 retains legacy DHttp addressing.
In version 1 a bare domain allows public HTTPS on port 443. An explicit
HTTP or HTTPS origin binds the scheme, host and TCP port and can name a
private or loopback IP. See the [network declaration](jade/FORMAT.md#network-declaration).
An empty list allows no ordinary destinations. Changing the list requires a new build.

`genmeta uninstall NAME --version MAJOR.MINOR.PATCH` removes only the specified release on Pishoo 0.9.5 or later. The CLI stops before deletion on older hosts. Without `--version`, uninstall removes all installed versions of each named package. If a remaining dependency would break, Pishoo rejects the removal. For a cycle, name all packages you intend to remove together. Uninstall retains business data and access rules.

`install --list` prints a compact table with name, author and version. Add
`--verbose` (`-v`) for readable package details, dependencies and APIs;
`install --info NAME` uses the same detail format. The global `--verb` flag
continues to control debug logging independently.

`install` installs missing packages and changes versions using the registered
author. Pishoo checks same-version installs and repairs failed packages or
dependencies when needed. `update` requires an installed package and retains
its publisher. On Pishoo 0.9.5 and later, the host recommends the newest version
that works with the installed dependencies. It checks the observed default again
when committing. With no candidate the CLI returns `updated: false`. Earlier hosts
use their existing store installation protocol.

`jade create PATH` generates a fullstack project by default. `--template` selects
static, web, api or fullstack source files, and `--name` separates the package name
from its folder.
The API and fullstack starters implement GET `/whoami`, returning the verified
visitor’s name. Generated READMEs describe deployment, removal, builds and publication.

`jade build [PATH]` accepts a directory or Jade configuration file. Frontend and
backend sources are discovered automatically; `jade.toml` needs no path sections.
Frontend build
scripts run through npm/pnpm/Bun after installing dependencies, including build
tools; Rust APIs compile through Cargo to WASI Components.
Existing static directories and Components are collected directly. Build checks
content, then atomically writes the unsigned package. `-o FILE --overwrite`
replaces an explicit output. Results are human-readable by default; `--json`
provides canonical IDs and stable diagnostic codes for scripts.

`jade publish FILE` reads the package author, checks developer credentials, signs
an unsigned build and uploads the fixed snapshot without changing the local file.
Already signed packages are verified and uploaded unchanged. It never rebuilds sources.

The new removal command requires the Pishoo detail API's `Package-Id` response
header and sends `Expected-Package-Id` to prevent deleting a replacement publisher
under the same short name. Update Pishoo first if this capability is missing.

## Pishoo management

Pishoo provides the host APIs and `pishoo reload`; management lives in gmutils:

```sh
genmeta listen --id alice.smith all
genmeta listen --id alice.smith off --yes
genmeta listen --id alice.smith internal
genmeta mount --id alice.smith /api 127.0.0.1:8080
genmeta unmount --id alice.smith /api 127.0.0.1:8080 --yes
genmeta install alice.smith/example --version 1.0.0 --id alice.smith
genmeta install --list --id alice.smith
```

Listening configuration is edited locally, including when listening is off.
Proxy changes and package operations call the running host and retain its authorization,
validation, dependency and atomic-install rules. Installation and updates select published store releases and resolve exact dependencies through the host. Local artifacts are used only for build and publish.
`jade build` builds or collects declared artifacts without requiring credentials.
Component checks run during build; signing and signature checks belong to publish.
The host additionally checks runtime compatibility during install/update. No Pishoo CLI or pishoo-pack
executable is needed. Service start/stop/restart/status belong
to systemctl or brew services; gmutils does not wrap them.

Store metadata uses `author`, `author_owner_hash` and `dependencies[].author`; catalog filters and update requests also use `author`. ZIP manifest dependencies also use `author`.

### Pishoo configuration

Identity service activation and `genmeta listen` require the matching Pishoo
executable. gmutils invokes `pishoo configure --profile PATH` locally, including
when HTTP listening is off. Set `PISHOO_BIN` to an absolute executable path to
override PATH lookup. A missing or older host is reported as an error; gmutils
never falls back to creating a database itself.

Pishoo alone initializes the current v3 configuration and package registry under
`.volume/sys/{setting,pkg,access,contact}`. New identities do not create
`sys/app/database` or `sys/lib/database`. Legacy config.db files are ignored and retained. Pishoo archives v1/v2 configuration
at the current path and creates fresh v3 defaults without importing old settings.
`genmeta listen` initializes missing configuration before reading it; enabling uses
the requested listening mode. Service setup errors after identity installation
are reported as warnings and do not turn successful identity installation into a failure.
Identity credentials are preserved. Disabling listening preserves mounts and data.

Cross-repository tests use a built Pishoo from the matching branch (these tests are
ignored by default because the host is a separate repository):

```sh
PISHOO_BIN=/absolute/path/to/pishoo cargo test --locked -p genmeta-identity --lib cli::flow::site::tests -- --ignored
PISHOO_BIN=/absolute/path/to/pishoo cargo test --locked -p genmeta-identity --lib cli::flow::apply::tests -- --ignored
```
