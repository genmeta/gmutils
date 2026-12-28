# Jade

[中文教程 · 用 Jade 开发能发 HTTP 请求的应用](NETWORK.zh-CN.md)

Jade 0.1.6 supports outbound HTTP and HTTPS declarations in builds, development
deployments and signed releases. The API and fullstack templates start with
`domains = []`. Edit the existing `[network]` table to allow only the destinations
your backend uses. See [project configuration](REFERENCE.md#outbound-http-and-https).

WAZ v2 dependencies and the optional host requirement use [Cargo version requirements](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#version-requirement-syntax).
A bare `1.2.3` has the same meaning as `^1.2.3`. Use `=1.2.3` for an exact pin.
Commas require all comparisons to hold. Jade preserves the original requirement
text in the signed manifest. Package versions remain concrete stable releases.
Local Jade declarations may set `path`, which is omitted from the release. The store resolves each
package name to its unique author. A name stays reserved after withdrawal.
Cross-author name claims return `409 package_name_conflict`; every repeated
version upload, including identical bytes, returns `409 package_version_conflict`.
Historical signed dependencies with authors remain readable without rewriting packages.

## Deploy to a running Pishoo identity

Start Pishoo with the target identity listening. The default template needs
Node.js, npm and Rust. With your ordinary development credentials installed,
create and deploy a project.

```sh
jade create hello
cd hello
rustup target add wasm32-wasip2
jade deploy
```

Open `/app/hello/` on the target identity. Edit the source and repeat
`jade deploy` to update the installed application. Jade creates an unsigned
WAZ under `build/`. You can deploy without a developer subscription.

To deploy to another identity, its owner first adds the developer as a contact
and grants deployment permission. For example, on the machine hosting
`dev.alex.chen`, grant Bob access with

```sh
genmeta access --id dev.alex.chen /std/sys/deploy allow bob.lee.dhttp.net --method POST
# Optional permission to remove development releases
genmeta access --id dev.alex.chen /std/sys/deploy allow bob.lee.dhttp.net --method DELETE
```

Bob can then run the following command on his machine with just his ordinary
DHTTP credentials.

```sh
jade deploy dev.alex.chen --id bob.lee
```

Jade builds local `path` dependencies recursively and sends them with the
project. Pishoo reuses compatible installed packages and fetches missing
published dependencies from the store. The project itself stays private.
The installation persists after Jade exits and Pishoo restarts. Only grant
this permission to people you trust to run code against the target's data.
See [deployment options](REFERENCE.md#deploy-a-development-build) for identity
defaults and how to send a previously built WAZ.

A development build can coexist with store releases by the same author.
Choose a different numeric version from all installed store releases.
Only one development build per package is retained. It becomes active even
when its version is lower. Repeated deployments replace only the development
build. All Libs sharing a volume must meet each other's database compatibility
requirements. Removal restores the saved store default and keeps shared data.

## Remove a development release

Run `jade undeploy` in the same project directory. For the example above, Bob
uses `jade undeploy dev.alex.chen --id bob.lee`. Workspace groups both methods
under **Application deployment**. POST allows installation and replacement.
DELETE allows removal. Owners can grant either method separately.
The host checks the exact author, name and version, keeps data and
dependencies, and refuses to remove a signed release or break a dependency.
Pass `--path` with the original unsigned WAZ if the manifest has changed.

## Project author and caller

Build selects the author using the following rules. Both `deploy` and
`undeploy` accept `--id` to select the caller independently.

| Configuration | Author and default local target |
| --- | --- |
| `package.author` is set | That exact name |
| No author; DHTTP default is a main name | Its `dev` child |
| No author; default is already a development child | The default itself |
| No author or default | `E_IDENTITY_REQUIRED`; configure one |

For example, default `dev.wang` selects `dev.dev.wang`. A configured author is
never rewritten by adding or removing `dev.`. Short and full names are equivalent.
To fix the author, add this to the existing `[package]` table:

```toml
author = "dev.alex.chen"
```

`jade create` accepts no identity, writes no author and reads no credentials.
Without an author, builds use your configured default development identity.
Build writes the chosen author into the WAZ without writing it back to `jade.toml`.
A visitor can use a different client identity to test the application.

Publish uses the existing WAZ's author, even if your default has since changed.
Project publication checks a configured author, name and version against that WAZ.
An explicit `jade publish FILE.waz` uses only that file and does not read a project.

Human output shows the actual author, for example `dev.genmeta.tech~/workspace`.
Only the historical `std.dhttp.net` author is abbreviated as `std/workspace`.

Build needs no identity credentials. Local hosting needs ordinary identity
credentials; publication requires `codeSigning`, which `publish` helps prepare.
Both use the certificate and key in the selected identity's normal `ssl/` directory.
`genmeta identity apply DEV_NAME` requests a new sequence: active developer
entitlement for that bound name selects a developer certificate; otherwise it
selects ordinary TLS credentials. `renew` keeps the installed sequence and purpose.

## Publish and install

Build and review the package before publishing:

```sh
jade build
# Review build/hello-0.1.0.waz.
jade publish
```

Build creates an unsigned package and requires no developer certificate or
subscription. Publish reads
the existing build, prepares developer credentials when needed, signs that fixed
content, saves the signed WAZ and uploads it without rebuilding sources.
An already signed package is verified and uploaded unchanged. After source
changes and local testing, run build again before publishing those changes.

First-time publication may require confirming the developer subscription and
completing checkout. As with `genmeta identity apply`, Jade shows the
public checkout link and QR code returned by the server; this payment page does
not require another login. Jade waits for confirmed payment with a progress
indicator. The invoice's API URL is used only for status queries.
The wait follows both the payment link and invoice deadlines, up to 15 minutes.
Initial application keeps its key and CSR only in memory; a new invocation creates
a fresh request. It creates no `code-signing/` directory or pending apply file. Without a built package, publication
asks you to build and review one first. JSON and noninteractive runs report the required next step
without starting setup. With no package, interactive setup uses the configured
author or default development identity, then asks you to build, review and publish.
With a package, setup prepares credentials for its recorded author.

Interactive publication shows progress during email verification, developer setup
and upload, followed by a compact publication result. Use `--verb` for detailed
package metadata and SHA256 digests, or `--json` for the complete machine result.

When publication needs a certificate, `jade publish` prompts you to apply for
one and guides the account and subscription checks. Renew an installed developer
identity with `genmeta identity renew dev.alex.chen` before expiry.

To install the published application on your base identity's Pishoo service:

```sh
genmeta install dev.alex.chen/hello --id alex.chen
genmeta curl --id alex.chen https://alex.chen~/hello/whoami
# {"name":"alex.chen.dhttp.net"}
```

Apps use `/app/hello/`; ordinary APIs use `/hello/...`.

## Project options

```sh
jade create website --template static
jade create frontend --template web
jade create service --template api
jade create hello --template fullstack  # Default
```

`jade.toml` contains package metadata and optional runtime dependency requirements.
Jade discovers frontend and Rust source directories automatically. Build output
and Cargo's cache go under `build/`. English man-style manuals in `docs/` are included
recursively, respecting project ignore rules. Configure external README and CHANGELOG
URLs under `[docs]` in `jade.toml`. `--json` produces machine-readable output.

See [the reference](REFERENCE.md) for configuration, local dependencies, credentials,
publication checks and validation commands, or [the WAZ format](FORMAT.md).
