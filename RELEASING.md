# gmutils 0.9.6 发布清单

本轮随套件分发 Jade 0.1.6。发布前核对 Registry 0.1.9 的部署结果及 Pishoo 0.9.6 读写兼容性。使用 [HTTP 开发指南](jade/NETWORK.zh-CN.md)验证空列表与显式目标。

## 1. 冻结输入

- [ ] 从 [genmeta 清单](genmeta/Cargo.toml) 核对套件版本 `0.9.6`，从 [Jade 清单](jade/Cargo.toml) 核对二进制版本 `0.1.6`。上一正式套件为 `v0.9.5`。核对远端标签、发行记录和各渠道版本占用。
- [ ] 核对 Pishoo、独立工具和 Registry 使用同一份已发布的 `jade-waz 0.1.0`，核对锁文件的来源和校验和。
- [ ] 确认正式分支包含已验收的读取器。检查制品中没有测试私钥或测试根证书。用干净检出和锁文件构建，记录最终提交。读取器修订不等于整个套件的最终发布提交。
- [ ] 核对[分发配置](xtask/release.toml)。正式 CI 注入生产根证书内容 `DHTTP_ROOT_CA_PEM`、`DHTTP_BOOTSTRAP_URL`、`DHTTP_NAME_SERVICE`、`DHTTP_MDNS_SERVICE_DOMAIN` 和 `DHTTP_CA_SERVICE`。禁止混入测试根、测试商店覆盖或测试专用产物。凭据只核对配置状态，不写入记录。

## 2. 校验代码和制品

- [ ] 按 [Rust CI](.github/workflows/rust.yml) 核对 Linux、macOS、Windows 的稳定版构建和测试，以及 Rust 1.94.0 最低版本构建。另核对 Jade 模板、Wasm 目标和隔离的 HTTP/3 发布回执恢复测试。
- [ ] 在仓库根目录完成下列本地检查。测试根只用于 Jade 签名测试。打包和构建不上传制品。

```sh
cargo fmt --all -- --check
cargo test --workspace --exclude jade --locked --all-features --all-targets -- --test-threads=1
jade/tests/scripts/code-signing.sh --all-features --all-targets -- --test-threads=1
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo fmt --manifest-path xtask/Cargo.toml -- --check
cargo test --manifest-path xtask/Cargo.toml --locked
cargo clippy --manifest-path xtask/Cargo.toml --locked --all-targets -- -D warnings
cargo package --workspace --exclude jade --locked
cargo build --release --locked -p genmeta -p jade --bins
```

- [ ] 单独运行默认跳过的历史签名测试。将 `PISHOO_RELEASE_ARTIFACTS` 指向保留原始文件的归档根目录，按[样本清单](jade-waz/tests/network.json)核对两份 Workspace 和两份 Profile。执行 `cargo test --locked -p jade-waz --test network published_network_archives -- --ignored --exact`，确认原始签名和旧寻址有效，修改 v2 声明后原签名失效。
- [ ] 在隔离身份上验证 `genmeta install workspace`、`genmeta update workspace`、按版本卸载及 `install --info`。0.9.4 走原协议，0.9.5 按认证的宿主版本发现更新，提交时核实原默认版。首次安装核对作者，更新沿用登记作者。业务拒绝时保留原错误，超时先查已安装状态。
- [ ] 验证普通包的 `jade build`、`jade deploy`、`jade undeploy`。复核签名覆盖和旧归档原字节，区分 WAZ v1 精确依赖与 v2 兼容范围。用[格式说明](jade/FORMAT.md#network-declaration)核对空列表、裸域名、HTTP、IP 和端口的展示与解析，确认单包和批次接受合法声明，拒绝不兼容的宿主范围及篡改的签名。

## 3. 核对版本与发布顺序

同一个注释标签 `v0.9.6` 会触发[二进制分发](.github/workflows/release.yml)和 [crates.io 发布](.github/workflows/publish-crates.yml)两条独立流程。**推送标签就是发布动作。** 先完成无标签的演练。人工触发 crate 流程时填写已有标签也会执行发布。

| 顺序 | crate | 本轮版本 |
|---|---|---|
| 1 | jade-waz | 0.1.0 |
| 2 | genmeta-identity | 0.5.4 |
| 3 | genmeta-access | 0.5.3 |
| 4 | genmeta-curl | 0.8.3 |
| 5 | genmeta-discover | 0.5.3 |
| 6 | genmeta-nat | 0.6.2 |
| 7 | genmeta-doctor | 0.5.2 |
| 8 | genmeta-nslookup | 0.6.3 |
| 9 | genmeta-proxy | 0.5.2 |
| 10 | genmeta | 0.9.6 |

- [ ] 按工作流逐项核对实际版本和索引状态。首次发布的 crate 需配置 `CARGO_REGISTRY_TOKEN`，已有 crate 的新版本使用 OIDC。工作流会跳过已存在版本，跳过项仍要核实来源与内容。Jade 0.1.6 作为二进制分发，未列入以上十项。
- [ ] 获得发布授权后，核对注释标签与冻结提交一致，再执行发布。分别保存两条流程的结果。GitHub Release 完成不能证明 crates.io 流程成功。

## 4. 验证渠道

| 渠道 | 实际目标 | 包含程序 | 验收 |
|---|---|---|---|
| DEB / APT | x86_64、aarch64、armv7、i686 | genmeta、jade | 核对签名与索引、安装、升级、两个版本号 |
| RPM | x86_64、aarch64、i686 | genmeta | 核对仓库、包内容和升级后的命令 |
| Homebrew | Apple Silicon、Intel | genmeta、jade | 核对 tap PR 合入、下载摘要、安装与升级 |

- [ ] 对照[验包脚本](genmeta/tests/scripts/verify-package.sh)和各渠道 publish report，从真实分发入口下载复核，确认 `genmeta --version` 与适用渠道的 `jade --version`。Windows 有 CI，当前发行工作流没有 Scoop 发布任务。
- [ ] 记录标签、提交、每个架构的 SHA-256、crate 索引版本、各渠道可见性及测试结果。任一渠道失败先核实已发布内容，禁止用不同字节覆盖原版本。

## 5. 回退

需暂停新声明时，先停止分发并关闭商店新增声明写入。保持现有签名包、回执和兼容读取能力，避免对同一版本重新上传不同字节。
