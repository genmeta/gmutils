# gmutils 0.9.5 发布准备

发行包版本取自 genmeta/Cargo.toml，随包分发 Jade 0.1.5 二进制。各工具的独立版本及依赖以 Cargo 清单和锁文件为准。

## 组件与发布顺序

本地演练在仓库根目录执行以下命令。Cargo 会临时解析同一批次中的依赖，并校验拆包后的源码。命令可能读取 crates.io 索引和依赖，不会上传。

```sh
cargo package --workspace --exclude jade --locked --allow-dirty
cargo build --release --locked -p genmeta -p jade --bins
```

交付前使用干净检出，移除 `--allow-dirty`。检查制品中不含测试私钥，确保发布构建没有设置 `DHTTP_ROOT_CA_PEM` 或测试商店覆盖。测试专用 target 目录只用于测试。

先验证共享库 `jade-waz`。将本地生成的 `target/package/jade-waz-0.1.0.crate` 交给 Pishoo 的 `tools/check-waz-release.py` 验证宿主与 Registry。正式发布另行授权后，按 Cargo 依赖顺序先提供共享库，再提供 genmeta-identity 及各工具，最后提供 genmeta。每一步均核对已发布版本和来源。宿主与 Registry 需要用实际索引校验和重新检查锁定构建。

## 当前契约

`jade build` 生成未签名 WAZ。`jade deploy` 使用发送者身份持久部署到指定宿主，`jade undeploy` 撤下部署。开发部署和商店签名发布各自独立。已签名制品以原始字节验证，上传结果不明时先核对原包。详见 [Jade 格式](jade/FORMAT.md)。

首次安装按精确包名寻找唯一作者，歧义时要求显式 AUTHOR/NAME。后续沿用已安装作者。Pishoo 0.9.5 起默认发现按已认证的宿主版本筛选，独立升级按宿主返回的候选和原版本复核。旧宿主沿用其协议。收到业务拒绝后直接返回错误。

## 检查

```sh
cargo fmt --all -- --check
cargo test --workspace --exclude jade --locked --all-features --all-targets -- --test-threads=1
jade/tests/scripts/code-signing.sh --all-features --all-targets -- --test-threads=1
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo fmt --manifest-path xtask/Cargo.toml -- --check
cargo test --manifest-path xtask/Cargo.toml --locked
cargo clippy --manifest-path xtask/Cargo.toml --locked --all-targets -- -D warnings
```

正式放行还要检查目标版本和标签可用性、Linux/macOS/Windows CI、MSRV 及 DEB/RPM/Homebrew/Scoop 的分发范围。合并、推送标签和上传制品均独立于本地演练。
