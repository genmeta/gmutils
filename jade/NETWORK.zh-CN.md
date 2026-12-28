# 用 Jade 开发能发 HTTP 请求的 Pishoo 应用

本例从一个 Rust API 项目开始。调用 `GET /http-demo/fetch` 时，后端向 `https://www.baidu.com/` 发出一次 GET，只返回上游状态码和正文大小。先用空列表观察宿主拒绝，再放行一个域名，最后检查准备发布的 WAZ。

**需要 Jade 0.1.6 或更高版本**。它随 gmutils 0.9.6 的 Homebrew 和 DEB 包分发。按[安装指南](../README.md#install)安装或升级。建议用 Pishoo 0.9.6 或更新的正式版，网络声明的协议下界是 0.9.5。Jade 0.1.5 会拒绝生成这类包。

## 1. 创建项目

安装 Rust，打开终端执行以下命令。全栈应用还需要 Node.js 和 npm。

```sh
jade --version
rustup target add wasm32-wasip2
jade create http-demo --template api
cd http-demo
```

| 模板 | 生成内容 | 自动生成网络声明 |
| --- | --- | --- |
| `api` | Rust 后端，入口在 `wasm/src/lib.rs` | 是 |
| `fullstack`（默认） | Vite 前端和 Rust 后端 | 是 |
| `web`、`static` | 前端或静态页面 | 否 |

`[network]` 管理后端 Lib 通过 WASI HTTP 发出的普通 HTTP/HTTPS 请求。浏览器里的 `fetch` 由浏览器管理。谁能访问你的接口由 Pishoo 的入站访问规则决定。单纯提供接口无需放行外部目标。

## 2. 读懂 jade.toml

在生成的 `jade.toml` 中修改现有表。以下是一份完整示例。把 `dev.alex.chen` 换成自己的开发身份，后续命令也要使用同一名字。

```toml
[package]
name = "http-demo"
version = "0.1.0"
author = "dev.alex.chen"
description = "Report the upstream HTTP status and response size"
license = "Apache-2.0"
pishoo = ">=0.9.5"

[network]
domains = []

[docs]
manual = "docs/manual.md"
```

- `name`、`version`、`description`、`license` 必填。可省略 `author`，Jade 会选择默认主身份的开发子身份。已经是开发子身份时直接使用。只构建无需证书。
- 声明 `[network]` 必须有后端，且 `package.pishoo` 要排除 0.9.5 之前的宿主和预发布比较条件。已有更高下界的项目请保留原要求。
- `domains = []` 禁止普通出站。省略整个 `[network]` 会保留旧版 DHttp 寻址。迁移旧项目时，检查动态 URL 和依赖中的短名。显式模式使用 `~` 访问当前身份，使用 `team.lab~` 或 `team.lab.dhttp.net` 访问对端。
- 项目里的 `[network]` 只填写 `domains`。Jade 在 WAZ 的 `manifest.toml` 中写入 `network.version = 1` 和 `package.pishoo-version`。不要手改签名包。

## 3. 让后端发一次 GET

模板自带 `/whoami`。本例用 Pishoo 0.9.6 的[完整 Rust 示例](https://github.com/genmeta/pishoo/blob/v0.9.6/tests/fixtures/lib-http-demo/wasm/src/lib.rs)替换模板处理器，并使用[对应的 OpenAPI 文件](https://github.com/genmeta/pishoo/blob/v0.9.6/tests/fixtures/lib-http-demo/wasm/openapi.json)。在刚创建的示例目录执行下面两条命令。**第一条会替换示例的 `wasm/src/lib.rs`**，已有项目请手动合并。

```sh
curl -fsSL https://raw.githubusercontent.com/genmeta/pishoo/v0.9.6/tests/fixtures/lib-http-demo/wasm/src/lib.rs -o wasm/src/lib.rs
curl -fsSL https://raw.githubusercontent.com/genmeta/pishoo/v0.9.6/tests/fixtures/lib-http-demo/wasm/openapi.json -o wasm/openapi.json
```

示例的 `fetch()` 创建新的 `OutgoingRequest`，再用 `outgoing_handler::handle` 发出请求。换目标时一起修改请求和声明。以访问 `https://api.example.com/v1/weather` 为例：

| 位置 | 值 |
| --- | --- |
| `jade.toml` 的 `network.domains` | `["api.example.com"]` |
| `request.set_scheme` | `Some(&Scheme::Https)` |
| `request.set_authority` | `Some("api.example.com")` |
| `request.set_path_with_query` | `Some("/v1/weather")` |

路径和查询只写在请求中。示例不转发访问者的 Cookie、身份或授权头，最多读取 2 MiB 正文。宿主不会自动跟随重定向。避免让调用者指定任意上游 URL，尤其是有权访问内网服务的应用。

OpenAPI 中的相对路径是 `/fetch`，宿主为普通包添加 `/http-demo` 前缀。保留自己的模板时，也可以直接修改文件末尾的 `ROUTES`。一个项目只能使用 `jade:routes` 或 `wasm/openapi.json` 其中一种，后者的 `info.version` 必须等于包版本。

## 4. 部署并验证权限

先在运行中的 Pishoo 上开启开发身份监听，并准备该身份的普通凭据。部署到别人的身份还需要[部署授权](REFERENCE.md#deploy-a-development-build)。本例不用开发者签名证书。

```sh
jade build
jade deploy --path build/http-demo-0.1.0.waz
genmeta curl --id dev.alex.chen https://dev.alex.chen~/http-demo/fetch
```

首次调用应收到示例返回的 `403 host_denied`。将 `jade.toml` 的原有列表改成：

```toml
[network]
domains = ["www.baidu.com"]
```

在项目根目录重新部署。直接执行 `jade deploy` 会先构建源码，再替换开发版。

```sh
jade deploy
genmeta install --info http-demo --id dev.alex.chen
genmeta curl --id dev.alex.chen https://dev.alex.chen~/http-demo/fetch
```

核对已安装版本的网络声明含有 `www.baidu.com`。这次会访问真实网站。成功响应形如 `upstream=200 bytes=17143`，字节数取决于当时的页面。开发版在宿主重启后仍然存在。测试结束可在项目目录执行 `jade undeploy`，它保留数据和依赖。

## 5. 选择最小访问范围

| 要访问的服务 | 在 `domains` 数组中填写 |
| --- | --- |
| 公网 HTTPS 443 | `"api.example.com"` |
| 公网 HTTPS 8443 | `"https://api.example.com:8443"` |
| 明文 HTTP 80 | `"http://api.example.com"` |
| 内网 IPv4 服务 | `"http://192.168.1.20:8080"` |
| IPv6 服务 | `"https://[fd00::1]:8443"` |
| 宿主机本地服务 | `"http://127.0.0.1:3000"` |

最多 100 项，逐个声明子域名。裸域名只允许公网 HTTPS 443。其他来源按协议、主机和端口精确匹配，端口范围 1–65535。普通 DNS 名称须解析到公网地址，内网和回环服务可写明 IP。HTTP 传输不加密，HTTPS 会校验证书中的域名或 IP。

不要填写裸 IP、通配符、DHttp 身份、路径、查询、片段或凭据。规范化后不能重复，例如 `api.example.com` 和 `https://API.EXAMPLE.COM:443` 是同一个目标。声明覆盖该来源的所有路径，具体允许哪些业务操作由应用控制。

## 6. 准备发布

示例包名可能已被占用。发布自己的项目时，先选定唯一包名，更新路由、版本和 `docs/manual.md` 中的用途及权限说明。发布新版本要同步更新 OpenAPI 版本。正式版与同一身份上保留的开发版需要不同版本号，也可以先撤下开发版。

```sh
jade build --json
```

核对 `result.id`、`result.version`、`result.file` 和 `result.addressing.domains`。确认没有意外包含测试用的内网或回环服务。准备公开上架时才执行：

```sh
jade publish
```

Jade 对已构建的 WAZ 签名并上传，使用包内作者的开发者凭据。修改代码或清单后要重新构建。已签名的文件会先验签，再按原字节上传。核对成功回执和商店中该版本的摘要。遇到超时先查该版本的发布状态，保留原签名 WAZ，不要通过改包重试来猜测上次结果。

| 现象 | 排查方法 |
| --- | --- |
| `E_CONFIG_INVALID` | 核对 Jade 版本、后端、宿主版本范围及声明语法。旧版本的 `disabled pending reader and Registry rollout` 需要升级 Jade |
| `E_IDENTITY_REQUIRED` | 填写实际作者或配置 DHTTP 默认身份 |
| `403 host_denied` | 检查实际执行版本的目标列表、协议和端口，改清单后重新部署 |
| `403 upstream=403` | 上游已拒绝请求，检查业务授权 |
| `502 dns_error` / `502 tls_error` | 在运行 Pishoo 的机器上检查解析、连通性和证书信任 |
| 商店返回包名或版本冲突 | 核对发布者和已有版本。包名属于首个发布者，已发布版本不可覆盖 |

更多细节见 [Jade 参考](REFERENCE.md)、[WAZ 网络声明](FORMAT.md#network-declaration)和 [Pishoo 的隔离测试教程](https://github.com/genmeta/pishoo/blob/v0.9.6/docs/wasi-http-lib.md)。
