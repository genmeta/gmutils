# gmutils 命令使用指南

本文按当前仓库源码整理，核对日期：2026-11-06。主程序 `genmeta` 的版本为 `0.9.1`，独立项目 `jade` 的版本为 `0.1.1`，各工具子模块有各自的版本号。安装方式见 [README](../README.md#install) 和 [Jade](../jade/README.md)。

`gmutils` 是工具集名称，统一命令入口是：

```text
genmeta <命令> [参数]
genmeta --help
genmeta <命令> --help
genmeta --version
```

项目创建、本地开发、构建与发布使用独立的 `jade create/build/deploy/undeploy/publish` 命令，查看帮助用 `jade --help`。

主身份示例统一使用 `alice.smith`；联系人或身份不匹配等需要第二个不同身份的场景使用 `bob.jones`。名称、路径和包版本均为占位示例，使用前替换为自己的值。申请身份、修改监听、授权、发布和安装等命令会实际改变状态，按需执行。

## 目录

- [命令总览](#命令总览)
- [使用约定](#使用约定)
- [身份管理：identity](#身份管理identity)
- [监听配置：listen](#监听配置listen)
- [HTTP 挂载：mount/unmount](#http-挂载mountunmount)
- [访问控制：access](#访问控制access)
- [DHTTP 请求：curl](#dhttp-请求curl)
- [本地正向代理：proxy](#本地正向代理proxy)
- [名称解析：nslookup](#名称解析nslookup)
- [局域网发现：discover](#局域网发现discover)
- [网络诊断：doctor](#网络诊断doctor)
- [项目开发、构建与发布：jade create/build/deploy/undeploy/publish](#项目开发构建与发布jade-createbuilddeployundeploypublish)
- [包安装与管理：install、update、uninstall、list、info](#包安装与管理installupdateuninstalllistinfo)
- [常见操作流程](#常见操作流程)
- [独立工具与源码入口](#独立工具与源码入口)

## 命令总览

| 命令 | 功能 | 使用条件 |
| --- | --- | --- |
| `genmeta identity`，别名 `genmeta id` | 申请、续期、查看身份和设置默认身份 | 申请、续期需要连接证书服务；查看本地身份无需运行 Pishoo |
| `genmeta listen` | 查询或修改身份服务的监听范围、停用身份服务 | 本地已有身份；修改本地配置，无需 Pishoo 正在运行 |
| `genmeta mount` / `genmeta unmount` | 查询、添加、更新或删除 HTTP 挂载规则 | 对应身份的 Pishoo 已运行并启用 |
| `genmeta access` | 管理 API 的允许、拒绝、审批策略 | 对应身份的 Pishoo 已运行并启用 |
| `genmeta curl` | 发送 DHTTP/3 请求，上传、下载、调试接口 | 目标 DHTTP 服务可达；可使用身份或匿名访问 |
| `genmeta proxy` | 启动本地正向代理，将 HTTP 请求和 WebSocket 升级请求转发到 DHTTP/3 | 本机可连接目标，无需在本机运行 Pishoo |
| `genmeta nslookup` | 通过 mDNS、H3 或系统 DNS 查询地址 | 对应解析源可用 |
| `genmeta discover` | 持续发现局域网中的 DHTTP 服务 | 局域网支持 mDNS |
| `genmeta doctor net` | 检测 NAT、接口和公网地址映射 | 网络允许进行探测 |
| `jade create` | 在新目录创建静态、前端或 Rust API 模板 | 无需身份凭据 |
| `jade build` | 构建或收集产物，校验并生成未签名 ZIP 格式的 .waz 包 | 本地项目和所需工具链，无需凭据 |
| `jade deploy / undeploy` | 持久部署或撤下指定的开发包 | 普通身份凭据和目标身份的部署授权 |
| `jade publish` | 上传项目对应的已构建包或指定 WAZ，不隐式构建 | 包内作者的开发者上传凭据，商店可达 |
| `genmeta install` | 安装商店中已发布的 App 或 Lib 及其精确依赖 | 本地身份的 Pishoo 已运行并启用，商店可达 |
| `genmeta update` | 按宿主支持的协议更新已安装的包 | 同上，且包已安装 |
| `genmeta uninstall` | 卸载指定版本或明确列出的包，保留数据 | 本地身份的 Pishoo 已运行并启用 |
| `genmeta install --list` | 列出已安装的 App、Lib | 同上 |
| `genmeta install --info` | 查看已安装包及其依赖要求 | 同上 |
| `genmeta version` | 查看主程序版本 | 无 |

## 申请名字时安装 Workspace

安装或升级 gmutils 不再自动安装 Workspace。交互执行 `genmeta identity apply` 成功后，会询问是否为刚申请的名字安装 Workspace；默认选“是”，直接回车就执行 `genmeta install workspace --id NAME`，输入 `n` 跳过。安装使用本次申请的身份和身份目录，不依赖默认身份的选择；对应的 Pishoo 服务需已运行并启用。跳过、非交互运行或安装失败时提示手动安装，已经完成的身份申请仍然有效；不后台补装或自动重试。

## 使用约定

### 身份与配置目录

默认使用当前账户的 `~/.dhttp`。支持 `--global` 的命令可切换到系统级 DHTTP 目录，具体位置由安装配置决定；写入可能需要相应的系统权限。

`--id` 不是顶层通用参数，应放在支持它的命令之后，例如 `genmeta curl --id alice.smith URL`。不同命令的身份选择规则如下：

| 命令 | 身份选择规则 |
| --- | --- |
| `identity apply/renew/default/info` | 身份名是位置参数；`renew`、`info` 不传名称时使用默认身份，`apply` 不传名称时进入交互选择 |
| `listen` | 必须显式传 `--id` |
| `access`、`mount`、`unmount`、包安装管理命令 | `--id` 选择管理和认证使用的身份；不传则使用默认身份 |
| `curl`、`proxy`、`nslookup` | 显式 `--id` 优先，否则尝试默认身份；找不到默认配置或身份时可退回匿名；显式身份加载失败会报错 |
| `doctor net` | 仅在显式传 `--id` 时加载身份，不自动选择默认身份 |
| `jade deploy / undeploy` | `--id` 选择请求身份，目标身份由位置参数指定 |
| `jade build` | 采用配置作者或默认开发身份，写入 WAZ。无需凭据 |
| `jade publish` | 不接受 `--id`；使用已构建包作者，项目显式作者必须匹配，不改作者、不重建 |

`identity` 支持 `-g/--global`；`listen`、`access`、`curl`、`proxy`、`nslookup`、`doctor net` 支持 `--global`。`mount/unmount` 和包命令当前使用用户目录，没有 `--global` 参数。

### 身份名与查询名

身份管理可以使用 `alice.smith` 或 `alice.smith.dhttp.net`。申请目标支持主身份 `alice.smith` 和一级子身份 `device.alice.smith`。

DNS 查询名与身份参数有不同的展开规则：在 `nslookup` 和访问策略的联系人名称中，只有显式的尾部 `~` 才展开为 `.dhttp.net`。

```sh
genmeta nslookup 'alice.smith~' h3          # 查询 alice.smith.dhttp.net
genmeta nslookup alice.smith.dhttp.net h3  # 同上
genmeta nslookup example.com system       # 查询普通域名
```

URL 示例统一使用完整域名。Shell 中的 `'*'`、`'**'`、`'?'`、`'*?'` 等应加引号，避免被 Shell 展开。

### Pishoo 与可达性

Pishoo 是承载身份服务、App、Lib 和管理 API 的独立程序。gmutils 提供管理客户端；Pishoo 的安装、进程启动和系统服务管理见相应部署说明。

保存监听配置不代表服务立即可用。正在运行的 Pishoo 会自动发现并应用配置，但仍需完成身份加载和凭据准备。已有凭据但没有监听配置的身份不会自动启用托管。

使用身份建立网络端点时，缺失或过期的 OCSP 缓存可能需要联网刷新；局域网可达不等于所有操作都可完全离线运行。

## 身份管理：identity

用途：申请并部署身份凭据、续期证书、查看本地状态、选择默认身份。

```text
genmeta identity [--global] <子命令> [参数]
genmeta id <子命令> [参数]
```

| 子命令 | 功能与参数 |
| --- | --- |
| `apply [IDENTITY]` | 交互申请或将身份部署到本机；别名 `create`；支持 `-e/--email`、`--device-name`、`-f/--force` |
| `renew [IDENTITY]` | 续期指定身份，省略名称时使用默认身份；支持 `--all`、`-e/--email`、`--device-name`、`-f/--force` |
| `default [IDENTITY]` | 不传名称时显示默认身份，传入名称时设置默认身份；查询支持 `-v/--verbose`，设置支持 `-f/--force` |
| `info [IDENTITY]` | 显示指定本地身份的详情，省略名称时查看默认身份 |
| `list` | 列出本地身份；`-v/--verbose` 显示证书详情 |
| `version` | 输出身份工具版本 |

```sh
genmeta identity apply
genmeta identity apply alice.smith --email alice.smith@example.com --device-name laptop
genmeta identity list -v
genmeta identity info alice.smith
genmeta identity default alice.smith
genmeta identity default -v
genmeta identity renew alice.smith
genmeta identity renew --all
genmeta identity --global list
```

注意：

- `apply --force` 可跳过本地已有可用／过期身份的替换确认；它不跳过远端身份认证。已有正常凭据时，日常维护使用 `renew`。
- 交互申请成功后会询问是否启用服务；接受时才创建缺失的 `.volume/sys/setting/database` 监听配置，不创建默认欢迎页或 file 目录。拒绝或非交互申请不会创建服务配置，已有配置会保留。
- 随后询问是否安装 Workspace，默认回车即安装，输入 `n` 跳过；非交互申请跳过安装。`--global` 申请时，安装也使用本次申请的系统身份目录。
- `renew` 通常在证书剩余有效期不足 15 天时续期，否则跳过；`--force` 可提前续期。无效或不完整的本地身份即使使用 `--force`，也仍需有可读取的必要证书信息。
- `renew --all` 与具体身份名互斥。`default --force` 允许选择尚未就绪的本地身份，不会修复其凭据；它必须与名称一起使用，不能与 `--verbose` 一起使用。
- `info`、`list -v` 和 `default -v` 的 `code signing` 字段读取本地 `ssl/fullchain.crt` 叶子证书的扩展密钥用途：`yes` 表示包含 `codeSigning`，`no` 表示不包含，`unknown` 表示无法读取或解析。此字段不代表证书链校验通过或远端开发者订阅状态。

## 监听配置：listen

```sh
genmeta listen --id NAME [internal|external|all|off] [--global] [--yes]
```

不传模式查询当前监听设置；internal 启用内网，external 启用外网，all 同时启用内外网。off 删除 listen KV，重启后仍关闭，保留挂载规则。写入会创建缺失配置，查询不会创建。listen off 需要 y/n 确认，脚本加 --yes。

## HTTP 挂载：mount/unmount

```sh
genmeta mount [--id NAME]
genmeta mount [--id NAME] LOCATION TARGET
genmeta unmount [--id NAME] LOCATION TARGET [--yes]
```

mount 不带位置和目标时列出挂载，否则添加或更新一条挂载。使用 GET /std/sys/mount/list 查询挂载，使用 PUT /std/sys/mount 添加或更新挂载。unmount 使用 DELETE /std/sys/mount?location=LOCATION&proxy_pass=TARGET，两个值都匹配才删除；需要 y/n 确认，脚本加 --yes。LOCATION 接受 / 前缀或精确匹配形式 `= /path`（需引号），TARGET 仅接受本机回环 HTTP/TCP 服务。挂载与监听独立；unmount 不停止监听。

```sh
genmeta listen --id alice.smith all
genmeta mount --id alice.smith /api 127.0.0.1:8080
genmeta unmount --id alice.smith /api 127.0.0.1:8080 --yes
genmeta listen --id alice.smith off --yes
```

监听配置保存在 `.volume/sys/setting/database`，命令在服务关闭时也可使用。`server`、`forward`、`unlisten` 旧命令不再提供。

## 访问控制：access

用途：按 API 路径前缀、HTTP 方法、被授权对象设置允许、拒绝或需要审批的策略。

```text
genmeta access [选项] <PATH> <操作> [参数]
genmeta access [选项] list [--wide]
genmeta access [选项] remove <PATH>...
```

公共选项：`--id NAME`（也可写 `--identity NAME`）、`--global`、`--method METHOD`、`--timeout SECONDS`。超时默认为每个管理请求 30 秒，必须大于 0。将身份和超时等公共选项放在路径之前，`--method` 也可放在路径操作之后。

| 路径操作 | 功能 |
| --- | --- |
| `PATH allow GRANTEE` | 允许对象访问 |
| `PATH deny GRANTEE` | 拒绝对象访问 |
| `PATH review GRANTEE` | 要求审批 |
| `PATH list` | 列出这个前缀上的策略 |
| `PATH remove GRANTEE...` | 删除指定对象的策略 |
| `PATH remove --all` 或 `PATH clear` | 删除这个前缀上的全部策略 |

`list` / `remove` 分别有 `ls` / `rm` 别名。全局 `remove PATH...` 可清空一个或多个精确前缀，不会删除子前缀上的记录。

| GRANTEE | 含义 |
| --- | --- |
| `bob.jones.dhttp.net` 或 `'bob.jones~'` | 指定联系人；一般需先登记为联系人，身份自身除外 |
| `'**'` | 有名身份 |
| `'?'` | 匿名访问者 |
| `'*?'` | 所有访问者 |

```sh
genmeta access --id alice.smith /api allow '*?' --method GET
genmeta access --id alice.smith /api review '**' --method POST
genmeta access --id alice.smith /api deny '?'
genmeta access --id alice.smith /api allow 'bob.jones~' --method POST
genmeta access --id alice.smith /api list
genmeta access --id alice.smith list --wide
genmeta access --id alice.smith /api remove '*?' --method GET
genmeta access --id alice.smith /api remove --all --method GET
genmeta access --id alice.smith remove /api /admin
```

行为约定：

- `PATH` 是以 `/` 开头的字面 API 前缀，不能带查询串、通配符或片段。命令修改的是这个精确前缀对应的策略记录。
- 同一 `(PATH, METHOD, GRANTEE)` 只有一个策略，重复设置会更新效果。
- 设置策略、删除指定对象时，默认方法为 `*`；列表、`clear`、`remove --all` 和全局路径删除默认涵盖所有方法。`--method` 可限定范围，方法写大写名称或 `'*'`。
- 普通 `list` 只列 API 前缀；`list --wide` 和路径 `list` 输出带表头的制表符分隔明细：`PATH`、`METHOD`、`EFFECT`、`GRANTEE`。
- 批量删除会逐条调用 API，不是原子操作。管理请求仅使用 mDNS 和直接本地网络端点；本地服务应保持可达。

规则目录使用 `GET /std/acl/rule/list`，命令行按精确路径过滤。指定主体时用
`list --grantee GRANTEE`，请求 `GET /std/acl/rule/{grantee}`。设置和删除分别使用
`PUT` 和 `DELETE /std/acl/rule/{grantee}/{method}/{resource...}`。命令行逐段编码，根规则省略资源后缀。
`genmeta access permission list` 读取权限目录。`genmeta access review` 支持 `list`、`get ID`、
`decide ID allow|deny` 和 `remove ID`。裁决时可用 `--remember` 保存为规则。

App 公开开关统一设置根路径 `/app/NAME` 的 GET、`*?` 规则，页面、静态资源和深链接的 GET/HEAD 共用它：

```sh
genmeta access --id alice.smith /app/workspace allow '*?' --method GET
genmeta access --id alice.smith /app/workspace deny '*?' --method GET
```

## DHTTP 请求：curl

用途：通过 DHTTP/3 调用服务接口、下载内容、上传文件和查看传输信息。

```text
genmeta curl [选项] <URI>
```

| 参数 | 功能与默认值 |
| --- | --- |
| `-i, --id NAME` | 客户端身份；这里的 `-i` 表示身份 |
| `--global` | 从系统目录加载身份 |
| `--anonymous` | 跳过身份加载，与 `--id` 互斥 |
| `-X, --request METHOD` | 指定 HTTP 方法；无请求体默认 GET，`-d` 默认 POST，`-T` 默认 PUT |
| `-d, --data TEXT` | 发送字符串请求体，与 `-T` 互斥 |
| `-T, --upload-file PATH` | 将本地文件作为请求体上传 |
| `-H, --header 'Name: value'` | 自定义请求头，可重复 |
| `-o, --output PATH` | 保存响应正文，默认写 stdout |
| `-f, --fail` | HTTP 状态码 ≥ 400 时报错，适合脚本 |
| `-L, --location` | 跟随重定向；默认不跟随 |
| `--max-redirs N` | 跟随重定向的上限，默认 30 |
| `--connect-timeout SECONDS` | 连接阶段超时，默认 5 秒；0 表示禁用，不是整个传输的总时限 |
| `--compressed` | 请求压缩响应并解压，支持 deflate、gzip、zstd |
| `--raw` | 保留原始响应字节、不解压，与 `--compressed` 互斥 |
| `-4, --ipv4` / `-6, --ipv6` | 限定解析使用的地址族 |
| `-v, --verbose` | 显示请求和响应细节 |
| `-s, --silent` | 隐藏进度与错误提示 |
| `-S, --show-error` | 配合 `-s` 仍显示错误 |
| `-w, --write-out FORMAT` | 输出响应元数据和耗时 |

```sh
# 读取接口
genmeta curl --id alice.smith -f https://alice.smith.dhttp.net/std/sys/listen

# 提交 JSON（该业务接口需已存在）
genmeta curl --id alice.smith https://alice.smith.dhttp.net/api/items \
  -H 'Content-Type: application/json' -d '{"title":"hello"}'

# 上传与下载（目标接口需支持对应操作）
genmeta curl --id alice.smith -T ./data.bin https://alice.smith.dhttp.net/api/files/data.bin
genmeta curl --id alice.smith -f -L --compressed \
  -o ./result.json https://alice.smith.dhttp.net/api/export

# 查看状态码与耗时
genmeta curl --id alice.smith -sS -o ./body.json \
  -w 'status=%{response_code} total=%{time_total}\n' \
  https://alice.smith.dhttp.net/std/sys/listen

# 匿名请求
genmeta curl --anonymous -v https://alice.smith.dhttp.net/
```

`--write-out` 支持：`%{response_code}` / `%{http_code}`、`%{url}`、`%{method}`、`%{scheme}`、`%{http_version}`、`%{time_total}`、`%{time_connect}`、`%{time_starttransfer}`、`%{size_download}`、`%{header{name}}`，以及 `\n`、`\t`、`\r` 转义。

`-d` 按字面发送字符串，没有读取 `@file` 的语义；文件请求体使用 `-T`，需要其他方法时与 `-X` 配合。此工具使用 DHTTP/3 传输，URL 写作 `https://` 也不表示会改用普通 HTTPS 客户端。

进阶选项 `--dns mdns,h3` 可选择解析源。curl 和 proxy 使用 H3 时会用系统 DNS 解析配置的 H3 服务器名。只有显式选择 `system` 时才用系统 DNS 查询其他目标。`--interface '*'` 是当前唯一支持的出站接口值。两项在 release 构建的帮助中隐藏。

## 本地正向代理：proxy

代理将发往 `.dhttp.net` 或以 `~` 结尾的名字的 HTTP 请求和 WebSocket 升级请求转为 DHTTP/3。其他域名的 HTTP 请求正常转发，CONNECT 使用 TCP 隧道。

```sh
genmeta proxy [选项]
```

| 参数 | 功能 |
| --- | --- |
| `--listen IP:PORT`，别名 `--bind` | 本地监听地址，可重复；默认同时监听 `127.0.0.1:16080` 和 `[::1]:16080` |
| `-i, --id NAME` | 出站客户端身份 |
| `--global` | 使用系统身份目录 |
| `--anonymous` | 匿名出站，与 `--id` 互斥 |
| `-v, --verbose` | 详细请求日志 |
| `--log PATH` | 指定日志文件，默认 stderr |

```sh
# 终端一：运行代理
genmeta proxy --id alice.smith --listen 127.0.0.1:16080

# 终端二：使用系统 curl，通过代理访问 DHTTP 服务
curl --proxy http://127.0.0.1:16080 http://alice.smith.dhttp.net/
```

**WebSocket 中转**无需开启额外选项。客户端或网关应向代理发送带完整目标 URL 的 HTTP/1.1 升级请求，例如下面的握手。实际请求应为每次连接生成新的 `Sec-WebSocket-Key`。

```http
GET http://alice.smith.dhttp.net/chat?room=1 HTTP/1.1
Host: alice.smith.dhttp.net
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==
```

代理沿用普通 HTTP 请求的身份和解析配置，向目标发起带 `:protocol = websocket` 的 HTTP/3 扩展 CONNECT。目标接受后，代理向客户端返回 `101 Switching Protocols`，并双向转发 WebSocket 帧。目标拒绝握手时，客户端会收到上游的 HTTP 错误响应。

握手超时为 30 秒。任一方向正常结束后，另一方向最多有 5 秒发送剩余数据和关闭回帧。双向连接保持打开时，代理不因空闲触发这两个超时。

浏览器或微信小程序通过 `wss://` 接入时，云端网关需要先终止 TLS，再按上面的格式把升级请求发给代理。只发送路径和 `Host` 头无法触发 DHTTP 路由。客户端直接对 DHTTP 域名发起的 HTTPS CONNECT 仍返回 502。

`--dns` 默认 `mdns,h3`，`--interface` 当前仅支持 `'*'`；两项在 release 帮助中隐藏。

当前 `-d/--daemon` 虽由共享参数解析器接受，但脱离前台运行的逻辑只在独立的 `genmeta-proxy` 程序入口执行；统一入口 `genmeta proxy` 使用前台运行。若安装了独立程序，可在 Unix 平台运行：

```sh
genmeta-proxy --id alice.smith --daemon --log /tmp/genmeta-proxy.log
```

`listen` 控制身份服务的范围，`mount/unmount` 配置身份服务到 HTTP 后端的转发，`proxy` 则启动本地客户端正向代理，三者用途不同。

## 名称解析：nslookup

用途：查询域名或 DHTTP 身份对应的地址，并按解析源输出结果。

```text
genmeta nslookup [选项] <NAME> [SCHEMES]
```

`SCHEMES` 是第二个位置参数，多个解析源用逗号分隔，默认 `mdns,h3`。可选值为 `mdns`（局域网）、`h3`（DDNS H3 解析）、`system`（系统 DNS）。旧的 `http` 解析方式已停用。

```sh
genmeta nslookup 'alice.smith~'
genmeta nslookup 'alice.smith~' mdns
genmeta nslookup alice.smith.dhttp.net h3
genmeta nslookup example.com system --anonymous
genmeta nslookup 'alice.smith~' mdns,h3 --id alice.smith
```

支持 `-i/--id`、`--global`、`--anonymous`。`-s/--streaming` 默认开启，地址解析出来即输出。`--interface` 在 release 帮助中隐藏，当前仅支持 `'*'`。

查询到地址不代表目标 API 已启用或允许当前身份访问，仍需用 `curl -f` 验证。

## 局域网发现：discover

用途：通过 mDNS 持续发现附近的 DHTTP 服务，输出名称和地址。运行后使用 Ctrl+C 结束。

```sh
genmeta discover [DOMAIN] [--interface NAME_OR_IP]
```

```sh
genmeta discover
genmeta discover alice.smith
genmeta discover --interface en0
genmeta discover --interface 192.168.1.10
```

省略 `DOMAIN` 时查询服务名并监听局域网应答。只回答精确名称的设备可能不会主动出现。指定 `alice.smith` 时，命令还会在局域网查询 `alice.smith._dhttp.local`，同时按名称或后缀过滤应答。已带服务后缀的名称可直接使用。`--interface` 可重复，按接口名或本地 IP 筛选，默认 `'*'`。该选项在 release 帮助中隐藏。

## 网络诊断：doctor

用途：检测非回环接口的 NAT 类型和公网映射，输出接口、公网 IP 和探测完成数量。

```sh
genmeta doctor net [选项]
genmeta doctor version
```

```sh
genmeta doctor net
genmeta doctor net --verbose
genmeta doctor net --interface en0
genmeta doctor net --interface 192.168.1.10
genmeta doctor net --id alice.smith --global
```

支持 `-i/--id`、`--global`、`--anonymous`、`--interface` 和 `-v/--verbose`。接口筛选默认 `'*'`，可重复传接口名或本地 IP。探测最多等待约 30 秒；`--verbose` 还显示未获得公网映射的候选绑定。

接口筛选控制报告内容，不限制底层运行时只在指定接口上工作。未获得公网映射不等于已判定某种 NAT 类型；应结合详细输出判断。

## 项目开发、构建与发布：jade create/build/deploy/undeploy/publish

项目创建、构建与发布由独立项目 [Jade](../jade/README.md) 提供，直接使用 `jade` 可执行命令。Jade 与 `genmeta` 并列，不再作为它的子命令。在仓库根目录执行 `cargo install --path jade --locked` 安装；安装和运行端管理继续使用 `genmeta`。

Jade 使用 `jade.toml`，支持静态页面、npm/pnpm 前端构建、Rust HTTP API 和已有 Component。build 校验内容并生成未签名包；publish 对已有构建签名，或验证已有签名后原样上传。设计与验收标准见 [实施规划](../jade/IMPLEMENTATION_PLAN.md)。

使用 Jade 0.1.6 及以上版本开发需要访问外部服务的应用，请看[网络应用开发指南](../jade/NETWORK.zh-CN.md)。`api` 和 `fullstack` 模板默认生成空的 `network.domains`。编辑目标列表后运行 `jade deploy`，通过 `jade build --json` 核对实际打包的声明。

### create：创建项目

```sh
jade create ./hello                             # 默认：Vite 前端 + Rust 后端 API
jade create ./website --template static         # 静态页面
jade create ./frontend --template web
jade create ./service --template api             # Rust HTTP API
jade create ./application --template fullstack   # 前端调用 Rust 后端 API
jade create "My Project" --name my-project
```

`PATH` 必填，父目录需已存在，目标路径须为新目录。默认以目录名作为包名；`--name` 可独立指定小写字母开头、最多 63 个小写字母/数字/连字符的名称。创建无需身份凭据，默认不写作者，模板生成配置、源码、`.gitignore` 和准备说明。

默认模板为 `fullstack`，同时生成前端和后端 API；仅需静态页面、前端或后端时，分别指定 `--template static`、`web` 或 `api`。

`api` 和 `fullstack` 模板的 `wasm/src/lib.rs` 包含 GET `/whoami`。默认全栈模板提供类似 whoami 的身份欢迎页，请求 `/<包名>/whoami` 展示访问者身份，匿名访问显示 `anonymous`；默认英文，支持手动切换中英文、语言偏好记忆、手机布局和失败重试。页面展示的名字省略 `.dhttp.net` 后缀，API 仍返回完整的已验证身份。身份通过固定版本的 Pishoo SDK 从已认证连接读取，不读取身份请求头，响应禁止缓存。修改 `web/index.html`、`web/src/main.js` 和 `web/src/style.css` 即可定制页面。纯前端 `web` 模板使用相同设计，不请求 API。以下示例从新目录创建全栈应用（`alex.chen` 替换为自己的身份）：

```sh
jade create ./hello-api
cd hello-api
rustup target add wasm32-wasip2
# 在 jade.toml 的 [package] 中配置 author，或预先配置 DHTTP 默认身份
jade deploy   # 修改源码后再次部署
jade build
jade publish build/hello-api-0.1.0.waz

# 安装到该身份正在运行的 Pishoo 服务，再调用后端
genmeta install dev.alex.chen/hello-api --id alex.chen
genmeta curl --id alex.chen -f https://alex.chen.dhttp.net/hello-api/whoami
# {"name":"alex.chen.dhttp.net"}
```

Pishoo 提供后端 HTTP 监听，并将接口挂载在包名路径下；安装后打开返回的 `entry_url` 可查看前端调用效果。单独运行 Vite 开发服务器只提供前端，API 调用需要 Pishoo 服务。生成项目的 README 也包含这些步骤。

### 部署和撤下开发包

```sh
jade deploy [TARGET] [--id NAME] [--path PATH]
jade undeploy [TARGET] [--id NAME] [--path PATH]
```

两条命令都使用普通身份凭据。无参数时由项目作者向自己的身份发起请求。只传 `--id` 时该身份同时作为调用者和目标。指定目标时调用者默认为 DHTTP 默认身份，可用 `--id` 指定其他本地身份。目标身份需要在 Pishoo 上开启监听。跨身份时，目标主人要先绑定调用者，可在 Workspace 中授予“应用部署”权限集合，也可按方法分别授权。`POST /std/sys/deploy` 用于部署，`DELETE /std/sys/deploy` 用于撤下。

`deploy` 默认在当前目录构建未签名 WAZ。Jade 递归构建带 `path` 的本地依赖并随主包一起发送。宿主优先复用已安装的兼容版本，从商店下载并验签其余缺失依赖。安装结果在命令退出和宿主重启后保留。修改源码后重新部署即可。也可用 `--path FILE.waz` 直接发送已有未签名包，单个 WAZ 不包含本地依赖路径。

`undeploy` 读取项目或未签名 WAZ 的作者、包名和版本，撤下对应开发版本。宿主保留数据、权限和依赖，拒绝移除已签名包、使用中的版本或其他包仍需的依赖。管理商店包使用 `genmeta install` 和 `genmeta uninstall`。

### build：构建未签名包

```sh
jade build [PATH] [-o FILE.waz] [--overwrite]
```

`PATH` 为项目目录或 Jade 配置文件，默认当前目录的 `jade.toml`。最小静态配置：

```toml
[package]
name = "hello"
version = "0.1.0"
description = "Hello DHTTP"
license = "Apache-2.0"

```

前端自动查找根目录、`web/`、`app/` 下包含有效 `scripts.build` 的 `package.json`；无源码工程时查找根目录、`web/`、`app/`、`public/` 的 `index.html`，仍未找到才使用 `dist/`、`web/dist/` 或 `app/dist/`。同一阶段的多个候选会报错，无需 `[frontend]` 声明。

有有效 build 脚本的前端工程会先通过 npm/pnpm/Bun 安装依赖（包含 Vite 等开发依赖），再运行 build 脚本；每次构建都会同步依赖，无需手动执行 npm install。包管理器优先取 `packageManager`，其次按锁文件识别，均未提供时使用 npm。构建脚本须将资源输出到前端工程目录下的 `dist/`。无 build 脚本时直接收集包含 `index.html` 的静态目录。Node.js、包管理器和 Rust 工具链仍需预先安装。

Rust 后端自动从根目录的 `Cargo.toml`、`wasm/Cargo.toml` 或 `lib/Cargo.toml` 发现，多个 Rust 工程会报错。没有 Rust 源码时，使用根目录预编译的 `lib.wasm`；源码旁的旧产物不参与选择。安装 `wasm32-wasip2` 目标后，在 `wasm/src/lib.rs` 中直接使用 `wasip2` 实现 HTTP 入口和业务逻辑，修改路由时同步更新文件末尾的 `ROUTES` 元数据。Jade 调用 Cargo，并根据路由元数据生成和嵌入 OpenAPI，无需另写构建脚本，也无需 `[backend]` 或宿主能力用途声明。完整配置见 [Jade 参考](../jade/REFERENCE.md)。

只有 `deploy` 和 `undeploy` 接受 `--id`。构建时，已配置 `package.author` 时使用该实际名字；否则选择 DHTTP 默认主名字的 dev 子名字，默认已经是开发子名字则原样使用。两者都没有时返回 `E_IDENTITY_REQUIRED`，不扫描本地凭据或使用硬编码兜底。默认 `dev.wang` 对应 `dev.dev.wang`。作者接受短名／全名，不自动添加或剥离 `dev.`。例如在 `[package]` 中设置 `author = "dev.alex.chen"`，即可固定作者和本地宿主。凭据沿用 DHTTP 身份目录约定，支持 `DHTTP_HOME`。build 仅把作者写入 WAZ，不回写 jade.toml。访问者由客户端独立选择身份。

包默认写入 `build/NAME-VERSION.waz`，Rust 编译缓存位于 `build/target/`，与前端的 `web/dist/` 或根目录 `dist/` 分开。内容收集会排除 `build/` 和旧版 `.jade/`；已有项目应将 `/build/` 加入 `.gitignore`。重复构建可以原子更新同包、同版本、同 owner 的有效产物；失败保留旧包。显式 `-o` 文件已存在时需加 `--overwrite`。

```sh
jade build ./hello
jade build ./hello --json
jade build ./hello -o ./hello.waz --overwrite
```

### publish：签名并发布已有构建

`.waz` 使用 WAZ v2 的标准 ZIP 格式（`application/zip`）。`manifest.toml` 声明前后端产物和手册，
发布时在清单末尾追加 `[signature]`。手册随包签名，README 和 CHANGELOG 的外链通过 `[docs]` 声明。
旧格式的产物需从源码重新构建。格式详见 [WAZ 规范](../jade/FORMAT.md)。

```sh
jade publish                    # 当前项目的 build/NAME-VERSION.waz
jade publish ./hello             # 指定项目目录
jade publish ./hello/build/hello-0.1.0.waz
jade publish      # 首次缺凭据时引导开发者设置
```

publish 从已有构建读取实际作者。未签名包使用该身份正常 `ssl/` 中的开发者凭据签名、保存本地 WAZ 并上传固定快照；已签名包先完成验签、作者/owner 和本地吊销检查，再原样上传，损坏签名不会重签。交互模式可引导开发者设置、订阅确认和支付；JSON／非交互不触发设置或下单。缺包时提示显式 build，不重建源码。`--signing-sequence` 仅用于 publish，必须匹配已安装 ssl 序列；没有 `--prepare` 入口。上传凭据换证不要求改写仍有效的历史包。相同内容的同版本重复发布视为成功，不同内容返回版本冲突；响应丢失后只读核验，无法确认时返回 `E_PUBLISH_OUTCOME_UNKNOWN`。

`.waz` 使用标准 ZIP，MIME 为 `application/zip`，可同时包含静态页面、后端组件和可选文档。压缩包和解压后总内容分别限制为 64 MiB。`payload_sha256` 表示内容摘要，`package_sha256` 表示包含签名的完整文件摘要。

这些命令默认输出人类可读摘要。`--json` 在 stdout 输出一个完整结果文档，错误同样具有稳定结构；进度、构建工具输出和诊断写 stderr。机器结果使用完整身份，终端可缩写为 `alex.chen~`；`--verb` 开启调试日志。退出码为成功 0、运行失败或发布结果未知 1、参数错误 2、取消 130。

## 包安装与管理：install、update、uninstall、list、info

一个 WAZ 包可以包含 App 页面、Lib 后端或两者，同一版本的页面和后端一起安装、更新和卸载，不使用 `--app`／`--lib` 参数。

```sh
genmeta install TARGET [--version MAJOR.MINOR.PATCH] [--id NAME]
genmeta update TARGET [--version MAJOR.MINOR.PATCH] [--id NAME]
genmeta uninstall TARGET --version MAJOR.MINOR.PATCH [--id NAME]
genmeta uninstall TARGET... [--id NAME]
genmeta install --list [--verbose] [--id NAME]
genmeta install --info TARGET [--id NAME]
```

| 命令 | 行为 |
| --- | --- |
| `install` | 默认选择与宿主兼容的最新发行版。沿用登记作者，同版本可按需修复。允许用 `--version` 指定旧版，宿主负责补齐缺失依赖 |
| `update` | 保持已装包的发布者。Pishoo 0.9.5 起，默认选择能独立升级的最高版本，也可指定更高的目标版本 |
| `uninstall` | 带 `--version` 时仅移除一个包的指定版本。省略时移除所列包的全部版本。保留业务数据和权限规则 |
| `list` | 查询所选身份服务上的已安装目录 |
| `info` | 查询所选身份服务上的已安装包和依赖要求 |

`genmeta install --info TARGET` 和 `genmeta install --list --verbose` 会显示宿主返回的网络声明。v0 保留旧版 DHttp 寻址方式。v1 中裸域名仅允许公网 HTTPS 443。明文 HTTP、指定端口或 IP 直连需声明完整来源，例如 `http://192.168.1.20:8080`。空列表禁止普通出站。变更目标需要重新构建和安装，详见 [WAZ 网络声明](../jade/FORMAT.md#network-declaration)。

目标名称规则：

- 安装裸名时，已安装则沿用已安装作者；首次安装跨作者查询精确同名包，只有一个作者时自动选择，多个作者时列出候选并要求填写 `AUTHOR/NAME`，不优先官方作者。显式 `std.dhttp.net` 保留旧包兼容。
- 安装时 `alice.smith/hello` 展开为 `alice.smith.dhttp.net/hello`，也可直接传完整包 ID；显式作者精确选择，不回退其他作者。
- `update`、`uninstall`、`info` 的裸名查询已安装目录，并保留原注册发布者；完整 ID 必须匹配已安装发布者。

```sh
genmeta install workspace --id alice.smith
genmeta install dev.dhttp.net/hello --version 1.0.0 --id alice.smith
genmeta install dev.genmeta.tech.dhttp.net/message --id alice.smith
genmeta install --list --id alice.smith
genmeta install --list --verbose --id alice.smith
genmeta install --info workspace --id alice.smith
genmeta install --info message --id alice.smith
genmeta update workspace --id alice.smith
genmeta uninstall std/demo/message --version 0.3.17 --id alice.smith
genmeta uninstall hello --id alice.smith
```

从 Pishoo 0.9.5 起，首次安装按已认证的宿主版本筛选商店目录和最新详情。更新时，`genmeta update` 由宿主计算可独立升级的版本，提交时核对当前默认版。指定 `--version` 要求目标更高。没有可用候选时返回 `updated: false`。升级只使用已装依赖。旧宿主沿用原协议，业务拒绝后不会切换接口重试。

按版本卸载要求 Pishoo 0.9.5 或更高版本。只能指定一个包和一个完整三段版本号。移除默认版后由剩余最高版本接替。宿主能力不明、版本不存在或依赖冲突时停止，不改成整包卸载。单包卸载不会自动移除其他包。若要一起移除互相依赖的包，明确列出所有目标，如 `genmeta uninstall std/demo/message std/demo/group`。

安装和更新只接受商店已发布版本，不支持直接安装本地 `.waz`、URL 或匿名安装。所有命令均需本地身份凭据及其已启用、可达的 Pishoo；`list`、`info`、`uninstall` 查询的是身份服务，不是商店。

安装、更新与单包卸载的成功结果以 JSON 写 stdout，多包卸载输出已卸载的包名。`install --list` 显示紧凑表格，`--verbose` 和 `install --info` 显示可读的元数据、依赖与 API。进度和诊断写 stderr。含 App 的安装结果包含 `entry_url`。商店版本解析期限为 120 秒，安装请求最多等待 15 分钟。中断或超时可能意味着结果未知，CLI 不自动重试写操作；先检查已安装目录和服务日志。Pishoo 0.9.5 起，宿主在同一事务中登记新依赖和目标包。安装失败保留此前已提交的依赖。

包管理输出中的身份使用 `alice.smith~`，包 ID 使用 `alice.smith~/hello`。新官方作者显示为 `dev.genmeta.tech~/workspace`；仅历史作者 `std.dhttp.net` 简写为 `std/workspace`。Jade 与 genmeta 使用相同的作者显示。应用入口显示为 `https://alice.smith~/app/workspace/`。

同名跨作者时，CLI 显示当前身份、已安装包和请求包，并给出携带该身份 `--id` 的卸载、安装命令，不再提示“指定完整 ID”。卸载保留数据和 ACL；CLI 不自动替换作者。包名不匹配的宿主响应作为查询错误处理，不建议卸载无关包。

例如，首次执行 `install journal` 时，若商店只有 `dev.alice.smith.dhttp.net/journal`，就选择该作者；若存在多个作者的 `journal`，则列出候选完整 ID 并报歧义，不自动安装。已安装时始终沿用登记作者，不自动添加 `dev.` 或切换到其他作者。明确作者后，包详情解析失败提示包含选择的作者和精确版本（若有）。安装或更新到同一版本时，Pishoo 会检查已安装的包及其依赖，复用健康的安装或重新安装加载失败的包。命令在收到并校验宿主回执后输出 JSON。

安装包不会自动授予 API 访问权限。商店和 Pishoo 需支持当前 WAZ ZIP 包协议；卸载还要求 Pishoo 支持包详情响应中的 `Package-Id` 校验。

## 常见操作流程

### 申请身份并启用服务

首次使用时申请身份；已有身份可从查看状态开始：

```sh
genmeta identity apply alice.smith
genmeta identity list -v
genmeta identity default alice.smith
genmeta listen --id alice.smith all
```

确保 Pishoo 已启动，再检查局域网解析和实际 API：

```sh
genmeta nslookup 'alice.smith~' mdns
genmeta curl --id alice.smith -f https://alice.smith.dhttp.net/std/sys/listen
```

### 暴露本机 HTTP 服务

本机 `127.0.0.1:8080` 已有 HTTP 服务时，配置身份服务转发，再按需要授予访问权限：

```sh
genmeta mount --id alice.smith /api 127.0.0.1:8080
genmeta access --id alice.smith /api allow 'bob.jones~' --method GET
genmeta mount --id alice.smith
genmeta access --id alice.smith /api list
```

指定联系人需已登记；查看规则只确认配置，实际访问还取决于目标后端和对应身份的权限。

### 安装并查看 Workspace

```sh
genmeta install workspace --id alice.smith
genmeta install --list --id alice.smith
genmeta install --info workspace --id alice.smith
```

使用安装结果的 `entry_url` 进入应用。联系人申请和审批的完整流程见 [从申请身份到 Workspace 和联系人](identity-workspace-contacts.md)；当前没有独立的联系人管理子命令，可通过 Workspace 或 `genmeta curl` 调用接口。

### 排查连接问题

```sh
genmeta identity info alice.smith
genmeta listen --id alice.smith
genmeta discover
genmeta nslookup 'alice.smith~' mdns
genmeta nslookup 'alice.smith~' h3
genmeta doctor net -v
genmeta curl --id alice.smith -v -f https://alice.smith.dhttp.net/
```

以上按需逐条运行；`discover` 为持续发现，Ctrl+C 结束后再执行下一条。所有命令默认关闭运行日志，包括 NAT 探测日志；需要 debug 日志时显式添加 `--verb`：

```sh
genmeta --verb nslookup 'alice.smith~' h3
genmeta curl --verb --id alice.smith -v https://alice.smith.dhttp.net/
```

`--verb` 也适用于独立工具；仅设置 `RUST_LOG` 不会开启日志。命令结果、进度和错误仍正常显示。`curl -v` 的请求／响应输出与 debug 日志相互独立。默认连接超时为 5 秒，必要时可用 `--connect-timeout 15` 调整。

## 独立工具与源码入口

运行端管理使用 `genmeta`，项目开发与发布使用独立安装的 `jade`。仓库还提供以下二进制入口；独立工具是否可用取决于安装方式：

| 独立程序 | 对应功能 |
| --- | --- |
| `genmeta-identity` | `genmeta identity` |
| `genmeta-curl` | `genmeta curl` |
| `genmeta-proxy` | `genmeta proxy`，另有独立入口的 Unix daemon 处理 |
| `genmeta-nslookup` | `genmeta nslookup` |
| `genmeta-discover` | `genmeta discover` |
| `genmeta-doctor net` | `genmeta doctor net` |
| `genmeta-nat` | NAT 诊断，即 `genmeta doctor net` 的实现 |
| `jade` | 独立的项目创建、构建与发布入口：`jade create/build/publish` |

`genmeta-access` 当前是库 crate，通过统一入口 `genmeta access` 调用。

维护文档时，以这些源码中的参数声明和执行逻辑为准：

- [统一入口与包命令](../genmeta/src/main.rs)
- [Jade 独立入口](../jade/src/main.rs)与 [开发命令](../jade/src/cli.rs)
- [监听与转发](../genmeta/src/server.rs)
- [身份管理](../genmeta-identity/src/cli.rs)
- [访问控制](../genmeta-access/src/cli.rs)
- [DHTTP 请求](../genmeta-curl/src/cli.rs)
- [正向代理](../genmeta-proxy/src/lib.rs)
- [名称解析](../genmeta-nslookup/src/lib.rs)
- [局域网发现](../genmeta-discover/src/lib.rs)
- [诊断入口](../genmeta-doctor/src/lib.rs)与 [NAT 实现](../genmeta-nat/src/lib.rs)
- [构建](../jade/src/pack.rs)、[签名与发布](../jade/src/upload.rs)、[安装与包管理](../genmeta/src/install.rs)

## 本地开发与开发者身份

```sh
jade deploy
# 修改源码后再次执行 jade deploy。需要撤下时执行 jade undeploy。
jade build
jade publish
```

开发部署使用普通身份凭据。App、标准 Lib 和普通 Lib 在目标身份上使用正常访问路径。访问者需要相应的应用或 API 权限。

`jade publish` 使用已有包作者对应的开发者凭据，缺少时交互引导准备；没有包时按配置作者或默认开发身份准备，两者都没有则报错。权益不足时确认年费及自动续费报价，复用 `identity apply` 的付款链接、二维码和等待进度；遵守账单过期时间，最长等待 15 分钟，服务端确认权益生效后继续；取消或超时后按服务端账单状态继续处理；首次申请的私钥和 CSR 仅保存在内存，重新执行会生成新请求；已有包时继续上传，没有包时提示显式 `jade build`、审阅后再次 publish。非交互和 JSON 模式只报告下一步，不启动交互设置或下单。一个主名字只绑定一个固定 dev 子名字，同一 dev 下证书／序列数量不限，多设备不重复购买年费。

`genmeta identity apply NAME` 为目标名字申请新证书序列并替换本机 `ssl/`，服务端依据实际开发者绑定及有效权益自动签发带 `codeSigning` 的开发者证书或普通 TLS 证书，不要求客户端指定用途，也不改写请求目标名字。未开通时直接申请普通证书，不触发开发者购买。`jade publish` 缺少签名权益时仍可交互引导开通；证书和私钥同样保存在普通 `ssl/`。不提供独立 developer 命令或 `identity apply --developer`。`genmeta identity renew NAME` 沿已安装序列及既有用途续签，开发者续签继续核对权益，不降级为普通 TLS。

首次申请不落盘保存待处理 CSR 或私钥，也不创建独立 `code-signing/` 目录。只有续签保留身份根目录下的恢复状态，成功后删除。开发者证书和私钥通过普通身份事务整体替换 `ssl/`，与 TLS 共用，不保存独立用途凭据或 OCSP 缓存。上传使用所选开发者凭据与原包作者／owner_hash 绑定，允许不同序列或续签后的凭据上传仍有效的原始包。

开发者证书续期要求账户邮箱验证，不参与 `genmeta identity renew --all` 的自动续期任务。请在到期前显式运行 `genmeta identity renew DEV_NAME`；普通 TLS 身份继续自动续期。开发者申请由订阅直接准备固定子名字，不占用普通子名字的注册流程。
