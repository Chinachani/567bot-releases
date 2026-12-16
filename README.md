# 567Bot 发行渠道

当前没有正式版或预览版可下载。开发机生成的测试程序未进入发行渠道。

## 发行验收

| 阶段 | 必须核对 |
| --- | --- |
| 构建 | 版本、目标系统、CPU 架构、工具链与锁定的依赖，排除源码、调试数据和凭据 |
| 验证 | 隔离安装、低资源运行、升级、失败回滚、旧配置兼容和真实平台冒烟测试 |
| 发布 | 可验证签名、SHA-256 摘要、变更说明、平台限制和上一版本恢复方法 |
| 撤回 | 明确受影响版本，停止推荐并保留安全的回滚路径 |

发布前分别标明核心、适配器及插件所需的运行环境。Go 核心的静态构建不包含 Python 插件所需的解释器。

## Linux 离线开发包

在相邻核心仓执行 `make build`，再在本仓运行 `make check`，会先构建 `567release`。本仓独立使用 `GOWORK=off`。离线验证还需提前安装 Go 1.27.5、缓存 go.sum 指定的 x/sys 模块并设置 `GOPROXY=off`。测试从 `BOT567_TEST_BIN` 读取当前主机架构的四个程序，默认用 `../567Bot/bin`。集成演练使用临时密钥和回环服务，发行仓测试不会启动机器人。

仅支持开发编号 `0.1.0-dev.N`（N 为 1 到 999999999，不带前导零），只接受 Linux 的 `amd64`、`arm64`。编号由打包者指定，不是从程序内提取的源码版本。四个程序 `567bot`、`567bot-launcher`、`567bot-relay`、`onebot11` 要放在同一个仅含这些文件的目录中。核对各自的 Go 主包、正式工具链、构建目标、静态 ELF、无调试段、`CGO_ENABLED=0` 和 `-trimpath`。这些检查不能证明源码来源或没有内嵌敏感信息；开发演练允许工作树未提交。

一个发行目录只使用一个架构和一把独立的开发公钥。目录由当前用户独占，权限 0700；上级路径和构建目录也应受信任，验签或切换期间不要在外部修改。公钥通过独立渠道取得，使用 64 位十六进制。打包时从密钥管理器管道传入恰好 32 字节的 Ed25519 原始种子，不要将私钥放入仓库、发行目录、命令行或环境变量。示例中 `read_dev_seed` 是运维方提供的密钥读取命令，`DEV_PUBLIC` 是已独立核对的公钥。

```sh
mkdir -m 700 dist
read_dev_seed | ./567release pack ../567Bot/bin dist/0.1.0-dev.1 0.1.0-dev.1 amd64
./567release verify dist/0.1.0-dev.1 0.1.0-dev.1 amd64 "$DEV_PUBLIC"
./567release select dist none 0.1.0-dev.1 amd64 "$DEV_PUBLIC"
./567release current dist 0.1.0-dev.1 amd64 "$DEV_PUBLIC"
```

打包先在同一文件系统的私有目录逐个复制、检查并计算 SHA-256，生成 `manifest.json` 和 `manifest.sig`。签名输入为 ASCII `567bot.binary.development.v1`、一个零字节和清单原始 UTF-8 字节（含末尾换行）；签名是 64 字节二进制。重新验签后以不可覆盖的重命名公开到指定本地目录。每个程序必须为 0755，清单和签名为 0644。拒绝多余文件、硬链接、符号链接和不匹配的目标；单程序上限 128 MiB。传输需保留权限。

## 传输单个签名开发包

先独立取得可信的 `567release` 验证工具、公钥、目标版本和架构。打包者可把已签目录导出为一个 `.tar.gz`，无需私钥。归档父目录须由当前用户持有且权限为 0700，位于已签目录之外。发行工具要求 Linux 支持 `openat2`，各级目录都不允许符号链接。

```sh
VERSION=0.1.0-dev.1
ARCH=amd64
ARCHIVE="dist/567bot-$VERSION-linux-$ARCH.tar.gz"
./567release export "dist/$VERSION" "$ARCHIVE" "$VERSION" "$ARCH" "$DEV_PUBLIC"
```

成功返回 JSON，其中 `sha256` 为整个归档的 SHA-256，`bytes` 为压缩后的长度，`manifest_sha256` 为已签清单的 SHA-256，另含 `version` 和 `arch`。通过独立可信渠道核对这些字段，特别是归档摘要 `ARCHIVE_SHA256`（64 位小写十六进制）。相同工具链导出同一个已签目录可复现相同字节。不要手工重新压缩、改名归档成员或加入其他文件。

接收方先准备专用目录，后续升级沿用同一个 `STORE`。文件系统还需支持 `O_TMPFILE`、`renameat2` 和目录锁。为压缩包、解压后的程序、已装版本及回滚版本预留空间。

```sh
STORE=/srv/567bot/builds
mkdir -m 0700 "$STORE"
```

已拿到本地普通文件时使用 `import`。`ARCHIVE` 指向收到的文件。

```sh
./567release import "$ARCHIVE" "$STORE" "$VERSION" "$ARCH" "$DEV_PUBLIC" "$ARCHIVE_SHA256"
```

也可以用 `fetch` 从可信 HTTPS 地址导入。两种方式选一种，同名版本目录不能覆盖。

```sh
./567release fetch "$SOURCE" "$STORE" "$VERSION" "$ARCH" "$DEV_PUBLIC" "$ARCHIVE_SHA256"
```

归档传输只有 `fetch` 联网。请使用有效证书和不含凭据、查询参数或片段的直达地址。不要在路径中写入秘密。请求超时 5 分钟。服务器须返回 HTTP 200 和完整归档，禁用跳转、分段响应及额外的内容压缩。允许 HTTP 分块传输。未设置 `BOT567_PROXY` 时直连，忽略系统代理变量。设置后使用 `http`、`https`、`socks5` 或 `socks5h` 代理，须明确端口。空值或非法配置会报错，代理失败不改用直连。

两种方式均先将至多 513 MiB 归档写入本地匿名临时文件并校验整包摘要。只接受单个 gzip 流和固定 USTAR 布局，依次为清单、签名及上述四个程序。解压前两项后验证独立公钥、开发编号、平台和签名，再按清单逐项验证程序、权限、长度、摘要和构建信息。全部通过后将临时目录原子改名为 `$STORE/$VERSION`，成功输出与导出时相同的 JSON。

传输期间允许管理员选择其他版本。工具在解包前和最终加锁后复查接收目录和选择记录。目录已被移走或替换、同名版本已存在时，导入会停止。已有选择记录时，仅接受同一公钥和架构下高于历史最高编号的新候选。

**导入不会切换版本或启动服务。** 核对回执和本地文件后，再按下面的步骤明确选择。若回执丢失，先运行 `verify` 核对目标并比对 `manifest.json` 摘要，已有版本用 `current` 核对。失败或中断时保留旧目录和选择记录。

```sh
./567release verify "$STORE/$VERSION" "$VERSION" "$ARCH" "$DEV_PUBLIC"
sha256sum "$STORE/$VERSION/manifest.json"
```

## 选择和回滚演练

准备下一个开发包后，先验签再明确指定原编号和目标编号。下面假定已用同一开发密钥把下一份构建打包到 `dist/0.1.0-dev.2`。

```sh
./567release verify dist/0.1.0-dev.2 0.1.0-dev.2 amd64 "$DEV_PUBLIC"
./567release select dist 0.1.0-dev.1 0.1.0-dev.2 amd64 "$DEV_PUBLIC"
./567release current dist 0.1.0-dev.2 amd64 "$DEV_PUBLIC"
./567release rollback dist 0.1.0-dev.2 0.1.0-dev.1 amd64 "$DEV_PUBLIC"
./567release current dist 0.1.0-dev.1 amd64 "$DEV_PUBLIC"
```

`select` 和 `rollback` 只原子更新本地 `selection.json`，不启动程序，也不更改服务、数据库、插件或账号。`current` 只读核对当前编号、清单摘要、签名和四个程序。初次选择才使用 `none`。正常升级必须超过历史最高编号且当前包仍可核验。只允许退到上一次记录的清单，当前包损坏时仍能退回。回滚后不能再次选择已用的旧编号，应使用更高的新编号。请妥善保留选择记录及上一版目录；本地记录依赖系统用户权限，不能防止同用户删除或替换整份历史。

示例中的 `dist` 为本机打包目录。通过 `import` 或 `fetch` 接收时将其换成接收方的 `"$STORE"`，先从 `none` 选择首个版本。遇到状态不明先用 `current` 核对，勿盲目重试。中断或并发失败可能留下 `.567bot-stage-*`、`.567bot-export-*` 或 `.567bot-select-*`，不要当作已签发版本。核对无活动写入、确认来源后再将具体临时项移入回收站。

尚未接入守护进程自动切换、正式发布密钥、吊销、后台自动更新或数据回滚。升级前单独检查状态格式兼容性、在途操作及服务停启顺序。传输使用开发签名，不构成正式发版。

## 启动已选版本

使用可信的 `567release`。把维护者通过独立渠道确认的 `manifest_sha256` 存在发行目录之外，作为 `MANIFEST_SHA256`。这是签名清单的摘要，和压缩文件的 `sha256` 用途不同。不要启动时从待执行的目录或本地选择记录自动取值。

```sh
./567release run "$STORE" "$VERSION" "$ARCH" "$DEV_PUBLIC" "$MANIFEST_SHA256" 567bot version
```

`run` 只启动已用 `select` 或 `rollback` 选定的版本。它在目录共享锁下核对版本、本机架构、独立公钥和清单摘要，检查签名和全部四个程序。从刚刚校验的文件描述符执行，保持原进程号、标准输入输出和服务退出状态，释放发行目录锁。服务管理器可直接向该进程发送 SIGTERM。锁忙、内容不匹配或系统不支持时不启动。已运行的进程不随下一次选择自动切换。

| 程序 | 使用方式 |
| --- | --- |
| `567bot` | 支持原有命令和参数，包括 `fleet`、单账号、管理台和离线查询 |
| `onebot11` | 独立运行本机适配器，平台令牌通过 `ONEBOT_TOKEN` 注入 |
| `567bot-launcher` | 用独立服务账号和发行目录启动，按需提供 `BOT567_IMAGE_PROOFS` |
| `567bot-relay` | 仅用于隔离插件镜像，拒绝从宿主 `run` 入口启动 |

每个服务只注入其需要的环境变量。`run` 保留 `LANG`、`TZ`、`GOMAXPROCS`、`GOMEMLIMIT`、`GOGC`，其余按角色及子命令筛选。核心保留证书路径、对应账号的接入与代理配置等。托管和管理进程有权读取所注入的整组配置，必须按组分开提供。托管进程继续按账号单独构造子进程环境。不要通过参数传入密钥。程序可以按自身配置访问网络、读写数据和收发消息。

启动要求程序由当前服务用户持有，发行目录和版本子目录权限均为 `0700`，文件系统允许执行。Linux 需支持 `/proc/self/fd`、`no_new_privs` 和 `close_range` 的 `CLOSE_RANGE_CLOEXEC`。只继承标准输入输出和标准错误，不支持通过额外文件描述符传递套接字或密钥。使用受信任的本地私有目录，禁止在原文件上改写程序。固定描述符能避免同名路径替换，无法防御同一系统用户原地篡改或控制进程。

已有组按[严格重启步骤](../567Bot/docs/fleet.md)先检查旧数据。以下命令需要服务账号的原始环境。执行 `run` 前确认其他进程没有占用同一批机器人。

```sh
./567release run "$STORE" "$VERSION" "$ARCH" "$DEV_PUBLIC" "$MANIFEST_SHA256" 567bot fleet check --existing --audit-dir "$AUDIT_DIR" "$PLAN"
./567release run "$STORE" "$VERSION" "$ARCH" "$DEV_PUBLIC" "$MANIFEST_SHA256" 567bot fleet run --existing --audit-dir "$AUDIT_DIR" "$PLAN"
```

启动失败后先核对服务和在途操作。需要回滚时停机，按上节执行 `rollback` 和 `current`，将服务的版本和清单摘要一起换回原来记录的值，确认数据兼容再启动。不得只改版本号、去掉 `--existing` 或绕过校验直接运行程序。
