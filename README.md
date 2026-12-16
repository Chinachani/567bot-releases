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

只有 `fetch` 联网。请使用有效证书和不含凭据、查询参数或片段的直达地址。不要在路径中写入秘密。请求超时 5 分钟。服务器须返回 HTTP 200 和完整归档，禁用跳转、分段响应及额外的内容压缩。允许 HTTP 分块传输。未设置 `BOT567_PROXY` 时直连，忽略系统代理变量。设置后使用 `http`、`https`、`socks5` 或 `socks5h` 代理，须明确端口。空值或非法配置会报错，代理失败不改用直连。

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
