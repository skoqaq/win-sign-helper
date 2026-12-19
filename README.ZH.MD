# win-sign-helper

[English](README.md) | 简体中文

`win-sign-helper` 是 Windows Authenticode 与 GPG 发布签名辅助工具。Authenticode 签名支持两类后端：本地 Windows SDK 的 `signtool.exe`（SimplySign Desktop 或本地证书），以及通过 [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) 调用 Certum SimplySign 的无头云端签名。工具同时提供 `SHA256SUMS.txt` 清单生成、GPG 分离签名（`.asc`）、Tkinter 图形界面，以及写入 HKCU 的 Windows 资源管理器右键菜单集成。

## 功能特性

- **双 Authenticode 签名后端**
  - `signtool`：自动检索最高版本的 Windows Kits 10 `signtool.exe`（按 `x64`、`arm64`、`x86` 顺序），默认附加 RFC 3161 时间戳（`http://time.certum.pl`）。`.ps1` 脚本通过 PowerShell `Set-AuthenticodeSignature` 签名。
  - `ssign`：通过 [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) 以纯 HTTPS 调用 Certum SimplySign 云端签名，支持 Windows、Linux 与 macOS。认证凭据（`CERTUM_EMAIL`、`CERTUM_OTP`、`CERTUM_TOKEN`）只通过环境变量传递，不会出现在命令行参数中。
- **签名校验**：Windows 上使用 `signtool verify /pa /v`（缺失时回退到 PowerShell `Get-AuthenticodeSignature`），Linux 与 macOS 上使用 `osslsigncode verify`。
- **发布清单与 GPG 签名**：流式生成并校验标准 `SHA256SUMS.txt` 清单，支持 GPG 分离签名（`--armor --detach-sign`）；Windows 下 GnuPG `keyboxd` 异常时自动执行 `gpgconf --kill keyboxd` 并重试。
- **内容寻址签名哈希缓存**：面向多文件打包与增量发布场景（例如 Electron 应用附带的未改动 DLL/EXE），按文件 SHA-256 与签名上下文（证书指纹、摘要算法、时间戳服务器）缓存结果。`full` 模式恢复已签产物并跳过重复签名；`hash-only` 模式仅记录哈希并跳过已签名文件。
- **目录递归扫描与跳过已签文件**：传入打包目录并配合 `-r` / `--recursive`、`--extensions`、`--exclude` 筛选待签二进制文件；开启 `--skip-signed` 后跳过已有有效签名的上游或系统 DLL，减少云端签名额度消耗。
- **TSA 时间戳备用回退与指数退避重试**：通过 `--fallback-timestamp-url` 配置备用 TSA 列表，通过 `--retries` 与 `--retry-delay` 配置重试，降低 CI 中时间戳服务偶发失败率。
- **GUI 与资源管理器右键菜单**：Tkinter 图形界面按需加载（`win-sign-helper gui`）；右键快捷签名 `win-sign-helper context-menu install` 仅写入当前用户注册表 `HKCU`，无需管理员权限。

## 安装

```bash
pip install .
```

需要 Python 3.10 及以上版本，无第三方运行时依赖。

## 快速开始

```bash
# 检查本机检测到的签名工具与环境变量状态（不打印密钥值）
win-sign-helper doctor

# 本地使用 Windows SDK signtool 签名、校验、生成 SHA256SUMS.txt 并附带 GPG .asc
win-sign-helper sign dist/app.exe --verify --checksums --gpg-sign

# 使用 Certum SimplySign (ssign) 无头云端签名（凭据通过环境变量注入）
export CERTUM_EMAIL="you@example.com"
export CERTUM_TOKEN="123456"   # CI 自动化场景使用 CERTUM_OTP（TOTP 种子）
win-sign-helper sign --backend ssign dist/app.exe

# 单独生成 SHA256SUMS.txt 并做 GPG 分离签名
win-sign-helper bundle dist/app.exe --out SHA256SUMS.txt --gpg-sign

# 校验二进制签名、校验和清单与 GPG 签名
win-sign-helper verify dist/app.exe --checksums SHA256SUMS.txt --gpg-sig SHA256SUMS.txt.asc

# 启动 Tkinter 图形界面
win-sign-helper gui

# 安装或卸载 Windows 资源管理器右键菜单（--dry-run 预览变更）
win-sign-helper context-menu install --dry-run
win-sign-helper context-menu install
win-sign-helper context-menu uninstall

# 启用哈希缓存签名（跳过或直接恢复未改动的 DLL/EXE）
win-sign-helper sign dist/*.exe dist/*.dll --cache-dir .sign-cache --verify

# 递归签整个 Electron 解包目录，跳过已有有效签名的第三方 DLL，并启用 TSA 回退与重试
win-sign-helper sign dist/win-unpacked -r --skip-signed --exclude "Uninstall*" \
  --fallback-timestamp-url http://timestamp.digicert.com --retries 2 --cache-dir .sign-cache --verify

# 查看、按容量裁剪或清空缓存
win-sign-helper cache stats --cache-dir .sign-cache
win-sign-helper cache prune --cache-dir .sign-cache --max-mb 256
win-sign-helper cache clear --cache-dir .sign-cache
```

## 配置与环境变量

配置优先级从低到高为：默认值 < `~/.win-sign-helper.json` < 环境变量 < 命令行参数。

| 配置项（JSON 字段） | 默认值 | 对应环境变量 | 说明 |
| --- | --- | --- | --- |
| `backend` | `"auto"` | `WIN_SIGN_BACKEND` | 签名后端：`auto`、`signtool` 或 `ssign` |
| `thumbprint` | `null` | `WIN_SIGN_THUMBPRINT` | 指定证书 SHA-1 指纹（未指定时由 `signtool /a` 自动选择） |
| `timestamp_url` | `"http://time.certum.pl"` | `WIN_SIGN_TSA_URL` | RFC 3161 时间戳服务器地址 |
| `digest_algorithm` | `"sha256"` | `WIN_SIGN_DIGEST_ALG` | 摘要算法：`sha256`、`sha384` 或 `sha512` |
| `gpg_key` | `null` | `WIN_SIGN_GPG_KEY` | GPG 签名密钥 ID |
| `signtool_path` | `null` | `WIN_SIGN_SIGNTOOL_PATH` | 手动指定 `signtool.exe` 路径 |
| `ssign_path` | `null` | `WIN_SIGN_SSIGN_PATH` | 手动指定 `ssign` 可执行文件路径 |
| `gpg_path` | `null` | `WIN_SIGN_GPG_PATH` | 手动指定 `gpg` 可执行文件路径 |
| `cache_dir` | `null` | `WIN_SIGN_CACHE_DIR` | 签名哈希缓存目录（默认关闭，`--no-cache` 可单次禁用） |
| `cache_mode` | `"full"` | `WIN_SIGN_CACHE_MODE` | 缓存模式：`full`（保存已签文件副本，未改动文件直接恢复）或 `hash-only`（仅跳过已签名文件） |
| `fallback_timestamp_urls` | `()` | `WIN_SIGN_FALLBACK_TSA_URLS` | 逗号分隔的备用 RFC 3161 TSA 地址列表 |
| `retries` | `0` | `WIN_SIGN_RETRIES` | 签名失败后的额外重试次数 |
| `retry_delay` | `2.0` | `WIN_SIGN_RETRY_DELAY` | 重试基础等待秒数（按 `2^n` 指数退避） |

**注意：** `CERTUM_OTP` 与 `CERTUM_TOKEN` 不会被写入配置文件。程序读取 `~/.win-sign-helper.json` 时主动忽略这两个字段，只从进程环境变量或单次 GUI 会话内存中读取。

## GitHub Actions 增量缓存签名示例（多文件应用）

对于包含大量未改动依赖 DLL/EXE 的项目（例如 Clash for Windows 或 ClashModern），结合 `actions/cache` 与 `WIN_SIGN_CACHE_DIR`，可以避免每次发布重复消耗云端签名次数：

```yaml
- name: 恢复签名哈希缓存
  uses: actions/cache@v4
  with:
    path: .sign-cache
    key: win-sign-cache-${{ runner.os }}-${{ hashFiles('dist/**/*.exe', 'dist/**/*.dll') }}
    restore-keys: |
      win-sign-cache-${{ runner.os }}-

- name: 执行签名与校验清单生成
  env:
    WIN_SIGN_CACHE_DIR: .sign-cache
    WIN_SIGN_CACHE_MODE: full
    CERTUM_EMAIL: ${{ secrets.CERTUM_EMAIL }}
    CERTUM_OTP: ${{ secrets.CERTUM_OTP }}
  run: |
    win-sign-helper sign --backend ssign dist/*.exe dist/*.dll --verify --checksums
```

## GitHub Actions `signing` 环境配置

仓库内置 `.github/workflows/ssign-cloud-test.yml`，用于在 GitHub Actions 中通过 `ssign` 完成云端签名测试与发布构建。按以下步骤配置环境：

1. 进入仓库 **Settings -> Environments -> `signing`**。
2. 如需人工审批，开启 **Required reviewers** 并添加仓库所有者，使每次触发云端签名都需要确认。
3. 添加以下 **Environment secrets**：
   - `CERTUM_EMAIL`：Certum SimplySign 账号邮箱。
   - `CERTUM_OTP`：Base32 格式的 TOTP 种子（或完整 `otpauth://` URI）。**警告：** 不要将 `CERTUM_OTP` 写入代码库或提交历史。
4. 在 **Actions -> SimplySign (ssign) Cloud Signing Test & Release -> Run workflow** 手动触发工作流，或推送 `v*` 标签自动签名并发布 Release。

## 远程签名服务端与客户端（`serve` / `--backend remote`）

如需将 `CERTUM_OTP` 或本地证书保留在自己控制的 VPS 或主机上，只向 CI 或工作机分发可随时吊销的 Bearer Token，使用内置远程签名模式：

```powershell
# 服务端（例如无头 Linux VPS 配合 ssign，或 Windows 主机配合 signtool）
$env:WIN_SIGN_REMOTE_TOKEN = "your-long-random-token"
win-sign-helper serve --host 127.0.0.1 --port 8787 --backend ssign --cache-dir /var/cache/win-sign --audit-log /var/log/win-sign-audit.jsonl

# 客户端（file 模式整包上传；服务端为 Windows signtool 时，auto/digest 模式可本地 /dg 算摘要再 /di 回填）
$env:WIN_SIGN_REMOTE_TOKEN = "your-long-random-token"
win-sign-helper sign --backend remote --remote-url https://sign.example.com --remote-mode auto dist/app.exe --verify
```

- `WIN_SIGN_REMOTE_URL`、`WIN_SIGN_REMOTE_MODE`（`auto`、`digest` 或 `file`）、`WIN_SIGN_REMOTE_TIMEOUT`、`WIN_SIGN_REMOTE_CERT` 可通过环境变量或配置项设置；`WIN_SIGN_REMOTE_TOKEN` 与 `WIN_SIGN_REMOTE_TOKENS` 仅从环境变量读取，不落盘。
- 公网部署时保持 `--host 127.0.0.1`，由 Nginx 等反向代理提供 HTTPS，并开启 `--audit-log` 记录文件 SHA-256 审计日志。
