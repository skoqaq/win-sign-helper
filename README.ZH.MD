# win-sign-helper

[English](README.md) | 简体中文

Windows Authenticode 与 GPG 发布签名辅助工具，同时支持本地 Windows SDK `signtool.exe`（SimplySign Desktop / 本地证书）和无头云端 [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign)（Certum SimplySign），并集成 `SHA256SUMS.txt` 清单生成、GPG 分离签名（`.asc`）、Tkinter 极简界面与 Windows 资源管理器 HKCU 右键菜单。

## 功能特性

- **双 Authenticode 签名后端**
  - `signtool`：自动检索最高版本的 Windows Kits 10 `signtool.exe`（按 `x64` / `arm64` / `x86` 顺序），默认附加 RFC 3161 时间戳（`http://time.certum.pl`）。`.ps1` 脚本自动通过 PowerShell `Set-AuthenticodeSignature` 签名。
  - `ssign`：通过 [`Le-Syl21/ssign`](https://github.com/Le-Syl21/ssign) 走纯 HTTPS 调用 Certum SimplySign 云端签名，可在 Windows、Linux 与 macOS 上运行。认证凭据（`CERTUM_EMAIL`、`CERTUM_OTP`、`CERTUM_TOKEN`）严格仅通过环境变量传递，不会出现在命令行参数中。
- **签名校验**：在 Windows 上使用 `signtool verify /pa /v`（缺失时回退到 PowerShell `Get-AuthenticodeSignature`），在 Linux/macOS 上使用 `osslsigncode verify`。
- **发布清单与 GPG 签名**：流式生成和校验标准 `SHA256SUMS.txt` 清单，并支持 GPG 分离签名（`--armor --detach-sign`），内置 Windows 下 GnuPG `keyboxd` 异常自动 `gpgconf --kill keyboxd` 重试恢复。
- **GUI 与资源管理器右键菜单**：提供懒加载的 Tkinter 图形界面（`win-sign-helper gui`），以及仅写入当前用户注册表 `HKCU` 的右键快捷签名（`win-sign-helper context-menu install`，无需管理员权限）。

## 安装

```bash
pip install .
```

需要 Python 3.10 及以上版本，无额外第三方运行时依赖。

## 快速开始

```bash
# 检查本机检测到的签名工具与环境变量状态（不会打印密钥值）
win-sign-helper doctor

# 本地使用 Windows SDK signtool 签名、校验、生成 SHA256SUMS.txt 并附带 GPG .asc
win-sign-helper sign dist/app.exe --verify --checksums --gpg-sign

# 使用 Certum SimplySign (ssign) 无头云端签名（凭据通过环境变量注入）
export CERTUM_EMAIL="you@example.com"
export CERTUM_TOKEN="123456"   # CI 自动化场景可使用 CERTUM_OTP（TOTP 种子）
win-sign-helper sign --backend ssign dist/app.exe

# 单独生成 SHA256SUMS.txt 并做 GPG 分离签名
win-sign-helper bundle dist/app.exe --out SHA256SUMS.txt --gpg-sign

# 校验二进制签名、校验和清单与 GPG 签名
win-sign-helper verify dist/app.exe --checksums SHA256SUMS.txt --gpg-sig SHA256SUMS.txt.asc

# 启动 Tkinter 图形界面
win-sign-helper gui

# 安装或卸载 Windows 资源管理器右键菜单（支持 --dry-run 预览）
win-sign-helper context-menu install --dry-run
win-sign-helper context-menu install
win-sign-helper context-menu uninstall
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

> 安全说明：`CERTUM_OTP` 与 `CERTUM_TOKEN` 永远不会被写入配置文件，程序在读取 `~/.win-sign-helper.json` 时也会主动忽略这两个字段，仅从进程环境变量或单次 GUI 会话内存中读取。

## GitHub Actions `signing` 环境配置

仓库内置 `.github/workflows/ssign-cloud-test.yml`，用于在 GitHub Actions 中通过 `ssign` 完成云端签名测试与发布构建：

1. 进入仓库 **Settings -> Environments -> `signing`**。
2. 建议开启 **Required reviewers** 并添加仓库所有者，确保每次触发云端签名都需要人工确认。
3. 添加以下 **Environment secrets**：
   - `CERTUM_EMAIL`：Certum SimplySign 账号邮箱。
   - `CERTUM_OTP`：Base32 格式的 TOTP 种子（或完整 `otpauth://` URI）。切勿将 `CERTUM_OTP` 写入代码库或提交历史。
4. 在 **Actions -> SimplySign (ssign) Cloud Signing Test & Release -> Run workflow** 手动触发工作流（或推送 `v*` 标签自动签名并发布 Release）。
