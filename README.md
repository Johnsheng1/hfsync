# hfsync

> 专为**低硬盘容量 VPS** 设计的统一中转同步工具：将 **Hugging Face 仓库**、**任意 HTTP/HTTPS 直链** 或 **BitTorrent / 磁力链接** 通过 `aria2c` 多线程高速抓取，并**边下边传即删**（或零磁盘流式直传）同步到一个或多个 **WebDAV** 节点。

---

## 核心特性

- **低磁盘自动保护**：
  - 自动检测 VPS 剩余空间，动态计算 `max-disk-mb` 与系统保留余量 `safety-margin-mb`；
  - 默认 `auto` 模式：`aria2c -x 16 -s 16` 多线程下载单个文件 -> 流式 `PUT` 上传到 WebDAV -> **上传完毕立即删除本地临时文件**；
  - **零磁盘直传自动回退**：若单个文件超过 VPS 剩余磁盘容量（或未安装 `aria2c`），自动切换为 **HTTP 内存流式直传**（约 1MB 内存缓冲，**0 字节落盘**）。
- **多 WebDAV 节点管理与并发分发**：
  - 支持添加、测试、删除多个 WebDAV 节点（兼容 Alist、Nextcloud、OwnCloud、Nginx WebDAV、S3 WebDAV 网关、坚果云等）；
  - 单次下载并发上传到选中的多个节点（`-d node1,node2` 或 `-d all`），逐节点独立断点续传跳过。
- **三合一抓取引擎 + 智能路由**：
  - **Hugging Face**：完整递归同步 Model / Dataset / Space，自动处理 302 跳转 CDN/S3 鉴权头剥离，支持私有 Token 与镜像站（如 `hf-mirror.com`）；
  - **通用 HTTP/HTTPS**：支持单链、多链、`--url-file` 批量下载，自动探测 `Content-Disposition` 文件名，支持自定义请求头、Referer、代理与限速；
  - **无头 BitComet (`bitcometd`) BT/磁力引擎**：默认使用无头 BitComet（WebUI v2 API + 长效种子 + 高速 DHT/PEX），自动向磁力/`.torrent` 注入 `trackerslist.com`，文件完成即实时上传到多 WebDAV 并在结束后 `delete_all` 自动清空本地磁盘（亦保留 `--bt-engine aria2` 用于单种子远大于整盘时的 `--select-file` 切片模式）。
- **BT 防 Abuse 出口绑定 + 自动 TrackersList**：
  - 支持指定出口网卡或 IP（如 WireGuard / Cloudflare WARP `wg0` / `warp` / `tun0` 或 IPv6 出口），默认开启 IPv6 与强制协议加密，支持 `--require-egress` 强保护（出口掉线时拒绝启动）；
  - 内置 [trackerslist.com](https://trackerslist.com/#/zh) 自动拉取、镜像回退与 24h 本地缓存。
- **常驻 Liquid Glass WebUI 面板（`hfsync web`）**：
  - 采用 Apple Liquid Glass 液态玻璃美学（支持 Aurora / Tahoe / Rose / Prism Light 四套光效主题、实时指针高光折射、弹簧滑块导航）；
  - 浏览器可视化管理多 WebDAV 节点、一键提交 HF / HTTP / BT（支持拖拽上传 `.torrent`）任务、实时查看磁盘余量与流式日志、一键刷新 TrackersList / 恢复防火墙；
  - 零第三方 Web 框架依赖（纯 Python 标准库，内存占用约 15 MB），内置 PBKDF2-SHA256 密码登录与 `systemd` 一键常驻服务。

---

## 一键部署（Linux VPS）

支持 Debian / Ubuntu / CentOS / Rocky / AlmaLinux / Alpine / Arch：

```bash
curl -fsSL https://raw.githubusercontent.com/Johnsheng1/hfsync/main/deploy.sh | sudo bash
```

或手动克隆后运行部署脚本：

```bash
git clone https://github.com/Johnsheng1/hfsync.git
cd hfsync
sudo bash deploy.sh
```

部署脚本会自动安装 `aria2`、`python3` 及依赖，创建全局命令 `/usr/local/bin/hfsync`，并提示启动交互式配置向导。

---

## 交互式配置向导

首次使用直接运行向导，按提示即可完成多 WebDAV 节点配置（含连通性测试）、HF Token/镜像、BT 防 Abuse 出口与 TrackersList 初始化：

```bash
hfsync wizard
# 等价别名：
hfsync init
```

配置文件保存在 `~/.config/hfsync/config.json`（权限自动设为 `600`）。

---

## 日常使用指南

### 1. 管理多个 WebDAV 节点

```bash
# 添加节点
hfsync dav add main --url https://dav.example.com/dav --user admin --pass 'your_pass' --remote-base /models --default
hfsync dav add backup --url https://backup.example.com/dav --user user --pass 'pass2' --remote-base /archive

# 查看节点 / 测试连通性
hfsync dav list
hfsync dav test

# 设置默认上传节点（支持一次选多个或 all）
hfsync dav set-default main backup

# 删除节点
hfsync dav remove backup
```

### 2. 一键后台同步（自动识别 HF / HTTP 直链 / BT 磁力）

```bash
# Hugging Face 仓库（默认存入 <remote_base>/<项目名>）
hfsync https://huggingface.co/Qwen/Qwen2.5-7B-Instruct
hfsync Qwen/Qwen2.5-7B-Instruct -d main,backup

# 任意 HTTP/HTTPS 直链多线程下载 -> 上传 -> 即删
hfsync https://releases.ubuntu.com/24.04/ubuntu-24.04-live-server-amd64.iso -d main
hfsync http https://example.com/a.tar.gz https://example.com/b.tar.gz --name pack -d all -H "Authorization: Bearer xxx"
hfsync dl --url-file urls.txt --name batch -d main

# 低磁盘 BT / 磁力分批下载上传
hfsync bt "magnet:?xt=urn:btih:..." -d main,backup
hfsync bt /path/to/file.torrent -d main --bt-interface warp
```

### 3. BT 防 Abuse 出口、单栈 IPv4/IPv6 隔离与自动恢复

在双栈网卡（同时拥有 IPv4 和 IPv6）上，可以通过 `--ip-mode` 单独禁用 IPv4 或 IPv6：
- `dual`（默认）：IPv4 + IPv6 双栈；
- `ipv6`：**仅走 IPv6（彻底禁止 IPv4）**，自动关闭 IPv4 DHT、过滤纯 IPv4 Tracker、绑定网卡全局 IPv6 地址，并在 Linux root 下启用专属用户 `hfsync-bt` 的临时 `iptables` 规则链 `HFSYNC_BT_GUARD` 拦截 IPv4 出站（不影响 SSH、WebDAV 上传或任何其他服务）；
- `ipv4`：**仅走 IPv4（彻底禁止 IPv6）**，关闭 IPv6/DHT6 并启用临时 `ip6tables` 规则链 `HFSYNC_BT_GUARD`。

**自动恢复机制**：规则链仅在 `aria2c` 下载期间生效，下载结束、发生异常、`Ctrl+C` / `SIGTERM` 或进程退出时自动撤销并删除 `HFSYNC_BT_GUARD` 链；即使极端情况下进程被 `kill -9`，也可随时运行 `hfsync bt restore` 一键清理（且规则不落盘，重启亦自动恢复）。

```bash
# 保存默认 BT 出口与仅 IPv6 模式（自动启用内核隔离 + 自动恢复）
hfsync bt config \
  --interface eth0 \
  --ip-mode ipv6 \
  --strict-ip true \
  --require-egress true \
  --require-crypto true \
  --tracker-preset best

# 临时单次覆盖为仅 IPv4 或仅 IPv6
hfsync bt "magnet:?xt=urn:btih:..." --bt-interface eth0 --ip-mode ipv6
hfsync bt "magnet:?xt=urn:btih:..." --bt-interface warp --ip-mode ipv4

# 手动检查/清理防火墙规则（正常退出会自动清理，无需手动执行）
hfsync bt restore

# 手动刷新并查看 trackerslist.com 的 Tracker 列表
hfsync bt trackers --preset best --refresh
```

### 4. 后台任务监控与管理

```bash
hfsync status                # 查看所有后台任务状态、PID、磁盘余量与最新进度
hfsync logs                  # 实时跟踪最新任务日志（也可 hfsync logs <任务名>）
hfsync stop [任务名]         # 优雅停止后台任务并自动清理临时文件
```

> 如需临时在前台运行，在 `pull` / `http` / `bt pull` 后加上 `-f`（`--foreground`）；如需仅预览文件列表，加上 `--dry-run`。

---

### 5. 常驻 Liquid Glass WebUI 面板

```bash
# 临时前台启动 WebUI（默认端口 8765，首次自动生成随机密码）
hfsync web --port 8765

# 一键安装为 systemd 开机自启常驻服务（推荐）
sudo hfsync web install-service --port 8765 --user admin --password '你的强密码'

# 随时修改 WebUI 登录密码
hfsync web password '新密码'
```

---

## 项目结构

```text
hfsync/
├── hfsync.py          # 全局统一 CLI（dav / pull / http / bt / web / wizard / status / logs / stop）
├── webui.py           # 轻量常驻 WebUI 后端服务（PBKDF2 认证 + REST API + systemd 安装器）
├── webui_assets/
│   └── index.html     # Liquid Glass 液态玻璃前端面板（零构建、四套光效主题）
├── wizard.py          # 交互式初始化配置向导
├── deploy.sh          # Linux VPS 一键部署脚本
├── install.sh         # 本地快速软链安装脚本
├── main.py            # Hugging Face 同步底层入口
├── transfer.py        # HF aria2c 流水线 + 零磁盘流式直传 + 多 WebDAV 并发引擎
├── http_transfer.py   # 通用 HTTP/HTTPS 多线程下载 + 多 WebDAV 上传引擎
├── bt_transfer.py     # 无头 BitComet (bitcometd) + aria2 切片双引擎 BT 自动上传
├── bitcomet_client.py # BitComet WebUI v2 JSON API (RNCryptor v3 认证 + Tracker 注入)
├── bt_egress_guard.py # 双栈单协议 IPv4/IPv6 防火墙隔离与自动恢复引擎
├── trackers.py        # trackerslist.com 自动拉取、镜像回退与缓存模块
├── hf_client.py       # Hugging Face Hub REST API 与 302 鉴权剥离客户端
├── webdav_client.py   # WebDAV 客户端（递归 MKCOL / HEAD+PROPFIND / 流式 PUT）
├── config.py          # 配置数据结构
├── test_transfer.py   # HF 同步端到端测试
└── test_features.py   # 多 WebDAV / HTTP / BT / Trackers 端到端测试
```

## 运行测试

```bash
python3 -m unittest test_transfer.py test_features.py -v
```

## License

[MIT](LICENSE)
