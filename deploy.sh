#!/usr/bin/env bash
set -euo pipefail

# One-click deployment script for hfsync on Linux VPS
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Johnsheng1/hfsync/main/deploy.sh | sudo bash
# Or locally inside a cloned repo:
#   sudo bash deploy.sh

REPO_URL="${HFSYNC_REPO_URL:-https://github.com/Johnsheng1/hfsync.git}"
INSTALL_DIR="${HFSYNC_INSTALL_DIR:-/opt/hfsync}"
BIN_LINK="/usr/local/bin/hfsync"

log()  { printf "\033[1;32m[hfsync]\033[0m %s\n" "$*"; }
warn() { printf "\033[1;33m[warn]\033[0m %s\n" "$*"; }
err()  { printf "\033[1;31m[error]\033[0m %s\n" "$*" >&2; }

if [ "$(id -u)" -ne 0 ]; then
  if command -v sudo >/dev/null 2>&1; then
    SUDO="sudo"
  else
    err "请使用 root 权限运行，或先安装 sudo。"
    exit 1
  fi
else
  SUDO=""
fi

install_bitcomet_linux() {
  if command -v bitcometd >/dev/null 2>&1; then
    log "已检测到 bitcometd: $(command -v bitcometd)"
    return 0
  fi
  if ! command -v apt-get >/dev/null 2>&1; then
    warn "自动安装 BitComet .deb 目前支持 Debian/Ubuntu；其他发行版请从 https://www.bitcomet.com 下载 Linux 版。"
    return 0
  fi
  local arch url_dir deb_name tmp_deb vendored_deb
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64)
      url_dir="https://download.bitcomet.com/linux/x86_64"
      vendored_deb="$(ls "$INSTALL_DIR"/packages/BitComet-*-x86_64.deb 2>/dev/null | sort -V | tail -n 1 || true)"
      ;;
    aarch64|arm64)
      url_dir="https://download.bitcomet.com/linux/arm64"
      vendored_deb="$(ls "$INSTALL_DIR"/packages/BitComet-*-arm64.deb 2>/dev/null | sort -V | tail -n 1 || true)"
      ;;
    *)
      warn "不支持的架构 $arch，跳过 BitComet 自动安装。"
      return 0
      ;;
  esac

  if [ -n "$vendored_deb" ] && [ -f "$vendored_deb" ]; then
    log "使用仓库内锁定版本的无头 BitComet: $(basename "$vendored_deb")"
    if [ -f "$INSTALL_DIR/packages/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
      (cd "$INSTALL_DIR/packages" && sha256sum -c SHA256SUMS --ignore-missing >/dev/null) \
        && log "SHA256 校验通过。" \
        || warn "SHA256 校验未通过，将继续尝试安装..."
    fi
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$vendored_deb" || $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -f -y -qq
  else
    log "正在从 $url_dir/ 查询最新版无头 BitComet (bitcometd)..."
    deb_name="$(curl -fsSL "$url_dir/" | grep -oE 'BitComet-[0-9.]+-[a-zA-Z0-9_]+\.deb' | sort -V | tail -n 1 || true)"
    if [ -z "$deb_name" ]; then
      warn "未能自动获取 BitComet .deb 列表，请稍后手动安装。"
      return 0
    fi
    tmp_deb="/tmp/$deb_name"
    log "正在下载并安装 $deb_name ..."
    curl -fsSL "$url_dir/$deb_name" -o "$tmp_deb"
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$tmp_deb" || $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -f -y -qq
    rm -f "$tmp_deb"
  fi

  if command -v bitcometd >/dev/null 2>&1; then
    log "无头 BitComet (bitcometd) 安装成功！"
  else
    warn "BitComet 安装完成但未在 PATH 找到 bitcometd。"
  fi
}

install_system_deps() {
  log "正在检测包管理器并安装 aria2 / python3 / git / openssl ..."
  if command -v apt-get >/dev/null 2>&1; then
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get update -qq
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      git curl openssl aria2 python3 python3-requests python3-tqdm python3-cryptography || \
    $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
      git curl openssl aria2 python3 python3-requests python3-tqdm
  elif command -v dnf >/dev/null 2>&1; then
    $SUDO dnf install -y -q epel-release || true
    $SUDO dnf install -y -q git curl aria2 python3 python3-pip
    python3 -m pip install --quiet -r "$INSTALL_DIR/requirements.txt" 2>/dev/null || true
  elif command -v yum >/dev/null 2>&1; then
    $SUDO yum install -y -q epel-release || true
    $SUDO yum install -y -q git curl aria2 python3 python3-pip
  elif command -v apk >/dev/null 2>&1; then
    $SUDO apk add --no-cache git curl aria2 python3 py3-requests py3-tqdm bash
  elif command -v pacman >/dev/null 2>&1; then
    $SUDO pacman -Sy --noconfirm git curl aria2 python python-requests python-tqdm
  else
    warn "未识别的包管理器，请手动确保已安装 git、aria2、python3、requests、tqdm。"
  fi
}

ensure_python_deps() {
  if ! python3 -c "import requests, tqdm" >/dev/null 2>&1; then
    log "正在通过 pip 安装 Python 依赖 (requests, tqdm)..."
    python3 -m pip install --quiet --break-system-packages -r "$INSTALL_DIR/requirements.txt" 2>/dev/null \
      || python3 -m pip install --quiet -r "$INSTALL_DIR/requirements.txt"
  fi
}

deploy_files() {
  # If executed directly from an already-cloned local repo, sync from it or use it
  SCRIPT_DIR=""
  if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  fi

  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/hfsync.py" ] && [ "$SCRIPT_DIR" = "$INSTALL_DIR" ]; then
    log "已在目标目录 $INSTALL_DIR，跳过克隆。"
  elif [ -d "$INSTALL_DIR/.git" ]; then
    log "检测到已安装 $INSTALL_DIR，正在拉取最新代码..."
    $SUDO git -C "$INSTALL_DIR" pull --ff-only
  elif [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/hfsync.py" ]; then
    log "从本地目录 $SCRIPT_DIR 复制到 $INSTALL_DIR ..."
    $SUDO mkdir -p "$INSTALL_DIR"
    $SUDO cp -r "$SCRIPT_DIR"/. "$INSTALL_DIR"/
  else
    log "正在克隆 $REPO_URL 到 $INSTALL_DIR ..."
    $SUDO git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
  fi

  $SUDO chmod +x "$INSTALL_DIR/hfsync.py" "$INSTALL_DIR/main.py" "$INSTALL_DIR/wizard.py" "$INSTALL_DIR/webui.py" "$INSTALL_DIR/install.sh" "$INSTALL_DIR/deploy.sh"
  $SUDO ln -sf "$INSTALL_DIR/hfsync.py" "$BIN_LINK"
  log "已创建全局命令: $BIN_LINK -> $INSTALL_DIR/hfsync.py"
}

main() {
  WITH_BITCOMET=1
  for arg in "$@"; do
    case "$arg" in
      --no-bitcomet) WITH_BITCOMET=0 ;;
      --with-bitcomet) WITH_BITCOMET=1 ;;
    esac
  done

  install_system_deps
  deploy_files
  if [ "$WITH_BITCOMET" -eq 1 ]; then
    install_bitcomet_linux
  fi
  ensure_python_deps

  log "部署完成！版本信息:"
  python3 --version
  aria2c --version | head -n 1

  echo ""
  log "运行 'hfsync wizard' 开始交互式配置，或运行 'hfsync --help' 查看命令帮助。"

  if [ -t 0 ] && [ -t 1 ]; then
    printf "\n是否现在启动交互式配置向导 (hfsync wizard)？ [Y/n]: "
    read -r ans || ans="n"
    if [ -z "$ans" ] || [ "$ans" = "y" ] || [ "$ans" = "Y" ]; then
      exec "$BIN_LINK" wizard
    fi
  fi
}

main "$@"
