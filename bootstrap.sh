#!/usr/bin/env bash
# ==============================================================================
# bootstrap.sh - 远程一键拉取安装引导脚本
# 在新 Debian 13 VPS 上一条命令即可拉起：
#   bash <(curl -fsSL https://raw.githubusercontent.com/zaynlee-Z/vps-init-kit/main/bootstrap.sh)
# ==============================================================================
set -Eeuo pipefail

REPO_URL="${VPSKIT_REPO:-https://github.com/zaynlee-Z/vps-init-kit.git}"
REPO_BRANCH="${VPSKIT_BRANCH:-main}"
INSTALL_DIR="/opt/vps-init-kit"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "[ERR ] 请以 root 身份运行此引导脚本 (sudo bash bootstrap.sh)。" >&2
    exit 1
fi

if ! command -v git >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    echo "[INFO] 正在安装引导所需组件 (git, curl, ca-certificates)..."
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 update -y
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends git curl ca-certificates
fi

if [[ -d "${INSTALL_DIR}/.git" ]]; then
    echo "[INFO] 检测到已有安装目录 ${INSTALL_DIR}，正在拉取最新更新..."
    git -C "$INSTALL_DIR" fetch --depth=1 origin "$REPO_BRANCH"
    git -C "$INSTALL_DIR" reset --hard "origin/${REPO_BRANCH}"
else
    rm -rf "$INSTALL_DIR"
    echo "[INFO] 正在克隆工具箱至 ${INSTALL_DIR} ..."
    git clone --depth=1 -b "$REPO_BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi

chmod +x "${INSTALL_DIR}/vpskit.sh" "${INSTALL_DIR}/bootstrap.sh"
ln -sfn "${INSTALL_DIR}/vpskit.sh" /usr/local/bin/vpskit

echo "[ OK ] 工具箱已就绪，正在启动 vpskit..."
exec "${INSTALL_DIR}/vpskit.sh" "$@"
