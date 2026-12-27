#!/usr/bin/env bash
set -euo pipefail

REPO_URL="${UPN_REPO_URL:-https://github.com/dashbehrad/UPN-Core.git}"
REPO_BRANCH="${UPN_REPO_BRANCH:-main}"
INSTALL_BIN_DIR="/usr/local/bin"
WORK_DIR=""

cleanup() {
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
}
trap cleanup EXIT

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: UPN server installer must be run as root (try: curl -fsSL ... | sudo bash)." >&2
  exit 1
fi

if [[ ! -r /etc/os-release ]]; then
  echo "Error: /etc/os-release not found." >&2
  exit 1
fi

# shellcheck disable=SC1091
source /etc/os-release
DISTRO_ID="${ID,,}"

if [[ "${DISTRO_ID}" != "ubuntu" && "${DISTRO_ID}" != "debian" ]]; then
  echo "Error: Unsupported OS '${DISTRO_ID}'. UPN server supports ONLY Ubuntu and Debian." >&2
  exit 1
fi

if [[ ! -d /run/systemd/system ]]; then
  echo "Error: systemd is not active on this host." >&2
  exit 1
fi

if [[ ! -c /dev/net/tun ]]; then
  echo "Error: /dev/net/tun device is missing." >&2
  exit 1
fi

id -u upn >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin upn
mkdir -p /etc/upn/certs
chown -R upn:upn /etc/upn
chmod 0750 /etc/upn

echo "Pre-flight checks passed for ${DISTRO_ID} ${VERSION_ID:-unknown}."

install_from_source() {
  WORK_DIR="$(mktemp -d /tmp/upn-core-install.XXXXXX)"

  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl git ca-certificates build-essential pkg-config libssl-dev >/dev/null

  if ! command -v go >/dev/null 2>&1; then
    echo "Installing Go via apt..."
    apt-get install -y -qq golang-go >/dev/null || true
  fi

  if ! command -v go >/dev/null 2>&1; then
    local arch go_arch go_ver
    arch="$(uname -m)"
    case "${arch}" in
      x86_64) go_arch="amd64" ;;
      aarch64|arm64) go_arch="arm64" ;;
      *) echo "Error: Unsupported architecture '${arch}'." >&2; exit 1 ;;
    esac

    go_ver="$(curl -fsSL "https://go.dev/VERSION?m=text" | head -n1 | tr -d '\r\n')"
    if [[ -z "${go_ver}" ]]; then
      echo "Error: Failed to resolve latest Go version from go.dev." >&2
      exit 1
    fi

    echo "Installing ${go_ver}..."
    if ! curl -fsSL "https://dl.google.com/go/${go_ver}.linux-${go_arch}.tar.gz" -o "${WORK_DIR}/go.tar.gz"; then
      curl -fsSL "https://go.dev/dl/${go_ver}.linux-${go_arch}.tar.gz" -o "${WORK_DIR}/go.tar.gz"
    fi
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "${WORK_DIR}/go.tar.gz"
    export PATH="/usr/local/go/bin:${PATH}"
  fi

  if ! command -v cargo >/dev/null 2>&1; then
    echo "Installing Rust toolchain via apt..."
    apt-get install -y -qq cargo rustc >/dev/null || true
  fi

  if ! command -v cargo >/dev/null 2>&1; then
    echo "Installing Rust toolchain via rustup..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal >/dev/null 2>&1
    # shellcheck disable=SC1091
    source "${HOME}/.cargo/env"
  fi

  echo "Cloning UPN-Core (${REPO_BRANCH})..."
  git clone --depth=1 --single-branch --branch "${REPO_BRANCH}" "${REPO_URL}" "${WORK_DIR}/src"

  echo "Building upnd (Go Core)..."
  (cd "${WORK_DIR}/src/core/go" && go build -ldflags="-s -w" -o "${INSTALL_BIN_DIR}/upnd" ./cmd/upnd)
  chmod 0755 "${INSTALL_BIN_DIR}/upnd"

  echo "Building upn (CLI/TUI)..."
  (cd "${WORK_DIR}/src" && cargo build --release --package upn-terminal)
  install -m 0755 "${WORK_DIR}/src/target/release/upn" "${INSTALL_BIN_DIR}/upn"

  if [[ -f "${WORK_DIR}/src/server/service/upn-server.service" ]]; then
    install -m 0644 "${WORK_DIR}/src/server/service/upn-server.service" /etc/systemd/system/upn-server.service
    systemctl daemon-reload
  fi
}

if [[ ! -x "${INSTALL_BIN_DIR}/upnd" || ! -x "${INSTALL_BIN_DIR}/upn" ]]; then
  install_from_source
fi

echo "Launching UPN server setup wizard..."
if [[ -t 0 ]]; then
  "${INSTALL_BIN_DIR}/upn" server install
elif [[ -r /dev/tty ]]; then
  "${INSTALL_BIN_DIR}/upn" server install </dev/tty
else
  echo "UPN binaries installed to ${INSTALL_BIN_DIR}. Run 'sudo upn server install' in an interactive terminal to complete configuration."
fi
