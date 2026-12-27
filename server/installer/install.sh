#!/usr/bin/env bash
set -euo pipefail

REPO_SLUG="${UPN_REPO_SLUG:-dashbehrad/UPN-Core}"
REPO_URL="${UPN_REPO_URL:-https://github.com/${REPO_SLUG}.git}"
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

case "$(uname -m)" in
  x86_64) UPN_ARCH="amd64" ;;
  aarch64|arm64) UPN_ARCH="arm64" ;;
  *) echo "Error: Unsupported architecture '$(uname -m)'." >&2; exit 1 ;;
esac

id -u upn >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin upn
mkdir -p /etc/upn/certs
chown -R upn:upn /etc/upn
chmod 0750 /etc/upn

echo "Pre-flight checks passed for ${DISTRO_ID} ${VERSION_ID:-unknown} (${UPN_ARCH})."

install_native_release() {
  WORK_DIR="$(mktemp -d /tmp/upn-core-install.XXXXXX)"
  local base_url="https://github.com/${REPO_SLUG}/releases/latest/download"
  local raw_url="https://raw.githubusercontent.com/${REPO_SLUG}/${REPO_BRANCH}"

  echo "Downloading native Linux binaries (${UPN_ARCH})..."
  if ! curl -fsSL "${base_url}/upnd-linux-${UPN_ARCH}" -o "${WORK_DIR}/upnd"; then
    return 1
  fi
  if ! curl -fsSL "${base_url}/upn-linux-${UPN_ARCH}" -o "${WORK_DIR}/upn"; then
    return 1
  fi

  install -m 0755 "${WORK_DIR}/upnd" "${INSTALL_BIN_DIR}/upnd"
  install -m 0755 "${WORK_DIR}/upn" "${INSTALL_BIN_DIR}/upn"

  if curl -fsSL "${raw_url}/server/service/upn-server.service" -o "${WORK_DIR}/upn-server.service"; then
    install -m 0644 "${WORK_DIR}/upn-server.service" /etc/systemd/system/upn-server.service
    systemctl daemon-reload
    systemctl try-restart upn-server >/dev/null 2>&1 || true
  fi

  # UPN2 raw tunnel mode needs the ip tool and a NAT backend on the server.
  if ! command -v ip >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y -qq iproute2) >/dev/null 2>&1 || true
  fi
  if ! command -v iptables >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y -qq iptables) >/dev/null 2>&1 || true
  fi

  return 0
}

install_from_source() {
  WORK_DIR="$(mktemp -d /tmp/upn-core-install.XXXXXX)"

  echo "Prebuilt release not found; building native binaries from source via apt..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl git ca-certificates build-essential pkg-config libssl-dev golang-go cargo rustc >/dev/null

  echo "Cloning UPN-Core (${REPO_BRANCH})..."
  git clone --depth=1 --single-branch --branch "${REPO_BRANCH}" "${REPO_URL}" "${WORK_DIR}/src"

  echo "Building upnd (Go Core)..."
  (cd "${WORK_DIR}/src/core/go" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "${INSTALL_BIN_DIR}/upnd" ./cmd/upnd)
  chmod 0755 "${INSTALL_BIN_DIR}/upnd"

  echo "Building upn (CLI/TUI)..."
  (cd "${WORK_DIR}/src" && cargo build --release --package upn-terminal)
  install -m 0755 "${WORK_DIR}/src/target/release/upn" "${INSTALL_BIN_DIR}/upn"

  if [[ -f "${WORK_DIR}/src/server/service/upn-server.service" ]]; then
    install -m 0644 "${WORK_DIR}/src/server/service/upn-server.service" /etc/systemd/system/upn-server.service
    systemctl daemon-reload
  fi
}

if ! install_native_release; then
  install_from_source
fi

if [[ -t 0 ]]; then
  echo "Launching UPN server setup wizard..."
  "${INSTALL_BIN_DIR}/upn" server install
else
  echo ""
  echo "UPN binaries installed to ${INSTALL_BIN_DIR}."
  echo "Next step: run 'sudo upn server install' to complete the 3-step setup."
fi
