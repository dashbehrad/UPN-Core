#!/usr/bin/env bash
set -Eeuo pipefail

REPO_SLUG="${UPN_REPO_SLUG:-dashbehrad/UPN-Core}"
REPO_URL="${UPN_REPO_URL:-https://github.com/${REPO_SLUG}.git}"
# Review M19: there is no default branch for source builds. A source build is
# opt-in (UPN_ALLOW_SOURCE_BUILD=1) and must be pinned with UPN_SOURCE_REF to a
# release tag (e.g. v1.0) or a full 40-character commit hash; moving branch
# names such as "main" are refused.
ALLOW_SOURCE_BUILD="${UPN_ALLOW_SOURCE_BUILD:-0}"
SOURCE_REF="${UPN_SOURCE_REF:-}"
INSTALL_BIN_DIR="/usr/local/bin"
SERVICE_PATH="/etc/systemd/system/upn-server.service"
WORK_DIR=""
BACKUP_DIR=""
SOURCE_BUILD_REQUIRED=0
declare -a INSTALL_TARGETS=()

if [[ -n "${UPN_RELEASE_TAG:-}" ]]; then
  RELEASE_ASSET_BASE="${UPN_RELEASE_BASE_URL:-https://github.com/${REPO_SLUG}/releases/download/${UPN_RELEASE_TAG}}"
else
  RELEASE_ASSET_BASE="${UPN_RELEASE_BASE_URL:-https://github.com/${REPO_SLUG}/releases/latest/download}"
fi

cleanup() {
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
  if [[ -n "${BACKUP_DIR}" && -d "${BACKUP_DIR}" ]]; then
    rm -rf "${BACKUP_DIR}"
  fi
}
trap cleanup EXIT

rollback_install() {
  local entry dest backup
  if [[ ${#INSTALL_TARGETS[@]} -eq 0 ]]; then
    return 0
  fi
  for entry in "${INSTALL_TARGETS[@]}"; do
    dest="${entry%%|*}"
    backup="${entry#*|}"
    if [[ -n "${backup}" && -f "${backup}" ]]; then
      cp -p "${backup}" "${dest}"
    else
      rm -f "${dest}"
    fi
  done
  INSTALL_TARGETS=()
  echo "Installation failed; UPN-owned files were rolled back." >&2
}

# Atomically install a verified file. The previous file is kept in BACKUP_DIR
# so a failure later in the same run restores the system to its prior state.
install_file_atomic() {
  local src="$1" dest="$2" mode="$3"
  local backup="" tmp
  if [[ -z "${BACKUP_DIR}" ]]; then
    BACKUP_DIR="$(mktemp -d /tmp/upn-install-backup.XXXXXX)"
  fi
  if [[ -e "${dest}" ]]; then
    backup="${BACKUP_DIR}/$(printf '%s' "${dest}" | tr '/' '_')"
    cp -p "${dest}" "${backup}"
  fi
  tmp="${dest}.upn-new.$$"
  install -m "${mode}" "${src}" "${tmp}"
  mv -f "${tmp}" "${dest}"
  INSTALL_TARGETS+=("${dest}|${backup}")
}

fail_install() {
  local line="$1" rc=$?
  trap - ERR
  echo "Error: installation failed at line ${line} (exit ${rc})." >&2
  rollback_install
  exit "${rc}"
}
trap 'fail_install "$LINENO"' ERR

verify_asset() {
  local file="$1" name="$2" manifest="$3"
  local expected actual
  expected="$(awk -v n="${name}" '$2 == n { print $1; exit }' "${manifest}")"
  if [[ -z "${expected}" ]]; then
    echo "Error: ${name} is not listed in the release checksums manifest." >&2
    return 1
  fi
  actual="$(sha256sum "${file}" | awk '{ print $1 }')"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "Error: checksum mismatch for ${name} (expected ${expected}, got ${actual})." >&2
    return 1
  fi
  echo "Verified ${name} (sha256 ${actual:0:16}...)"
}

# A source build must be pinned: a release tag (vX.Y or vX.Y.Z) or a full
# 40-character commit hash. Anything else (a branch name, "HEAD", a short
# hash) is refused because it would build whatever the branch points at today.
validate_source_ref() {
  local ref="$1"
  if [[ -z "${ref}" ]]; then
    echo "Error: source builds require UPN_SOURCE_REF to be pinned to a release tag (e.g. v1.0) or a full 40-character commit hash." >&2
    return 1
  fi
  if [[ "${ref}" =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?(-[0-9A-Za-z.]+)?$ || "${ref}" =~ ^[0-9a-f]{40}$ ]]; then
    return 0
  fi
  echo "Error: UPN_SOURCE_REF='${ref}' is not a pinned release tag (vX.Y[.Z]) or a full 40-character commit hash; branch names and moving refs are refused for source builds." >&2
  return 1
}
# Optional detached signature over checksums.txt. Enable by providing a URL to
# an armored public key in UPN_RELEASE_GPG_KEY; the release asset must include
# checksums.txt.sig (the release workflow signs it when the repository secret
# UPN_RELEASE_GPG_PRIVATE_KEY is configured).
verify_manifest_signature() {
  local manifest="$1"
  if [[ -z "${UPN_RELEASE_GPG_KEY:-}" ]]; then
    echo "Note: checksums.txt signature verification not configured (UPN_RELEASE_GPG_KEY unset)."
    return 0
  fi
  if ! command -v gpg >/dev/null 2>&1; then
    echo "Error: UPN_RELEASE_GPG_KEY is set but gpg is not installed." >&2
    return 1
  fi
  local sig="${WORK_DIR}/checksums.txt.sig" keyring="${WORK_DIR}/upn-release-key.gpg"
  if ! curl -fsSL "${RELEASE_ASSET_BASE}/checksums.txt.sig" -o "${sig}"; then
    echo "Error: release signature checksums.txt.sig is missing." >&2
    return 1
  fi
  if [[ "${UPN_RELEASE_GPG_KEY}" == http*://* ]]; then
    curl -fsSL "${UPN_RELEASE_GPG_KEY}" -o "${keyring}"
  else
    cp "${UPN_RELEASE_GPG_KEY}" "${keyring}"
  fi
  gpg --batch --yes --no-default-keyring --keyring "${keyring}" --import "${keyring}" >/dev/null 2>&1 \
    || { echo "Error: failed to import release signing key." >&2; return 1; }
  if ! gpg --batch --yes --no-default-keyring --keyring "${keyring}" --verify "${sig}" "${manifest}" >/dev/null 2>&1; then
    echo "Error: checksums.txt signature verification failed." >&2
    return 1
  fi
  echo "Verified checksums.txt signature."
}

# ---------------------------------------------------------------------------
# Bootstrap authenticity: refuse piped execution and verify this script when
# it was downloaded outside of a git checkout.
# ---------------------------------------------------------------------------
SELF_PATH="${BASH_SOURCE[0]:-}"
if [[ -z "${SELF_PATH}" || ! -f "${SELF_PATH}" ]]; then
  cat >&2 <<'EOF'
Error: refusing to run an unverified piped installer (curl ... | sudo bash).

Use the verified release flow instead:
  1. Download the installer and checksums manifest for a release tag:
       curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/install.sh
       curl -fsSLO https://github.com/dashbehrad/UPN-Core/releases/latest/download/checksums.txt
  2. Verify the installer:
       sha256sum --ignore-missing -c checksums.txt
  3. Review it, then run:
       sudo bash install.sh
EOF
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${SELF_PATH}")" && pwd)"
if ! git -C "${SCRIPT_DIR}/../.." rev-parse --git-dir >/dev/null 2>&1; then
  if [[ "${UPN_SKIP_SELF_CHECK:-0}" != "1" ]]; then
    SELF_MANIFEST="$(mktemp /tmp/upn-installer-manifest.XXXXXX)"
    if ! curl -fsSL "${RELEASE_ASSET_BASE}/checksums.txt" -o "${SELF_MANIFEST}"; then
      rm -f "${SELF_MANIFEST}"
      echo "Error: could not fetch the release checksum manifest to verify this installer." >&2
      echo "Download a release installer together with checksums.txt, or set UPN_SKIP_SELF_CHECK=1 only if you trust this copy." >&2
      exit 1
    fi
    if ! verify_asset "${SELF_PATH}" "install.sh" "${SELF_MANIFEST}"; then
      rm -f "${SELF_MANIFEST}"
      echo "Error: installer does not match the published release checksum. Aborting." >&2
      exit 1
    fi
    rm -f "${SELF_MANIFEST}"
  else
    echo "Warning: installer self-verification skipped by UPN_SKIP_SELF_CHECK=1." >&2
  fi
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Error: UPN server installer must be run as root (try: sudo bash install.sh)." >&2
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
  modprobe tun >/dev/null 2>&1 || true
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

echo "Pre-flight checks passed for ${DISTRO_ID} ${VERSION_ID:-unknown} (${UPN_ARCH})."

install_service_unit() {
  local unit_src="$1"
  install_file_atomic "${unit_src}" "${SERVICE_PATH}" 0644
  systemctl daemon-reload
  systemctl try-restart upn-server >/dev/null 2>&1 || true
}

ensure_service_identity_and_paths() {
  if ! getent group upn >/dev/null 2>&1; then
    groupadd --system upn
  fi
  if ! id -u upn >/dev/null 2>&1; then
    useradd --system --gid upn --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin upn
  else
    usermod --gid upn upn
  fi

  mkdir -p /etc/upn/certs
  apply_upn_permissions

  # Load the tun module at boot so /dev/net/tun exists before the tmpfiles
  # rule below and the upn-server unit run.
  mkdir -p /etc/modules-load.d
  printf '%s\n' 'tun' > "${WORK_DIR}/upn-tun.conf"
  install_file_atomic "${WORK_DIR}/upn-tun.conf" /etc/modules-load.d/upn-tun.conf 0644
  modprobe tun >/dev/null 2>&1 || true

  mkdir -p /etc/tmpfiles.d
  printf '%s\n' 'z /dev/net/tun 0660 root upn -' > "${WORK_DIR}/upn.conf"
  install_file_atomic "${WORK_DIR}/upn.conf" /etc/tmpfiles.d/upn.conf 0644
  if ! systemd-tmpfiles --create /etc/tmpfiles.d/upn.conf; then
    chown root:upn /dev/net/tun && chmod 0660 /dev/net/tun
  fi
}

# upnd runs as user/group upn and reads server.json and clients.json, and
# persists its WebRTC identity and DTLS certificate/pin in /etc/upn/certs
# (UPN is WebRTC-only since 1.0: no legacy TLS certificate or server.pin is
# generated). Files created by the root-run wizard must therefore belong to
# root:upn, not root:root.
apply_upn_permissions() {
  [[ -d /etc/upn ]] || return 0
  chown -R root:upn /etc/upn
  find /etc/upn -type d -exec chmod 0750 {} +
  find /etc/upn -type f -exec chmod 0640 {} +
  # upnd runs as the upn user and persists its generated WebRTC DTLS
  # certificate, identity key and pin in /etc/upn/certs, so the group needs
  # write access there.
  chmod 0770 /etc/upn/certs
}

# WebRTC carries all tunnel traffic over UDP, and the Go core sizes its
# sockets for it: the listener and client call SetReadBuffer(4 MiB) and
# SetWriteBuffer(1 MiB) (core/go/internal/webrtc/settings.go, values 4 MiB /
# 1 MiB). Linux caps SO_RCVBUF/SO_SNDBUF at net.core.rmem_max/wmem_max (and
# doubles the requested value), so both limits are raised to 4 MiB in a
# sysctl drop-in. Idempotent: the file is replaced atomically with the same
# content on every install/update, then applied with sysctl -p. Where
# /etc/sysctl.d is missing, or sysctl cannot write /proc/sys (containers,
# read-only /proc/sys), it warns and the install continues with the kernel's
# default buffer limits; SetReadBuffer/SetWriteBuffer failures are not fatal
# to upnd either.
ensure_udp_socket_buffers() {
  local dropin="/etc/sysctl.d/99-upn.conf"
  local src
  if [[ ! -d /etc/sysctl.d ]]; then
    echo "Note: /etc/sysctl.d not found; skipping UDP socket buffer tuning (net.core.rmem_max/wmem_max)."
    return 0
  fi
  if [[ -z "${WORK_DIR:-}" || ! -d "${WORK_DIR}" ]]; then
    WORK_DIR="$(mktemp -d /tmp/upn-core-install.XXXXXX)"
  fi
  src="${WORK_DIR}/upn-sysctl.conf"
  printf '%s\n' \
    '# UPN: WebRTC UDP socket buffers (SetReadBuffer 4 MiB, SetWriteBuffer 1 MiB).' \
    'net.core.rmem_max=4194304' \
    'net.core.wmem_max=4194304' > "${src}"
  install_file_atomic "${src}" "${dropin}" 0644 || true
  # install_file_atomic does not report a failed install/mv itself, so check
  # the drop-in really carries both limits before applying it.
  if ! grep -q '^net.core.rmem_max=4194304$' "${dropin}" 2>/dev/null ||
     ! grep -q '^net.core.wmem_max=4194304$' "${dropin}" 2>/dev/null; then
    echo "Warning: could not write ${dropin}; UDP socket buffer limits were not raised." >&2
    return 0
  fi
  if command -v sysctl >/dev/null 2>&1 && sysctl -p "${dropin}" >/dev/null 2>&1; then
    echo "UDP socket buffers: ${dropin} applied (net.core.rmem_max=4194304, net.core.wmem_max=4194304)."
  else
    echo "Warning: ${dropin} was written but sysctl could not apply it (read-only /proc/sys or missing sysctl); UDP socket buffer limits may stay at the kernel default." >&2
  fi
  return 0
}

ensure_runtime_tools() {
  # UPN2 raw tunnel mode needs the ip tool and a NAT backend on the server.
  if ! command -v ip >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y -qq iproute2) >/dev/null 2>&1 || true
  fi
  if ! command -v iptables >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y -qq iptables) >/dev/null 2>&1 || true
  fi
  # WebRTC hardening (M6) installs an IPv6 guard on the tunnel interface
  # (ip6tables, or nft) and an MSS clamp (iptables TCPMSS, or nft). ip6tables
  # ships with the iptables package; nft is the fallback on kernels without
  # the xt_TCPMSS target. A missing tool only skips the rule, not upnd.
  if ! command -v ip6tables >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y -qq iptables) >/dev/null 2>&1 || true
  fi
  if ! command -v nft >/dev/null 2>&1; then
    (apt-get update -qq && apt-get install -y -qq nftables) >/dev/null 2>&1 || true
  fi
  # Raw IPv4 tunnels (UPN2 / UPN2U) need IPv4 forwarding on the server.
  if [[ -d /etc/sysctl.d ]]; then
    echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-upn-forward.conf
  fi
  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true
  ensure_udp_socket_buffers
}

# Smart TUN: server.json may carry "handshake_mtu", the DTLS handshake MTU of
# the WebRTC listeners (32..1200). A new configuration written by the setup
# wizard includes "handshake_mtu": 64; a config written by hand should carry
# the same line (unset keeps pion's 1200 default, which works with every
# client but does not fragment the server's handshake flight as much).
# An existing server.json without the key (for example from a release before
# Smart TUN) gets it added here once, on install and on update. A value that
# is already present is never overwritten, and the file keeps its owner and
# mode (root:upn 0640).
ensure_handshake_mtu() {
  local cfg="/etc/upn/server.json" tmp
  [[ -f "${cfg}" ]] || return 0
  if grep -q '"handshake_mtu"' "${cfg}" 2>/dev/null; then
    return 0
  fi
  tmp="${cfg}.upn-new.$$"
  if command -v python3 >/dev/null 2>&1; then
    if ! python3 - "${cfg}" "${tmp}" <<'PY'
import json
import sys

src, dst = sys.argv[1], sys.argv[2]
with open(src, "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict):
    raise SystemExit(1)
data["handshake_mtu"] = 64
with open(dst, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
    then
      rm -f "${tmp}"
      echo "Warning: could not add handshake_mtu to ${cfg}; the server keeps the default (1200)." >&2
      return 0
    fi
  else
    if ! sed 's/^{/{\n  "handshake_mtu": 64,/' "${cfg}" > "${tmp}"; then
      rm -f "${tmp}"
      echo "Warning: could not add handshake_mtu to ${cfg}; the server keeps the default (1200)." >&2
      return 0
    fi
  fi
  chown root:upn "${tmp}" 2>/dev/null || true
  chmod 0640 "${tmp}"
  mv -f "${tmp}" "${cfg}"
  echo "Enabled Smart TUN handshake fragmentation on the server (handshake_mtu 64 in ${cfg})."
  return 0
}

install_native_release() {
  WORK_DIR="$(mktemp -d /tmp/upn-core-install.XXXXXX)"
  local manifest="${WORK_DIR}/checksums.txt"

  echo "Fetching release checksum manifest..."
  if ! curl -fsSL "${RELEASE_ASSET_BASE}/checksums.txt" -o "${manifest}"; then
    # Review M19: fail closed. A blocked or missing manifest must never turn
    # into an unverified build from a moving branch running as root.
    if [[ "${ALLOW_SOURCE_BUILD}" == "1" ]]; then
      echo "No published checksum manifest found; UPN_ALLOW_SOURCE_BUILD=1 is set, so a pinned source build will be attempted." >&2
      SOURCE_BUILD_REQUIRED=1
      return 0
    fi
    echo "Error: could not download the release checksum manifest (${RELEASE_ASSET_BASE}/checksums.txt)." >&2
    echo "Refusing to install an unverified build. Check the network or proxy and retry, or opt in" >&2
    echo "to a source build pinned to a release tag or commit:" >&2
    echo "  sudo UPN_ALLOW_SOURCE_BUILD=1 UPN_SOURCE_REF=v1.0 bash install.sh" >&2
    return 1
  fi
  verify_manifest_signature "${manifest}"

  local upnd_asset="upnd-linux-${UPN_ARCH}"
  local upn_asset="upn-linux-${UPN_ARCH}"

  echo "Downloading native Linux release binaries (${UPN_ARCH})..."
  curl -fsSL "${RELEASE_ASSET_BASE}/${upnd_asset}" -o "${WORK_DIR}/upnd" || {
    echo "Error: failed to download ${upnd_asset}." >&2
    return 1
  }
  curl -fsSL "${RELEASE_ASSET_BASE}/${upn_asset}" -o "${WORK_DIR}/upn" || {
    echo "Error: failed to download ${upn_asset}." >&2
    return 1
  }
  curl -fsSL "${RELEASE_ASSET_BASE}/upn-server.service" -o "${WORK_DIR}/upn-server.service" || {
    echo "Error: failed to download upn-server.service." >&2
    return 1
  }

  # Nothing on the system is modified until every asset has been verified.
  verify_asset "${WORK_DIR}/upnd" "${upnd_asset}" "${manifest}"
  verify_asset "${WORK_DIR}/upn" "${upn_asset}" "${manifest}"
  verify_asset "${WORK_DIR}/upn-server.service" "upn-server.service" "${manifest}"

  ensure_service_identity_and_paths

  install_file_atomic "${WORK_DIR}/upnd" "${INSTALL_BIN_DIR}/upnd" 0755
  install_file_atomic "${WORK_DIR}/upn" "${INSTALL_BIN_DIR}/upn" 0755
  install_service_unit "${WORK_DIR}/upn-server.service"
  ensure_runtime_tools
  ensure_handshake_mtu
  if systemctl is-active --quiet upn-server 2>/dev/null; then
    systemctl restart upn-server || true
  fi
  return 0
}

install_from_source() {
  if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
    rm -rf "${WORK_DIR}"
  fi
  WORK_DIR="$(mktemp -d /tmp/upn-core-install.XXXXXX)"

  echo "Building native binaries from source via apt..."
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl git ca-certificates build-essential pkg-config libssl-dev golang-go cargo rustc >/dev/null

  validate_source_ref "${SOURCE_REF}" || return 1
  echo "Fetching UPN-Core at pinned ref ${SOURCE_REF}..."
  git init -q "${WORK_DIR}/src"
  git -C "${WORK_DIR}/src" remote add origin "${REPO_URL}"
  if ! git -C "${WORK_DIR}/src" fetch --depth=1 origin "${SOURCE_REF}"; then
    echo "Error: could not fetch pinned ref '${SOURCE_REF}' from ${REPO_URL}." >&2
    return 1
  fi
  git -C "${WORK_DIR}/src" checkout -q --detach FETCH_HEAD
  echo "Source build commit: $(git -C "${WORK_DIR}/src" rev-parse HEAD)"
  # The distro Go may be older than go.mod requires (currently go 1.26); say so
  # clearly instead of failing halfway through the build.
  local want_go have_go
  want_go="$(awk '/^go / { print $2; exit }' "${WORK_DIR}/src/core/go/go.mod")"
  have_go="$(go version | awk '{ print $3 }' | sed 's/^go//')"
  case "${have_go}" in
    *.*.*) ;;
    *) have_go="${have_go}.0" ;;
  esac
  if [[ -n "${want_go}" && "$(printf '%s\n%s\n' "${want_go}" "${have_go}" | sort -V | head -n1)" != "${want_go}" ]]; then
    echo "Error: the installed Go (${have_go}) is older than core/go/go.mod requires (${want_go})." >&2
    echo "Install Go ${want_go} or newer and rerun the installer with UPN_ALLOW_SOURCE_BUILD=1 UPN_SOURCE_REF=${SOURCE_REF}." >&2
    return 1
  fi

  ensure_service_identity_and_paths

  echo "Building upnd (Go Core)..."
  (cd "${WORK_DIR}/src/core/go" && CGO_ENABLED=0 go build -ldflags="-s -w" -o "${WORK_DIR}/upnd" ./cmd/upnd)

  echo "Building upn (CLI/TUI)..."
  (cd "${WORK_DIR}/src" && cargo build --release --package upn-terminal)
  install -m 0755 "${WORK_DIR}/src/target/release/upn" "${WORK_DIR}/upn"

  install_file_atomic "${WORK_DIR}/upnd" "${INSTALL_BIN_DIR}/upnd" 0755
  install_file_atomic "${WORK_DIR}/upn" "${INSTALL_BIN_DIR}/upn" 0755
  if [[ -f "${WORK_DIR}/src/server/service/upn-server.service" ]]; then
    install_service_unit "${WORK_DIR}/src/server/service/upn-server.service"
  fi
  ensure_runtime_tools
  ensure_handshake_mtu
}

install_native_release
if [[ "${SOURCE_BUILD_REQUIRED}" -eq 1 ]]; then
  install_from_source
fi

if [[ -t 0 ]]; then
  echo "Launching UPN server setup wizard..."
  if ! "${INSTALL_BIN_DIR}/upn" server install; then
    echo "Warning: server setup wizard did not complete. Binaries remain installed; rerun 'sudo upn server install'." >&2
  else
    # The wizard writes server.json and clients.json as root; make sure the
    # service account can read them even if a write was interrupted.
    apply_upn_permissions
  fi
else
  echo ""
  echo "UPN binaries installed to ${INSTALL_BIN_DIR}."
  if [[ -f /etc/upn/server.json ]]; then
    # Non-interactive run on an already configured server (e.g.
    # `upn server update`): the existing configuration is kept and the
    # wizard is not started, so the server does not need to be re-enrolled.
    echo "Existing server configuration kept (/etc/upn/server.json); the upn-server service was restarted if it was running."
  else
    echo "Next step: run 'sudo upn server install' to complete the 3-step setup."
  fi
fi
