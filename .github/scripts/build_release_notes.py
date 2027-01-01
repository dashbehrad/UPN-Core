#!/usr/bin/env python3
"""Render the GitHub release body for a UPN Core release."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

# SHA-256 fingerprint of the stable release signing certificate (CN=UPN).
# Keep in sync with README.md if the release keystore is ever rotated.
ANDROID_CERT_SHA256 = (
    "8D:01:E4:2A:ED:04:78:A2:20:B6:00:29:BF:02:08:1B:"
    "C9:4E:8B:EB:57:CF:DB:38:A8:78:F5:17:AD:23:A4:07"
)

ASSET_DESCRIPTIONS = {
    "UPN-Setup-x64.exe": "Installer — desktop GUI, CLI/TUI, `upnd` core daemon and Wintun driver",
    "upn-linux-amd64": "CLI / TUI client (`x86_64`)",
    "upn-linux-arm64": "CLI / TUI client (`aarch64`)",
    "upnd-linux-amd64": "Core daemon (`x86_64`)",
    "upnd-linux-arm64": "Core daemon (`aarch64`)",
    "install.sh": "One-shot Ubuntu / Debian server installer",
    "upn-server.service": "systemd unit for `upnd` server mode",
}

GROUP_ORDER = [
    "Windows (x64)",
    "Linux client",
    "Ubuntu / Debian server",
    "Android",
    "Other",
]

GROUP_BLURBS = {
    "Windows (x64)": "Desktop app, `upn` CLI/TUI and `upnd` for Windows 10/11 x64.",
    "Linux client": "CLI/TUI plus core daemon, local SOCKS5/HTTP proxy on `127.0.0.1`.",
    "Ubuntu / Debian server": "Installs `upnd`, the `upn` admin CLI, the systemd unit and firewall rules.",
    "Android": "VPN client for Android 8.0+ (API 26+).",
}


def group_for(name: str) -> str:
    if name == "UPN-Setup-x64.exe":
        return "Windows (x64)"
    if name.startswith("UPN-Android-") and name.endswith(".apk"):
        return "Android"
    if name in ("install.sh", "upn-server.service"):
        return "Ubuntu / Debian server"
    if name.startswith(("upn-linux-", "upnd-linux-")):
        return "Linux client"
    return "Other"


def describe(name: str) -> str:
    if name in ASSET_DESCRIPTIONS:
        return ASSET_DESCRIPTIONS[name]
    if group_for(name) == "Android":
        return "Android VPN client (`VpnService` + UPN2 tunnel, Android 8.0+)"
    return "Release file"


def human_size(size: int) -> str:
    if size >= 1024 * 1024:
        return f"{size / (1024 * 1024):.1f} MB"
    if size >= 1024:
        return f"{size / 1024:.0f} KB"
    return f"{size} B"


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_highlights(path: Path | None) -> str:
    if path is None or not path.is_file():
        return ""
    return path.read_text(encoding="utf-8").strip()


def render(
    repo: str,
    tag: str,
    dist: Path,
    notes: str,
    highlights: str = "",
) -> str:
    release_url = f"https://github.com/{repo}/releases/download/{tag}"
    logo_url = f"https://raw.githubusercontent.com/{repo}/{tag}/assets/upn-logo.png"

    assets = sorted(
        path for path in dist.iterdir()
        if path.is_file() and path.name != "checksums.txt"
    )
    groups: dict[str, list[Path]] = {name: [] for name in GROUP_ORDER}
    for path in assets:
        groups[group_for(path.name)].append(path)

    android = next(
        (path.name for path in assets if group_for(path.name) == "Android"),
        None,
    )

    lines: list[str] = [
        '<p align="center">',
        f'  <img src="{logo_url}" alt="UPN" width="128">',
        '</p>',
        '',
        f'<h1 align="center">UPN Core {tag}</h1>',
        '',
        '<p align="center">',
        f'  <img alt="release" src="https://img.shields.io/badge/release-{tag}-2f4858?style=for-the-badge">',
        '  <img alt="platforms" src="https://img.shields.io/badge/platforms-Windows%20%C2%B7%20Linux%20%C2%B7%20Android-0f766e?style=for-the-badge">',
        '  <img alt="license" src="https://img.shields.io/badge/license-Apache--2.0-2f4858?style=for-the-badge">',
        '</p>',
        '',
        '<p align="center"><sub>Encrypted private networking — Go core daemon · Rust desktop &amp; terminal · Android client</sub></p>',
        '',
        '---',
        '',
    ]

    if highlights:
        lines += ['## Highlights in this build', '', highlights, '']

    lines += [
        '## Download',
        '',
    ]

    for group in GROUP_ORDER:
        members = groups[group]
        if not members:
            continue
        lines.append(f'### {group}')
        lines.append('')
        if group in GROUP_BLURBS:
            lines.append(GROUP_BLURBS[group])
            lines.append('')
        lines.append('| File | Component | Size |')
        lines.append('| :--- | :--- | ---: |')
        for path in members:
            lines.append(
                f'| [`{path.name}`]({release_url}/{path.name}) '
                f'| {describe(path.name)} | {human_size(path.stat().st_size)} |'
            )
        lines.append('')

    lines += [
        '## Quick start',
        '',
        '### Windows',
        '',
        'Run `UPN-Setup-x64.exe`. It installs the desktop app, the `upn` CLI/TUI and the `upnd` background daemon. The default connection mode on Windows is **Smart TUN**: the WebRTC tunnel to your own server with its DTLS handshake fragmented/desynced to get past DPI, full speed on the data path and the server IP as the exit. Import your `upn://v2/...` profile, leave the mode on Smart TUN and connect. Settings has a **Smart TUN** card with the strategy (Auto / Split / Disorder / Fake / Junk / Off), handshake MTU (default 64), fake TTL (default 4), junk count (default 0; 3 for Junk), a **Test** button and **Save**. **WebRTC TUN** is the plain tunnel without shaping, and **System Proxy** stays as a fallback. Profiles in the old `upn://v1/...` format are no longer accepted; reissue a v2 profile from your server. Update the server too: Smart TUN works best with `handshake_mtu` set to 64 in `/etc/upn/server.json` (the new `install.sh` adds it).',
        '',
        '### Linux client',
        '',
        'Grab the binaries for your architecture, then:',
        '',
        '```bash',
        'chmod +x upnd-linux-amd64 upn-linux-amd64',
        './upnd-linux-amd64 &',
        './upn-linux-amd64',
        '```',
        '',
        '### Ubuntu / Debian server',
        '',
        'Verified install. The installer checks every file against `checksums.txt` before touching the system, and refuses piped execution:',
        '',
        '```bash',
        f'curl -fsSLO {release_url}/install.sh',
        f'curl -fsSLO {release_url}/checksums.txt',
        'sha256sum --ignore-missing -c checksums.txt',
        'sudo bash install.sh',
        '```',
        '',
    ]

    if android:
        lines += [
            '### Android',
            '',
            f'1. Download [`{android}`]({release_url}/{android}) on the phone and open it from the notification or the Files app.',
            '2. If Android says installs from this source are not allowed, tap **Settings** on the prompt and enable **Allow from this source** (also under **Settings → Apps → Special app access → Install unknown apps**), then open the APK again.',
            '3. If Play Protect shows **Unsafe app blocked** or an unknown-app warning, tap **More details → Install anyway** (some builds offer **Scan app** first; the install continues from that screen either way).',
            '4. Open UPN, go to **Configurations** and import your `upn://v2/...` profile (an old `upn://v1/...` profile shows a message to reissue it from the server), then connect: the default connection mode is **Smart TUN** (WebRTC tunnel + DPI bypass, no root). Its settings (strategy Auto / Split / Disorder / Fake / Junk / Off, handshake MTU, fake TTL, junk count, **Save Smart TUN settings**, **Test**) are in the **Smart TUN** card in Settings. **WebRTC TUN** is the plain tunnel without shaping; **System Proxy** stays as a fallback.',
            '',
            '**Why “unknown source”?** Android only trusts apps installed from Google Play by default. UPN is self-signed and distributed directly from GitHub, so the phone asks you to confirm the install. It is not a defect in the APK: it is signed with the project release key (fingerprint below), has a newer `versionCode` than earlier builds, is not debuggable, and targets API 34. No app code can suppress this system prompt.',
            '',
            '**Upgrading:** builds signed with the current release key install over each other and keep profiles. If a build signed with an earlier random key is installed, export the profile, uninstall the old app, install this APK, then import the profile again.',
            '',
            'Requires a server running `upnd` from this release or newer.',
            '',
        ]

    lines += [
        '## Updating an existing install',
        '',
        '- **Server:** run the installer again (`sudo bash install.sh`); it keeps `/etc/upn` and your client records. Restart with `sudo systemctl restart upnd`.',
        '- **Windows / Linux clients:** install the new release over the old one; profiles and settings are kept.',
        '- **Android:** see the upgrade note above. Profile DNS and the post-connect self-test now use the tunnel gateway, so make sure the server is updated too.',
        '',
        '## Verification',
        '',
        f'Every file is listed in [`checksums.txt`]({release_url}/checksums.txt) (SHA-256). The file provides integrity checks only; it is not cryptographically signed.',
        '',
    ]

    if android:
        lines += [
            f'Android APK signing certificate SHA-256: `{ANDROID_CERT_SHA256}`',
            '',
            'Check it with `apksigner verify --verbose --print-certs ' + android + '`.',
            '',
        ]

    lines += [
        '<details>',
        '<summary>Show SHA-256 checksums</summary>',
        '',
        '```text',
    ]
    for path in assets:
        lines.append(f'{sha256(path)}  {path.name}')
    lines += [
        '```',
        '',
        '</details>',
        '',
    ]

    notes = notes.strip()
    if notes:
        lines += ['---', '', notes, '']
    else:
        lines += [
            '---',
            '',
            '## What\'s changed',
            '',
            f'See the [commit history](https://github.com/{repo}/commits/{tag}) for {tag}.',
            '',
        ]

    lines += [
        '---',
        '',
        '<p align="center"><sub>UPN Core is released under the Apache License 2.0.</sub></p>',
        '',
    ]
    return '\n'.join(lines)


def main() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', required=True, help='owner/name')
    parser.add_argument('--tag', required=True)
    parser.add_argument('--dist', required=True, type=Path)
    parser.add_argument('--notes', type=Path, help='file with GitHub generated notes')
    parser.add_argument(
        '--highlights',
        type=Path,
        default=repo_root / 'docs' / 'RELEASE_HIGHLIGHTS.md',
        help='Markdown file with the highlights for this build',
    )
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()

    notes = ''
    if args.notes and args.notes.is_file():
        notes = args.notes.read_text(encoding='utf-8')

    highlights = load_highlights(args.highlights)

    args.out.write_text(
        render(args.repo, args.tag, args.dist, notes, highlights),
        encoding='utf-8',
    )


if __name__ == '__main__':
    main()
