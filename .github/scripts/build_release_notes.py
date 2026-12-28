#!/usr/bin/env python3
"""Render the GitHub release body for a UPN Core release."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path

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


def render(repo: str, tag: str, dist: Path, notes: str) -> str:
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
        f'<p align="center">',
        f'  <img src="{logo_url}" alt="UPN" width="128">',
        f'</p>',
        f'',
        f'<h1 align="center">UPN Core {tag}</h1>',
        f'',
        f'<p align="center">',
        f'  <img alt="release" src="https://img.shields.io/badge/release-{tag}-2f4858?style=for-the-badge">',
        f'  <img alt="platforms" src="https://img.shields.io/badge/platforms-Windows%20%C2%B7%20Linux%20%C2%B7%20Android-0f766e?style=for-the-badge">',
        f'  <img alt="license" src="https://img.shields.io/badge/license-Apache--2.0-2f4858?style=for-the-badge">',
        f'</p>',
        f'',
        f'<p align="center"><sub>Encrypted private networking — Go core daemon · Rust desktop &amp; terminal · Android client</sub></p>',
        f'',
        f'---',
        f'',
        f'## Download',
        f'',
    ]

    for group in GROUP_ORDER:
        members = groups[group]
        if not members:
            continue
        lines.append(f'### {group}')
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
        '**Windows** — run `UPN-Setup-x64.exe`. It installs the desktop app, the `upn` CLI/TUI and the `upnd` background daemon.',
        '',
        '**Linux client** — grab the binaries for your architecture, then:',
        '',
        '```bash',
        'chmod +x upnd-linux-amd64 upn-linux-amd64',
        './upnd-linux-amd64 &',
        './upn-linux-amd64',
        '```',
        '',
        '**Ubuntu / Debian server** — verified install. The installer checks every file against `checksums.txt` before touching the system, and refuses piped execution:',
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
            f'**Android** — install [`{android}`]({release_url}/{android}), then import your `upn://v1/...` profile on the Configurations screen. Requires a server running `upnd` from this release or newer.',
            '',
            '**Android upgrade note:** APKs from earlier builds signed with random throwaway keys cannot be updated in place; uninstall the old app before installing one of those APKs.',
            '',
        ]

    lines += [
        '## Verification',
        '',
        f'Every file is listed in [`checksums.txt`]({release_url}/checksums.txt) (SHA-256).',
        '',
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
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', required=True, help='owner/name')
    parser.add_argument('--tag', required=True)
    parser.add_argument('--dist', required=True, type=Path)
    parser.add_argument('--notes', type=Path, help='file with GitHub generated notes')
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()

    notes = ''
    if args.notes and args.notes.is_file():
        notes = args.notes.read_text(encoding='utf-8')

    args.out.write_text(
        render(args.repo, args.tag, args.dist, notes),
        encoding='utf-8',
    )


if __name__ == '__main__':
    main()
