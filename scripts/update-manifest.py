#!/usr/bin/env python3
"""Update manifests/sd-manifest.json from the latest OpenPak patcher releases
and optionally produce a verified detached Ed25519 signature.

Upstream CFW artifacts (Atmosphere, Hekate, EnvironmentLoader, Aroma) remain
pinned to tested builds; only OpenPak patcher releases and their analyzer hashes
are refreshed automatically.
"""

from __future__ import annotations

import argparse
import copy
import datetime as dt
import hashlib
import io
import json
import os
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

EXPECTED_PUBLIC_KEY_HEX = (
    "f6d9fffb8caa8b74d152ee975ec6f269e0700f196e0427a457dbd8c0917ff2a2"
)
USER_AGENT = "openpak-sd-manifest-updater/1.0"
EXPIRY_DAYS = 180
RENEW_WINDOW_DAYS = 30


def http_get(url: str, accept: str | None = None) -> bytes:
    headers = {"User-Agent": USER_AGENT}
    if accept:
        headers["Accept"] = accept
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def list_releases(repo: str) -> list[dict]:
    raw = http_get(
        f"https://api.github.com/repos/{repo}/releases?per_page=15",
        accept="application/vnd.github+json",
    )
    releases = json.loads(raw)
    return [
        r
        for r in releases
        if not r.get("draft", False) and not r.get("prerelease", False)
    ]


def find_asset(release: dict, exact_name: str) -> dict | None:
    for a in release.get("assets", []):
        if a.get("name") == exact_name:
            return a
    return None


def download_and_hash(asset: dict) -> tuple[bytes, str, int]:
    url = asset["browser_download_url"]
    data = http_get(url)
    size = len(data)
    if asset.get("size") is not None and size != int(asset["size"]):
        raise RuntimeError(
            f"Size mismatch downloading {asset['name']}: got {size}, expected {asset['size']}"
        )
    digest = hashlib.sha256(data).hexdigest()
    gh_digest = asset.get("digest") or ""
    if gh_digest.startswith("sha256:"):
        expected = gh_digest.split(":", 1)[1].lower()
        if digest != expected:
            raise RuntimeError(
                f"Digest mismatch downloading {asset['name']}: got {digest}, expected {expected}"
            )
    return data, digest, size


def set_artifact(console: dict, artifact_id: str, **updates) -> None:
    for art in console["artifacts"]:
        if art["id"] == artifact_id:
            art.update(updates)
            return
    raise RuntimeError(f"Artifact {artifact_id!r} not found in manifest")


def update_switch(console: dict) -> None:
    releases = list_releases("openpak/switch-patcher")
    complete_rel = None
    complete_boot = None
    complete_nsp = None
    newer_boot_only: list[tuple[dict, dict]] = []

    for rel in releases:
        tag = rel["tag_name"]
        boot = find_asset(rel, f"OpenPak-Switch-Patcher-Boot-{tag}.zip")
        nsp = find_asset(rel, f"OpenPak-Switch-Patcher-{tag}.nsp")
        if boot and nsp:
            complete_rel = rel
            complete_boot = boot
            complete_nsp = nsp
            break
        if boot:
            newer_boot_only.append((rel, boot))

    if not complete_rel or not complete_boot or not complete_nsp:
        raise RuntimeError(
            "No openpak/switch-patcher release found with both Boot zip and NSP assets"
        )

    tag = complete_rel["tag_name"]
    boot_bytes, boot_sha, boot_size = download_and_hash(complete_boot)
    _, nsp_sha, nsp_size = download_and_hash(complete_nsp)

    with zipfile.ZipFile(io.BytesIO(boot_bytes)) as zf:
        pkg_sha = hashlib.sha256(zf.read("atmosphere/package3-openpak")).hexdigest()

    accepted: list[str] = []
    for _rel, boot_asset in newer_boot_only:
        b_bytes, _, _ = download_and_hash(boot_asset)
        with zipfile.ZipFile(io.BytesIO(b_bytes)) as zf:
            newer_pkg_sha = hashlib.sha256(
                zf.read("atmosphere/package3-openpak")
            ).hexdigest()
        if newer_pkg_sha != pkg_sha and newer_pkg_sha not in accepted:
            accepted.append(newer_pkg_sha)

    rules = console["switch_rules"]
    prev_sha = rules.get("openpak_package_sha256", "").lower()
    prev_accepted = [h.lower() for h in rules.get("accepted_openpak_packages", [])]
    outdated = [h.lower() for h in rules.get("outdated_openpak_packages", [])]
    current_set = {pkg_sha.lower(), *(h.lower() for h in accepted)}

    for candidate in [prev_sha, *prev_accepted]:
        if candidate and candidate not in current_set and candidate not in outdated:
            outdated.insert(0, candidate)
    outdated = [h for h in outdated if h not in current_set]

    rules["openpak_package_sha256"] = pkg_sha
    if accepted:
        rules["accepted_openpak_packages"] = accepted
    else:
        rules.pop("accepted_openpak_packages", None)
    rules["outdated_openpak_packages"] = outdated

    set_artifact(
        console,
        "openpak-switch-boot",
        label=f"OpenPak Switch Patcher Boot Package ({tag})",
        url=complete_boot["browser_download_url"],
        sha256=boot_sha,
        size=boot_size,
    )
    set_artifact(
        console,
        "openpak-switch-nsp",
        label=f"OpenPak Switch Patcher HOME App ({tag})",
        url=complete_nsp["browser_download_url"],
        sha256=nsp_sha,
        size=nsp_size,
        target=f"/switch/openpak/OpenPak-Switch-Patcher-{tag}.nsp",
    )


def update_wiiu(console: dict) -> None:
    releases = list_releases("openpak/wiiu-patcher")
    for rel in releases:
        wuhb = find_asset(rel, "OpenPak-Wii-U-Patcher.wuhb")
        wms = find_asset(rel, "Inkay-openpak.wms")
        wps = find_asset(rel, "Inkay-openpak.wps")
        if wuhb and wms and wps:
            tag = rel["tag_name"]
            _, wuhb_sha, wuhb_size = download_and_hash(wuhb)
            _, wms_sha, _ = download_and_hash(wms)
            _, wps_sha, _ = download_and_hash(wps)
            rules = console["wiiu_rules"]
            rules["patcher_label"] = f"OpenPak Wii U Patcher ({tag})"
            rules["patcher_wuhb_sha256"] = wuhb_sha
            rules["module_wms_sha256"] = wms_sha
            rules["plugin_wps_sha256"] = wps_sha
            set_artifact(
                console,
                "openpak-wiiu-patcher",
                label=f"OpenPak Wii U Patcher ({tag})",
                url=wuhb["browser_download_url"],
                sha256=wuhb_sha,
                size=wuhb_size,
            )
            return
    raise RuntimeError("No complete openpak/wiiu-patcher release found")


def update_3ds(console: dict) -> None:
    releases = list_releases("openpak/3ds-patcher")
    for rel in releases:
        cia = find_asset(rel, "nimbus.cia")
        dsx = find_asset(rel, "nimbus.3dsx")
        if cia and dsx:
            tag = rel["tag_name"]
            _, cia_sha, cia_size = download_and_hash(cia)
            _, dsx_sha, dsx_size = download_and_hash(dsx)
            set_artifact(
                console,
                "openpak-3ds-cia",
                label=f"OpenPak 3DS Patcher CIA ({tag})",
                url=cia["browser_download_url"],
                sha256=cia_sha,
                size=cia_size,
            )
            set_artifact(
                console,
                "openpak-3ds-3dsx",
                label=f"OpenPak 3DS Patcher Homebrew Launcher ({tag})",
                url=dsx["browser_download_url"],
                sha256=dsx_sha,
                size=dsx_size,
            )
            return
    raise RuntimeError("No complete openpak/3ds-patcher release found")


def update_wii(console: dict) -> None:
    releases = list_releases("openpak/wii-patcher")
    for rel in releases:
        archive = find_asset(rel, "OpenPak-Wii-Patcher.zip")
        if archive:
            tag = rel["tag_name"]
            zip_bytes, zip_sha, zip_size = download_and_hash(archive)
            installed: dict[str, str] = {}
            with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    rel_path = info.filename.lstrip("/")
                    if rel_path.startswith("apps/"):
                        installed[f"/{rel_path}"] = hashlib.sha256(
                            zf.read(info)
                        ).hexdigest()
            console["installed_sha256"] = dict(sorted(installed.items()))
            set_artifact(
                console,
                "openpak-wii-patcher",
                label=f"OpenPak Wii Patcher ({tag})",
                url=archive["browser_download_url"],
                sha256=zip_sha,
                size=zip_size,
            )
            return
    raise RuntimeError("No complete openpak/wii-patcher release found")


def update_ds(console: dict) -> None:
    releases = list_releases("openpak/ds-patcher")
    for rel in releases:
        nds = find_asset(rel, "OpenPak-DS-Patcher.nds")
        if nds:
            tag = rel["tag_name"]
            _, nds_sha, nds_size = download_and_hash(nds)
            set_artifact(
                console,
                "openpak-ds-patcher",
                label=f"OpenPak DS Patcher ({tag})",
                url=nds["browser_download_url"],
                sha256=nds_sha,
                size=nds_size,
            )
            return
    raise RuntimeError("No complete openpak/ds-patcher release found")


def next_manifest_id(current_id: str, now: dt.datetime) -> str:
    prefix = f"openpak-sd-{now.strftime('%Y-%m-%d')}-r"
    m = re.fullmatch(re.escape(prefix) + r"(\d+)", current_id)
    if m:
        return f"{prefix}{int(m.group(1)) + 1}"
    return f"{prefix}1"


def sign_manifest(manifest_bytes: bytes, seed_hex: str, sig_out: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = bytes.fromhex(seed_hex.strip())
    if len(seed) != 32:
        raise RuntimeError("Ed25519 signing seed must be 32 bytes (64 hex chars)")
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_hex = (
        priv.public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        .hex()
    )
    if pub_hex != EXPECTED_PUBLIC_KEY_HEX:
        raise RuntimeError(
            f"Signing key public key {pub_hex} does not match expected official key {EXPECTED_PUBLIC_KEY_HEX}"
        )
    sig = priv.sign(manifest_bytes)
    priv.public_key().verify(sig, manifest_bytes)
    sig_out.write_text(sig.hex() + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--manifest",
        type=Path,
        default=Path("manifests/sd-manifest.json"),
        help="Path to sd-manifest.json to update",
    )
    ap.add_argument(
        "--sig-out",
        type=Path,
        default=None,
        help="Optional path to write detached hex Ed25519 signature",
    )
    ap.add_argument(
        "--sign-env",
        default=None,
        help="Environment variable containing 64-char hex Ed25519 signing seed",
    )
    ap.add_argument(
        "--sign-file",
        type=Path,
        default=None,
        help="File containing 64-char hex Ed25519 signing seed",
    )
    ap.add_argument(
        "--skip-fetch",
        action="store_true",
        help="Do not query GitHub releases; only sign the existing manifest file",
    )
    ap.add_argument(
        "--force-bump",
        action="store_true",
        help="Always bump manifest_id and timestamps even if console entries are unchanged",
    )
    args = ap.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    changed = False

    if not args.skip_fetch:
        before_consoles = copy.deepcopy(manifest["consoles"])
        update_switch(manifest["consoles"]["switch"])
        update_wiiu(manifest["consoles"]["wiiu"])
        update_3ds(manifest["consoles"]["3ds"])
        update_wii(manifest["consoles"]["wii"])
        update_ds(manifest["consoles"]["ds"])

        consoles_changed = manifest["consoles"] != before_consoles
        expires = dt.datetime.fromisoformat(
            manifest["expires_at"].replace("Z", "+00:00")
        )
        nearing_expiry = (expires - now) < dt.timedelta(days=RENEW_WINDOW_DAYS)

        if consoles_changed or nearing_expiry or args.force_bump:
            manifest["manifest_id"] = next_manifest_id(manifest["manifest_id"], now)
            manifest["generated_at"] = now.strftime("%Y-%m-%dT%H:%M:%SZ")
            manifest["expires_at"] = (now + dt.timedelta(days=EXPIRY_DAYS)).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            rendered = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
            args.manifest.write_text(rendered, encoding="utf-8")
            changed = True

    manifest_bytes = args.manifest.read_bytes()

    if args.sig_out:
        seed_hex = None
        if args.sign_env:
            seed_hex = os.environ.get(args.sign_env)
        elif args.sign_file:
            seed_hex = args.sign_file.read_text(encoding="utf-8")
        if not seed_hex:
            raise RuntimeError("Signing requested via --sig-out but no signing seed provided")
        sign_manifest(manifest_bytes, seed_hex, args.sig_out)

    print(
        json.dumps(
            {
                "manifest_id": manifest["manifest_id"],
                "changed": changed,
                "signed": args.sig_out is not None,
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
