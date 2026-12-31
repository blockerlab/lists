#!/usr/bin/env python3
"""Daily open-source blocklist aggregator for CoreVeto / CoreDPC.

Pulls upstream domain and VPN/DoH IP lists, parses hosts/AdGuard/wildcard formats,
deduplicates and collapses subdomains/CIDRs, enforces safety & sudden-drop sanity gates,
writes license-attributed feed files under <output-dir>/feeds/, and emits manifest.json
with SHA-256 digests and line counts.

Zero external dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import ipaddress
import json
import os
import re
import sys
import tarfile
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Set, Tuple

# Protected IPv4/IPv6 ranges that must never be emitted into PF VPN IP-range feeds.
PROTECTED_IPV4_NETS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("17.0.0.0/8"),       # Apple APNs & system services
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback
    ipaddress.ip_network("169.254.0.0/16"),   # Link-local
    ipaddress.ip_network("172.16.0.0/12"),    # RFC1918
    ipaddress.ip_network("192.168.0.0/16"),   # RFC1918
    ipaddress.ip_network("224.0.0.0/4"),      # Multicast
    ipaddress.ip_network("240.0.0.0/4"),      # Reserved
]

PROTECTED_IPV6_NETS = [
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("ff00::/8"),
]

# Conservative set of multi-label public suffixes so we never accidentally collapse to e.g. "co.uk".
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

SHORT_FORM_VIDEO_SEEDS = [
    "tiktok.com",
    "tiktokv.com",
    "tiktokcdn.com",
    "tiktokcdn-us.com",
    "byteoversea.com",
    "ibytedtos.com",
    "muscdn.com",
    "musical.ly",
    "kwai.com",
    "kuaishou.com",
    "snackvideo.com",
    "likee.video",
    "bigo.tv",
    "triller.co",
    "clapperapp.com",
    "lemon8-app.com",
    "douyin.com",
]

AI_IMAGE_COMPANION_SEEDS = [
    "character.ai",
    "janitorai.com",
    "crushon.ai",
    "candy.ai",
    "spicychat.ai",
    "chai.ml",
    "chai-research.com",
    "replika.com",
    "replika.ai",
    "civitai.com",
    "seaart.ai",
    "pixai.art",
    "tensor.art",
    "yodayo.com",
    "muah.ai",
    "kupid.ai",
    "dreamgf.ai",
    "kindroid.ai",
    "nomi.ai",
    "paradot.ai",
]

UNAPPROVED_SEARCH_SEEDS = [
    "yandex.com",
    "yandex.ru",
    "baidu.com",
    "search.yahoo.com",
    "search.brave.com",
    "duckduckgo.com",
    "startpage.com",
    "qwant.com",
    "ecosia.org",
    "mojeek.com",
    "swisscows.com",
    "searx.be",
    "kagi.com",
]


@dataclass(frozen=True)
class FeedSource:
    key: str
    url: str
    format: str = "text"  # "text" or "ut1_tar_domains"
    tar_member_suffix: Optional[str] = None
    optional: bool = False
    fallback_urls: Tuple[str, ...] = ()


def _hagezi_source(key: str, subpath: str, optional: bool = False) -> FeedSource:
    return FeedSource(
        key=key,
        url=f"https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/{subpath}",
        fallback_urls=(
            f"https://codeberg.org/hagezi/mirror2/raw/branch/main/dns-blocklists/{subpath}",
            f"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/{subpath}",
            f"https://raw.githubusercontent.com/hagezi/dns-blocklists/main/{subpath}",
        ),
        optional=optional,
    )


@dataclass(frozen=True)
class FeedSpec:
    filename: str
    kind: str  # "domains", "ips", "cidrs"
    license: str
    attribution: str
    min_lines: int
    sources: Tuple[FeedSource, ...] = ()
    seeds: Tuple[str, ...] = ()
    collapse_domains: bool = True
    max_entries: Optional[int] = None
    max_bytes: Optional[int] = None


DEFAULT_FEED_SPECS: Tuple[FeedSpec, ...] = (
    FeedSpec(
        filename="community_hagezi_multi_pro.txt",
        kind="domains",
        license="GPL-3.0",
        attribution="HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists)",
        min_lines=50_000,
        sources=(
            _hagezi_source("hagezi_pro", "wildcard/pro-onlydomains.txt"),
        ),
    ),
    FeedSpec(
        filename="community_hagezi_gambling.txt",
        kind="domains",
        license="GPL-3.0",
        attribution="HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists)",
        min_lines=10_000,
        sources=(
            _hagezi_source("hagezi_gambling", "wildcard/gambling.medium-onlydomains.txt"),
        ),
    ),
    FeedSpec(
        filename="community_hagezi_threat_intel.txt",
        kind="domains",
        license="GPL-3.0",
        attribution="HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists)",
        min_lines=10_000,
        sources=(
            _hagezi_source("hagezi_tif", "wildcard/tif.medium-onlydomains.txt"),
        ),
    ),
    FeedSpec(
        filename="community_hagezi_doh_vpn_proxy.txt",
        kind="domains",
        license="GPL-3.0 / CC-BY-SA-4.0",
        attribution="HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists), UT1 proxy (CC BY-SA 4.0) & CoreDPC",
        min_lines=500,
        sources=(
            _hagezi_source("hagezi_doh_vpn_proxy", "wildcard/doh-vpn-proxy-bypass-onlydomains.txt"),
            FeedSource("ut1_proxy", "https://dsi.ut-capitole.fr/blacklists/download/proxy.tar.gz", format="ut1_tar_domains", tar_member_suffix="redirector/domains", optional=True),
            FeedSource("coredpc_proxy", "https://raw.githubusercontent.com/blockerlab/coredpc/main/lists/proxy_domains.txt", optional=True),
        ),
    ),
    FeedSpec(
        filename="community_oisd_big.txt",
        kind="domains",
        license="GPL-3.0",
        attribution="OISD Blocklist by Stephan van Ruth (https://oisd.nl)",
        min_lines=50_000,
        sources=(
            FeedSource("oisd_big", "https://big.oisd.nl/domainswild2"),
        ),
    ),
    FeedSpec(
        filename="doh_bypass_ips.txt",
        kind="ips",
        license="GPL-3.0",
        attribution="HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists)",
        min_lines=100,
        max_entries=20_000,
        sources=(
            _hagezi_source("hagezi_doh_ips", "ips/doh.txt"),
        ),
    ),
    FeedSpec(
        filename="doh_vpn_proxy_bypass_domains.txt",
        kind="domains",
        license="GPL-3.0",
        attribution="HaGeZi DNS Blocklists (https://github.com/hagezi/dns-blocklists)",
        min_lines=500,
        max_entries=50_000,
        sources=(
            _hagezi_source("hagezi_doh_vpn_proxy", "wildcard/doh-vpn-proxy-bypass-onlydomains.txt"),
        ),
    ),
    FeedSpec(
        filename="vpn_ip_ranges.txt",
        kind="cidrs",
        license="CC0-1.0",
        attribution="X4BNet lists_vpn (https://github.com/X4BNet/lists_vpn)",
        min_lines=50,
        max_entries=50_000,
        sources=(
            FeedSource("x4bnet_vpn_ipv4", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt"),
            FeedSource("x4bnet_vpn_ipv6", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv6.txt", optional=True),
        ),
    ),
    FeedSpec(
        filename="compiled_ut1_adult.txt",
        kind="domains",
        license="GPL-3.0 / MIT",
        attribution="HaGeZi NSFW (https://github.com/hagezi/dns-blocklists) & StevenBlack/hosts (MIT)",
        min_lines=10_000,
        sources=(
            _hagezi_source("hagezi_nsfw", "wildcard/nsfw-onlydomains.txt"),
            FeedSource("stevenblack_porn", "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn-only/hosts", optional=True),
        ),
    ),
    FeedSpec(
        filename="compiled_ut1_social.txt",
        kind="domains",
        license="CC-BY-SA-4.0",
        attribution="UT1 Université Toulouse Capitole (https://dsi.ut-capitole.fr/blacklists/)",
        min_lines=50,
        sources=(
            FeedSource("ut1_social", "https://dsi.ut-capitole.fr/blacklists/download/social_networks.tar.gz", format="ut1_tar_domains", tar_member_suffix="social_networks/domains", optional=True),
        ),
    ),
    FeedSpec(
        filename="compiled_ut1_streaming.txt",
        kind="domains",
        license="CC-BY-SA-4.0",
        attribution="UT1 Université Toulouse Capitole (https://dsi.ut-capitole.fr/blacklists/)",
        min_lines=50,
        sources=(
            FeedSource("ut1_streaming", "https://dsi.ut-capitole.fr/blacklists/download/audio-video.tar.gz", format="ut1_tar_domains", tar_member_suffix="audio-video/domains", optional=True),
        ),
    ),
    FeedSpec(
        filename="compiled_unapproved_search.txt",
        kind="domains",
        license="Apache-2.0",
        attribution="BlockerLab curated seed list & CoreDPC search engines",
        min_lines=10,
        seeds=tuple(UNAPPROVED_SEARCH_SEEDS),
        sources=(
            FeedSource("coredpc_search_engines", "https://raw.githubusercontent.com/blockerlab/coredpc/main/lists/search_engines_domains.txt", optional=True),
        ),
    ),
    FeedSpec(
        filename="compiled_short_form_video.txt",
        kind="domains",
        license="Apache-2.0",
        attribution="BlockerLab compiled short-form video domains",
        min_lines=10,
        seeds=tuple(SHORT_FORM_VIDEO_SEEDS),
    ),
    FeedSpec(
        filename="compiled_ai_image_companion.txt",
        kind="domains",
        license="Apache-2.0",
        attribution="BlockerLab compiled AI image & companion domains & CoreDPC AI NSFW",
        min_lines=10,
        seeds=tuple(AI_IMAGE_COMPANION_SEEDS),
        sources=(
            FeedSource("coredpc_ai_nsfw", "https://raw.githubusercontent.com/blockerlab/coredpc/main/lists/ai_nsfw_domains.txt", optional=True),
        ),
    ),
)


def parse_domain_line(raw_line: str) -> Optional[str]:
    line = raw_line.strip()
    if not line or line.startswith(("#", "!", "//", "@@")):
        return None
    if " #" in line:
        line = line.split(" #", 1)[0].strip()
    parts = line.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        line = parts[1]
    elif len(parts) > 1:
        return None
    if line.startswith("||"):
        line = line[2:]
    if line.startswith("*."):
        line = line[2:]
    if "^" in line:
        line = line.split("^", 1)[0]
    if "$" in line:
        line = line.split("$", 1)[0]
    line = line.strip(".").lower()
    if not line or len(line) > 253 or "." not in line:
        return None
    if "/" in line or "*" in line or ":" in line:
        return None
    try:
        ipaddress.ip_address(line)
        return None
    except ValueError:
        pass
    labels = line.split(".")
    if len(labels) < 2:
        return None
    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            return None
    return line


def collapse_subdomains(domains: Iterable[str]) -> List[str]:
    """Removes `sub.example.com` whenever `example.com` is already present in `domains`."""
    domain_set: Set[str] = {d.strip(".").lower() for d in domains if d and "." in d}
    kept: List[str] = []
    # Sort shortest label count first so parent domains are always checked before children.
    for domain in sorted(domain_set, key=lambda d: (d.count("."), d)):
        parts = domain.split(".")
        covered = False
        # Require parent to have at least 2 labels (never collapse to a bare TLD).
        for idx in range(1, len(parts) - 1):
            parent = ".".join(parts[idx:])
            if parent in domain_set:
                covered = True
                break
        if not covered:
            kept.append(domain)
    return sorted(kept)


def parse_single_ip(raw_line: str) -> Optional[str]:
    line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
    if not line or "/" in line:
        return None
    try:
        addr = ipaddress.ip_address(line)
        return str(addr)
    except ValueError:
        return None


def is_safe_blockable_network(net: ipaddress._BaseNetwork) -> bool:
    if isinstance(net, ipaddress.IPv4Network):
        if net.prefixlen < 8:
            return False
        return not any(net.overlaps(protected) for protected in PROTECTED_IPV4_NETS)
    if isinstance(net, ipaddress.IPv6Network):
        if net.prefixlen < 16:
            return False
        if net.network_address.ipv4_mapped is not None:
            mapped_prefix = max(0, net.prefixlen - 96)
            if mapped_prefix < 8:
                return False
            mapped_net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{mapped_prefix}", strict=False)
            if any(mapped_net.overlaps(protected) for protected in PROTECTED_IPV4_NETS):
                return False
        return not any(net.overlaps(protected) for protected in PROTECTED_IPV6_NETS)
    return False


def parse_and_collapse_cidrs(lines: Iterable[str]) -> List[str]:
    v4_nets: List[ipaddress.IPv4Network] = []
    v6_nets: List[ipaddress.IPv6Network] = []
    for raw_line in lines:
        line = raw_line.split("#", 1)[0].split(";", 1)[0].split("//", 1)[0].strip()
        if not line:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError:
            continue
        if not is_safe_blockable_network(net):
            continue
        if isinstance(net, ipaddress.IPv4Network):
            v4_nets.append(net)
        else:
            v6_nets.append(net)

    collapsed_v4 = [
        str(n.network_address) if n.prefixlen == 32 else str(n)
        for n in ipaddress.collapse_addresses(v4_nets)
        if is_safe_blockable_network(n)
    ]
    collapsed_v6 = [
        str(n.network_address) if n.prefixlen == 128 else str(n)
        for n in ipaddress.collapse_addresses(v6_nets)
        if is_safe_blockable_network(n)
    ]
    return sorted(set(collapsed_v4 + collapsed_v6))


def fetch_source_text(source: FeedSource, input_dir: Optional[Path] = None, timeout: int = 30) -> str:
    if input_dir is not None:
        local_candidates = [
            input_dir / f"{source.key}.txt",
            input_dir / f"{source.key}.netset",
            input_dir / f"{source.key}.tar.gz",
        ]
        for candidate in local_candidates:
            if candidate.is_file():
                raw = candidate.read_bytes()
                if candidate.name.endswith(".tar.gz") or source.format == "ut1_tar_domains":
                    return extract_ut1_tar_domains(raw, source.tar_member_suffix or "domains")
                return raw.decode("utf-8", errors="ignore")
        raise FileNotFoundError(f"Offline fixture not found for source '{source.key}' in {input_dir}")

    errors: List[str] = []
    for candidate_url in (source.url, *source.fallback_urls):
        try:
            req = urllib.request.Request(candidate_url, headers={"User-Agent": "BlockerLab-Lists-Aggregator/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
            if source.format == "ut1_tar_domains":
                return extract_ut1_tar_domains(raw, source.tar_member_suffix or "domains")
            return raw.decode("utf-8", errors="ignore")
        except Exception as exc:  # noqa: BLE001 - try fallback mirrors before failing
            errors.append(f"{candidate_url}: {exc}")
    raise RuntimeError(f"All URLs failed for source '{source.key}': " + "; ".join(errors))


def extract_ut1_tar_domains(raw_bytes: bytes, member_suffix: str) -> str:
    with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            if member.isfile() and member.name.endswith(member_suffix):
                extracted = tf.extractfile(member)
                if extracted is not None:
                    return extracted.read().decode("utf-8", errors="ignore")
    raise ValueError(f"UT1 archive missing member ending with {member_suffix}")


def format_feed_file(spec: FeedSpec, entries: Sequence[str], generated_at: str) -> bytes:
    header = [
        f"# CoreVeto / CoreDPC Compiled Feed: {spec.filename}",
        f"# Generated: {generated_at}",
        f"# License: {spec.license}",
        f"# Attribution: {spec.attribution}",
        f"# Entries: {len(entries)}",
        "",
    ]
    body = "\n".join(entries) + "\n"
    return ("\n".join(header) + body).encode("utf-8")


def build_feed(
    spec: FeedSpec,
    input_dir: Optional[Path] = None,
    previous_line_count: int = 0,
    allow_partial: bool = False,
    generated_at: Optional[str] = None,
) -> Tuple[List[str], bytes]:
    ts = generated_at or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_lines: List[str] = list(spec.seeds)
    errors: List[str] = []

    for source in spec.sources:
        try:
            text = fetch_source_text(source, input_dir=input_dir)
            raw_lines.extend(text.splitlines())
        except Exception as exc:
            msg = f"{source.key}: {exc}"
            if source.optional:
                print(f"[WARN] Optional source skipped for {spec.filename}: {msg}", file=sys.stderr)
            else:
                errors.append(msg)

    if errors and not allow_partial:
        raise RuntimeError(f"Failed required source(s) for {spec.filename}: {'; '.join(errors)}")

    if spec.kind == "domains":
        parsed_domains = {d for line in raw_lines if (d := parse_domain_line(line)) is not None}
        entries = collapse_subdomains(parsed_domains) if spec.collapse_domains else sorted(parsed_domains)
    elif spec.kind == "ips":
        entries = sorted({ip for line in raw_lines if (ip := parse_single_ip(line)) is not None})
    elif spec.kind == "cidrs":
        entries = parse_and_collapse_cidrs(raw_lines)
    else:
        raise ValueError(f"Unsupported feed kind: {spec.kind}")

    if spec.max_entries is not None and len(entries) > spec.max_entries:
        entries = entries[: spec.max_entries]

    # Sanity gate 1: refuse 0-line or below-minimum feeds.
    if len(entries) == 0 or len(entries) < spec.min_lines:
        raise RuntimeError(
            f"Sanity gate refused {spec.filename}: got {len(entries)} entries (minimum {spec.min_lines})"
        )

    # Sanity gate 2: refuse >50% sudden drop vs previous manifest unless explicitly allowed.
    if not allow_partial and previous_line_count > 0 and len(entries) < (previous_line_count * 0.5):
        raise RuntimeError(
            f"Sanity gate refused sudden drop for {spec.filename}: {previous_line_count} -> {len(entries)} (>50% drop)"
        )

    payload = format_feed_file(spec, entries, generated_at=ts)
    byte_limit = spec.max_bytes if spec.max_bytes is not None else (15_500_000 if spec.kind == "domains" else 7_500_000)
    if len(payload) > byte_limit:
        raise RuntimeError(
            f"Sanity gate refused oversized {spec.filename}: {len(payload)} bytes (limit {byte_limit})"
        )
    return entries, payload


def aggregate_all(
    output_dir: Path,
    specs: Sequence[FeedSpec] = DEFAULT_FEED_SPECS,
    input_dir: Optional[Path] = None,
    previous_manifest_path: Optional[Path] = None,
    only: Optional[Set[str]] = None,
    allow_partial: bool = False,
    dry_run: bool = False,
) -> dict:
    feeds_dir = output_dir / "feeds"
    prev_manifest_path = previous_manifest_path or (feeds_dir / "manifest.json")
    prev_feeds: dict = {}
    if prev_manifest_path.is_file():
        try:
            prev_feeds = json.loads(prev_manifest_path.read_text(encoding="utf-8")).get("feeds", {})
        except Exception as exc:
            print(f"[WARN] Ignoring unreadable previous manifest {prev_manifest_path}: {exc}", file=sys.stderr)

    generated_at = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest_feeds: dict = dict(prev_feeds)
    failures: List[str] = []

    if not dry_run:
        feeds_dir.mkdir(parents=True, exist_ok=True)

    for spec in specs:
        if only and spec.filename not in only:
            continue
        prev_count = int(prev_feeds.get(spec.filename, {}).get("lineCount", 0))
        try:
            entries, payload = build_feed(
                spec,
                input_dir=input_dir,
                previous_line_count=prev_count,
                allow_partial=allow_partial,
                generated_at=generated_at,
            )
            digest = hashlib.sha256(payload).hexdigest()
            if not dry_run:
                target = feeds_dir / spec.filename
                tmp = feeds_dir / f".{spec.filename}.tmp"
                tmp.write_bytes(payload)
                os.replace(tmp, target)
            manifest_feeds[spec.filename] = {
                "sha256": digest,
                "lineCount": len(entries),
                "license": spec.license,
            }
            print(f"[OK] {spec.filename}: {len(entries)} entries (sha256={digest[:12]}...)")
        except Exception as exc:
            failures.append(str(exc))
            print(f"[FAIL] {exc}", file=sys.stderr)

    manifest = {
        "schemaVersion": 1,
        "generatedAt": generated_at,
        "feeds": dict(sorted(manifest_feeds.items())),
    }

    if failures:
        raise RuntimeError(f"Aggregation failed for {len(failures)} feed(s): {'; '.join(failures)}")

    if not dry_run:
        manifest_tmp = feeds_dir / ".manifest.json.tmp"
        manifest_tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        os.replace(manifest_tmp, feeds_dir / "manifest.json")

    return manifest


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate open-source blocklists for CoreVeto / CoreDPC.")
    parser.add_argument("--output-dir", type=Path, required=True, help="Output root directory (writes <output-dir>/feeds/).")
    parser.add_argument("--input-dir", type=Path, default=None, help="Optional offline fixture directory keyed by source key.")
    parser.add_argument("--previous-manifest", type=Path, default=None, help="Optional prior manifest.json for sudden-drop checks.")
    parser.add_argument("--only", action="append", default=None, help="Build only the named feed filename(s).")
    parser.add_argument("--allow-partial", action="store_true", help="Allow optional/required failures or >50%% drops.")
    parser.add_argument("--dry-run", action="store_true", help="Validate without writing files.")
    args = parser.parse_args(argv)

    try:
        aggregate_all(
            output_dir=args.output_dir,
            input_dir=args.input_dir,
            previous_manifest_path=args.previous_manifest,
            only=set(args.only) if args.only else None,
            allow_partial=args.allow_partial,
            dry_run=args.dry_run,
        )
        return 0
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
