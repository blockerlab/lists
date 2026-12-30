# CoreVeto / CoreDPC Daily Blocklist Aggregator

Standalone, zero-dependency Python 3 pipeline for the public **`github.com/blockerlab/lists`** repository.
It runs daily on **GitHub Actions** (\$0 free compute, keeping GitLab CI completely disabled per `AGENTS.md`) and outputs clean, license-attributed `.txt` feeds plus `feeds/manifest.json` (SHA-256 digests + line counts).

## What It Builds
- **HaGeZi (GPL-3.0):** `community_hagezi_multi_pro.txt`, `community_hagezi_gambling.txt`, `community_hagezi_threat_intel.txt`, `community_hagezi_doh_vpn_proxy.txt` (+ UT1 proxy & CoreDPC), `doh_bypass_ips.txt`, `doh_vpn_proxy_bypass_domains.txt`
- **OISD (GPL-3.0):** `community_oisd_big.txt`
- **X4BNet `lists_vpn` (CC0-1.0, IPv4 + IPv6):** `vpn_ip_ranges.txt` (collapsed, RFC1918/loopback/link-local/Apple `17.0.0.0/8` & broad prefixes rejected)
- **HaGeZi NSFW (GPL-3.0) + StevenBlack (MIT):** `compiled_ut1_adult.txt`
- **UT1 (CC BY-SA 4.0):** `compiled_ut1_social.txt`, `compiled_ut1_streaming.txt`
- **Compiled 1-click switches (Apache-2.0):** `compiled_unapproved_search.txt` (+ CoreDPC), `compiled_short_form_video.txt`, `compiled_ai_image_companion.txt` (+ CoreDPC)

## Setup (`github.com/blockerlab/lists`)
1. Copy `aggregate_lists.py` and `test_aggregate_lists.py` into the root of `github.com/blockerlab/lists`.
2. Copy `github-workflow-daily-lists.yml` to `.github/workflows/daily-lists.yml`.
3. Optionally add a `GITLAB_MIRROR_TOKEN` repository secret so GitHub Actions mirrors compiled `feeds/` to `gitlab.com/blockerlab/lists` (with GitLab CI/CD disabled at the project level).
4. Trigger **Actions → Daily Blocklist Aggregation → Run workflow** once to populate `feeds/`.

## Local Test Run
```bash
python3 -m unittest discover -s scripts/lists-aggregator -v
```
