# free-world collector

Pulls public Xray/V2Ray subscription feeds, keeps TLS/REALITY (or Shadowsocks 2022) endpoints, tests each candidate through a real Mihomo tunnel for three rounds, and renders grouped subscription files for a private distribution repo.

This repository holds the collector code only. Subscription files, serving code and links live outside it. An external 10-minute cron calls `workflow_dispatch`; a five-minute GitHub schedule is kept as fallback. An eight-minute freshness gate keeps duplicate triggers from rebuilding.

## What the build does

1. Fetches the feeds listed in `sources.yml` in parallel. Every response has a timeout and byte cap; malformed entries are skipped individually.
2. Canonicalizes VLESS, VMess, Trojan and Shadowsocks URIs (and Clash proxy dictionaries from Clash-format feeds) and deduplicates on protocol, endpoint, credential, SNI, transport and transport options.
3. Drops plaintext/legacy options: VLESS/VMess/Trojan need TLS or REALITY, Shadowsocks needs a `2022-blake3-*` cipher. Direct-IPv4 endpoints score higher than hostnames, so most selected nodes need no client-side proxy DNS lookup.
4. Resolves ASN/country from the iptoasn table and checks endpoint IPv4s against the Spamhaus DROP list. If either source is unavailable, the build records that in `meta.json` and continues with the remaining filters.
5. Selects up to 150 nodes for `all` (six per host, fifteen per ASN, forty per country), requiring at least two of three tunnel rounds. The three rounds use three different test URLs. Country pools are independent of the `all` list: each country can contribute up to 150 survivors, and normal countries are published only with at least 50; `US`, `DE` and `TR` are exempt from the 50 minimum. Thin countries stay in `groups/all.json` as pending with no subscription file.
6. Renders with `InternetLabs` titles:
   - `sub.txt`: base64 of the selected flat URIs (all nodes)
   - `clash.yaml`: Mihomo/FlClash profile with `PROXY` and `Auto` groups, fake-IP DoH DNS and rules
   - `groups/country-XX.txt|yaml`, `groups/protocol-P.txt|yaml`, `groups/both-XX-P.txt|yaml`: each capped at 150 nodes
   - `groups/index.json`, `groups/all.json` and `meta.json`
7. Runs `mihomo -t` on the final profile. Only when the survivor count reaches `--min-publish` does it upload four gzipped bundles to Cloudflare KV and force-push the files as one orphan commit to the `dist` branch of the private data repo.

If the build fails or too few nodes survive, neither KV nor the private `dist` branch is touched.

## Schedule and gate

`.github/workflows/build.yml` has `workflow_dispatch` plus a fallback `schedule` at `*/5 * * * *`. Before doing work it fetches the previous `dist` branch and runs `python -m freeworld gate`; if `meta.json` is younger than eight minutes it exits. A manual run with `force=true` skips that check. `concurrency` serialises runs.

The last step pushes a one-commit `heartbeat` branch with the built-in `GITHUB_TOKEN`. This is repository activity, so GitHub does not disable the scheduled workflow after 60 days. Pushes with `GITHUB_TOKEN` do not trigger another workflow run. No long-lived GitHub PAT is stored in Actions.

Actions secrets required by the workflow (values stay in GitHub, never in this repo):

- `DATA_REPO`: `owner/name` of the private data repo
- `DATA_DEPLOY_KEY` and `DATA_SSH_KNOWN_HOSTS`: write deploy key and known-host line for that repo
- `CLOUDFLARE_ACCOUNT_ID`, `CLOUDFLARE_KV_NAMESPACE_ID`, `CLOUDFLARE_KV_TOKEN`: account/namespace IDs and a token with only Workers KV Storage edit

## Local run

```bash
python3.13 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

Mihomo is needed for a real build. The workflow pins `v1.19.36` and verifies its SHA-256. For a local build on macOS arm64, download `mihomo-darwin-arm64-v1.19.36.gz`, decompress it to an executable, then:

```bash
PYTHONPATH=src .venv/bin/python -m freeworld build \
  --mihomo /path/to/mihomo --sources sources.yml --out dist-out
```

`dist-out/` is written locally; nothing is uploaded by this command.

## Layout

```text
sources.yml                  feed URLs, timeouts, byte and item caps
src/freeworld/parse.py       URI/Clash parsing and canonical model
src/freeworld/render.py      Mihomo test config, client profile, base64 rendering
src/freeworld/mihomo.py      Mihomo config validation and delay measurement
src/freeworld/score.py       security filter, static score, diversity caps
src/freeworld/pipeline.py    fetch -> filter -> test -> select -> grouped dist
src/freeworld/geo.py         iptoasn ASN/country resolution
src/freeworld/blacklist.py   Spamhaus DROP check
.github/workflows/build.yml  5-minute schedule + gate + KV upload + dist push
scripts/upload_kv.py         four gzipped JSON bundles -> Cloudflare KV
scripts/publish_dist.sh      one orphan commit forced to dist
scripts/heartbeat.sh         keeps the schedule active
tests/                       parser, scoring, rendering and pipeline tests
```

## Feed notes

Feeds are untrusted input. Only a small allow-list of proxy fields is kept and nothing from a feed is executed. `sources.yml` currently includes `patterniha/Free-Configs`, `0xRadikal/Free-v2ray-Configs` (global, top 100 and seven country files), `mahdibland/V2RayAggregator`, `Pawdroid/Free-servers`, `morpheusadam/v2ray-config` and five `SoliSpirit/v2ray-configs` country files (TR, IN, JP, NL, FR). Title constants live in `src/freeworld/titles.py`.

The rotating test-endpoint idea comes from `patterniha/Free-Configs` (`scripts/healthcheck.py`). Their other tools (`SNI-Spoofing`, `MITM-DomainFronting`, `Serverless-for-Iran`, `QS-Tunnel`) need a custom Xray-core/PattNG client or a server-side tunnel, so this collector does not use them; the clients here are v2rayNG, Hiddify and FlClash/Mihomo. `patterniha/Free-Configs` itself is used only as a feed; Mihomo validation drops variants that need their fork.

## Limits

- A passing run from a GitHub runner does not prove a node works from an Iranian ISP. Nodes are public and can be blocked independently.
- `XX` in a country group means the endpoint IPv4 was not found in the iptoasn table (or the endpoint is IPv6-only), not a real country.
- The Clash profile uses fake-IP, DoH resolvers and `respect-rules`; this lowers leak risk but cannot guarantee no DNS leak on every client.
- Country and ASN labels can be wrong for CDN-fronted domains; the endpoint IPv4's network is what gets looked up.
- Public proxies are operated by unknown people. Do not route sensitive accounts through them.
