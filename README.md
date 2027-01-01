# free-world collector

Pulls public Xray/V2Ray subscription feeds, keeps TLS/REALITY (or Shadowsocks 2022) endpoints, tests each candidate through a real Mihomo tunnel for three rounds, and renders grouped subscription files for a private distribution repo.

The workflow is manual (`workflow_dispatch`) and is meant to be triggered by an external scheduler. It does not publish subscription files to this repository.

## What the build does

1. Fetches the feeds listed in `sources.yml` in parallel. Every response has a timeout and byte cap; malformed entries are skipped individually.
2. Canonicalizes VLESS, VMess, Trojan and Shadowsocks URIs (and Clash proxy dictionaries from Clash-format feeds) and deduplicates on protocol, endpoint, credential, SNI, transport and transport options.
3. Drops plaintext/legacy options: VLESS/VMess/Trojan need TLS or REALITY, Shadowsocks needs a `2022-blake3-*` cipher. Direct-IPv4 endpoints score higher than hostnames, so most selected nodes need no client-side proxy DNS lookup.
4. Optionally resolves ASN/country from the iptoasn table and checks endpoint IPv4s against the Spamhaus DROP list. If either source is unavailable, the build says so in `meta.json` and continues with the remaining filters.
5. Selects at most 150 nodes (six per host, fifteen per ASN, forty per country), requiring at least two of three tunnel rounds. The three rounds use three different test URLs.
6. Renders:
   - `sub.txt`: base64 of the selected flat URIs (all nodes)
   - `clash.yaml`: Mihomo/FlClash profile with `PROXY` and `Auto` groups, fake-IP DoH DNS and rules
   - `groups/country-XX.txt|yaml`, `groups/protocol-P.txt|yaml`, `groups/both-XX-P.txt|yaml`: each capped at 150 nodes
   - `groups/index.json`, `groups/all.json` and `meta.json`
7. Runs `mihomo -t` on the final profile and pushes the result to the `dist` branch of the private data repo, only when the survivor count reaches `--min-publish`.

If the build fails or too few nodes survive, the private `dist` branch is not touched and the previously published files stay in place.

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

The build writes `dist-out/` and logs each stage. It does not read any GitHub secret; only `gate` needs `DATA_REPO` and `DATA_REPO_TOKEN`. Both are expected as secrets in this repository's Actions settings. The token is a fine-grained PAT with only `Contents: read/write` on the private data repo.

## Layout

```text
sources.yml                  feed URLs, timeouts, byte and item caps
src/freeworld/parse.py       URI/Clash parsing and canonical model
src/freeworld/render.py      Mihomo test config, client profile, base64 rendering
src/freeworld/mihomo.py      Mihomo config validation and delay measurement
src/freeworld/score.py       security filter, static score, diversity caps
src/freeworld/pipeline.py    fetch -> filter -> test -> select -> grouped dist
src/freeworld/geo.py         optional iptoasn ASN/country resolution
src/freeworld/blacklist.py   optional Spamhaus DROP check
.github/workflows/build.yml  dispatch-only workflow
scripts/publish_dist.sh      one orphan commit forced to dist
tests/                       parser, scoring, rendering and pipeline tests
```

## Feed notes

Feeds are untrusted input. Only a small allow-list of proxy fields is kept and nothing from a feed is executed. `sources.yml` currently includes `patterniha/Free-Configs`, `0xRadikal/Free-v2ray-Configs`, `mahdibland/V2RayAggregator`, `Pawdroid/Free-servers` and `morpheusadam/v2ray-config`.

The rotating test-endpoint idea comes from `patterniha/Free-Configs` (`scripts/healthcheck.py`). Their other tools (`SNI-Spoofing`, `MITM-DomainFronting`, `Serverless-for-Iran`, `QS-Tunnel`) need a custom Xray-core/PattNG client or a server-side tunnel, so this collector does not use them; the clients here are v2rayNG, Hiddify and FlClash/Mihomo.

## Limits

- A passing run from a GitHub runner does not prove a node works from an Iranian ISP. Nodes are public and can be blocked independently.
- `XX` in a country group means the endpoint IPv4 was not found in the iptoasn table (or the endpoint is IPv6-only), not a real country.
- `DNS` settings lower leak risk but cannot guarantee there is no DNS leak on every client; use clients that honour the Clash DNS section.
- Public proxies are operated by unknown people. Do not route sensitive accounts through them.
