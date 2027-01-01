#!/usr/bin/env bash
# Push a tiny single commit to the heartbeat branch with the built-in GITHUB_TOKEN.
# Keeps this public repository "active" so scheduled workflows are not disabled
# after 60 days of no repository activity. Pushes made with GITHUB_TOKEN do not
# trigger workflows.
set -euo pipefail

if [[ -z "${GITHUB_TOKEN:-}" || -z "${GITHUB_REPOSITORY:-}" ]]; then
  echo "heartbeat: GITHUB_TOKEN or GITHUB_REPOSITORY missing" >&2
  exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q
git config user.name "free-world bot"
git config user.email "free-world-bot@users.noreply.github.com"
date -u +%FT%TZ > heartbeat
git add heartbeat
git commit -q -m "heartbeat $(cat heartbeat)"

cred="$tmp/credentials"
umask 077
printf 'https://x-access-token:%s@github.com\n' "$GITHUB_TOKEN" > "$cred"
# The token stays in a 0600 file, never in argv or logs.
git -c credential.helper="store --file=$cred" push --force -q "https://github.com/${GITHUB_REPOSITORY}.git" "HEAD:refs/heads/heartbeat"
echo "heartbeat pushed"
