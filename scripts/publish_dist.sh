#!/usr/bin/env bash
# Run inside the checked-out private data repo. Replace its working tree with the
# freshly built dist files and force-push one orphan commit to the dist branch.
set -euo pipefail

if [[ ! -d ../dist-out ]]; then
  echo "dist-out directory missing" >&2
  exit 1
fi

git config user.name "free-world bot"
git config user.email "free-world-bot@users.noreply.github.com"

orphan="dist-publish-${GITHUB_RUN_ID:-local}-$(date -u +%s)"
git checkout --orphan "$orphan" >/dev/null 2>&1
find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf -- {} +
cp -a ../dist-out/. .

git add -A
git commit -q -m "dist: ${GITHUB_RUN_ID:-local} $(date -u +%FT%TZ)"
git push --force origin "HEAD:refs/heads/dist"
echo "published dist commit $(git rev-parse --short HEAD)"
