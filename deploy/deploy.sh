#!/bin/sh
# Build the image on the server from this checkout, then (re)start it there.
#   deploy/deploy.sh [ssh-host]      (default attest.encedo.com)
# The build context (only the files the Dockerfile copies) goes over ssh into
# `docker build -`, so nothing of the source stays on the server; built there
# because the server is amd64 and a desk may not be. The server keeps its own
# /opt/hem-playground/.env (never copied from here).
# After the restart it brings module data under the server's PG_DATA_KEY
# (server/tools/encrypt-at-rest.mjs): a no-op when there is nothing to do, and the
# rotation step when PG_DATA_KEY_OLD is set.
set -e
cd "$(dirname "$0")/.."
HOST=${1:-attest.encedo.com}
[ -f manager/sdk/hem-sdk.js ] || { echo "submodules missing: git submodule update --init --recursive"; exit 1; }
VERSION=$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || echo '')
COMMIT=$(git rev-parse --short=7 HEAD)$(git diff --quiet HEAD -- . ':!sdk' 2>/dev/null || echo +)
MCOMMIT=$(git -C manager rev-parse --short=7 HEAD)$(git -C manager diff --quiet HEAD 2>/dev/null || echo +)
scp -q deploy/compose.prod.yaml "$HOST:/opt/hem-playground/"
tar -c Dockerfile .dockerignore server manager/index.html manager/favicon.svg manager/app \
       manager/sdk/hem-sdk.js manager/sdk/hem-sdk.browser.js \
  | ssh "$HOST" "docker build -q --build-arg PG_VERSION=$VERSION --build-arg PG_COMMIT=$COMMIT --build-arg MANAGER_COMMIT=$MCOMMIT -t hem-playground:latest - >/dev/null && cd /opt/hem-playground && docker compose -f compose.prod.yaml up -d && docker image prune -f >/dev/null"
ssh "$HOST" "cd /opt/hem-playground && sleep 3 && docker compose -f compose.prod.yaml exec -T app node server/tools/encrypt-at-rest.mjs"
echo "deployed $VERSION ($COMMIT) to $HOST"
