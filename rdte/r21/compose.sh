#!/usr/bin/env bash
# Disposable generated-only composition. No published ports or external swarm.
set -Eeuo pipefail
NET=r21-internal
DB=r21-postgres
BM=r21-bitmagnet
POSTGRES_IMAGE="postgres@sha256:0cefaabd882e42bcb2a2f3dc56d3ce4770560ba62fd7f197f1a2e008fd5731ab"
BITMAGNET_IMAGE="ghcr.io/bitmagnet-io/bitmagnet@sha256:cf2c16fac5b51f1c18e630b4710175d35d7e44b83012cfd05a2b43712feec05e"
cleanup() {
  local status="$1"
  trap - EXIT
  if [[ "$status" != 0 ]]; then
    docker logs --tail 80 "$BM" 2>&1 || true
    docker logs --tail 30 "$DB" 2>&1 || true
  fi
  docker rm -f "$BM" "$DB" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  exit "$status"
}
trap 'cleanup $?' EXIT
mkdir -p bin
test "$(git -C bce-source rev-parse HEAD)" = efdeb631aee26d688f17d0cc9d6acaddac2aab2d
cp rdte/r21/composed_test.go bce-source/r21_composed_test.go
(
 cd bce-source
 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOFLAGS=-mod=readonly CGO_ENABLED=0 go test -c -o ../bin/bce-compose.test .
)
docker pull --quiet "$POSTGRES_IMAGE"
docker pull --quiet "$BITMAGNET_IMAGE"
docker build -t r21-fixture-runner - <<'DOCKERFILE'
FROM ubuntu:24.04
RUN apt-get update -qq && apt-get install -y --no-install-recommends python3 python3-libtorrent && rm -rf /var/lib/apt/lists/*
RUN dpkg-query -W python3-libtorrent 'libtorrent-rasterbar*'
DOCKERFILE
docker network create --internal "$NET" >/dev/null
test "$(docker network inspect "$NET" --format '{{.Internal}}')" = true
docker run -d --name "$DB" --network "$NET" --network-alias postgres \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=public-fixture-only \
  -e POSTGRES_DB=bitmagnet --shm-size 1g "$POSTGRES_IMAGE" >/dev/null
ready=0
for i in $(seq 1 60); do
  if docker exec "$DB" pg_isready -U postgres -d bitmagnet >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
test "$ready" = 1
docker run -d --name "$BM" --network "$NET" --network-alias bitmagnet \
  -e POSTGRES_HOST=postgres -e POSTGRES_PASSWORD=public-fixture-only \
  -e POSTGRES_DB=bitmagnet -e TMDB_ENABLED=false \
  "$BITMAGNET_IMAGE" worker run --keys=http_server --keys=queue_server >/dev/null
docker run --rm --network "$NET" --cap-drop ALL --security-opt no-new-privileges \
  --user 1000:1000 --workdir /work -e R21_BITMAGNET_URL=http://bitmagnet:3333 \
  --mount "type=bind,src=$PWD/rdte,dst=/work/rdte,readonly" \
  --mount "type=bind,src=$PWD/bin,dst=/work/bin,readonly" \
  r21-fixture-runner python3 /work/rdte/r21/compose.py
