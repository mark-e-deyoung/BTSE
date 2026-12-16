#!/usr/bin/env bash
set -euo pipefail
state=$(mktemp -d)
image=btse-r89:local
cleanup() {
  docker logs btse-r89 >evidence/supervisor.log 2>&1 || true
  docker rm -f btse-r89 >/dev/null 2>&1 || true
  sudo rm -rf -- "$state"
  docker image rm "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT
mkdir -p build/app/foundry/tools
cp bin/btse-r66-control build/app/
cp --parents rdte/{r65/test_full_transfer,r67/functional_trace,r68/status,r70/service,r72/common,r72/batch,r72/worker,r75/service,r75/custody,r76/service,r81/restart,r84/supervisor,r90/retention}.py build/app/
cp foundry-source/tools/foundry_operation_{events,trace,journal}.py build/app/foundry/tools/
# Package distribution-owned runtime files only. No package fetch in the build.
mkdir -p build/runtime
dpkg-query -W python3.12-minimal libpython3.12-minimal libpython3.12-stdlib python3-libtorrent libtorrent-rasterbar2.0t64 > evidence/runtime.txt
dpkg-query -L libpython3.12-minimal libpython3.12-stdlib python3-libtorrent |
  grep -E '^/usr/lib/(python3.12/|python3/dist-packages/libtorrent)' |
  while read -r p; do
    if [[ -f "$p" && ! -L "$p" ]]; then cp --parents "$p" build/runtime; fi
  done
cp --parents /usr/bin/python3.12 build/runtime
ln -s python3.12 build/runtime/usr/bin/python3
ldd /usr/bin/python3.12 /usr/lib/python3.12/lib-dynload/*.so /usr/lib/python3/dist-packages/libtorrent*.so |
  awk '$2=="=>" && index($3,"/")==1 {print $3}' | sort -u |
  while read -r lib; do cp -L --parents "$(realpath -s "$lib" | sed 's|^/lib/|/usr/lib/|')" build/runtime; done
base=ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18
docker pull "$base"
find build -exec touch -h -d @1700000000 {} +
(cd build && find . -type f -print0 | sort -z | xargs -0 sha256sum) >evidence/build-inputs.txt
echo "$base" >evidence/base.txt
source_sha=$(cat evidence/source.txt)
docker build --network none --provenance=false --build-arg SOURCE_DATE_EPOCH=1700000000 --build-arg BASE="$base" --build-arg REVISION="$source_sha" -t "$image" -f rdte/r89/Containerfile build
docker image inspect --format '{{.Id}}' "$image" >evidence/raw-image.txt
docker save -o "$RUNNER_TEMP/raw.tar" "$image"
base_layer=$(docker image inspect --format '{{index .RootFS.Layers 0}}' "$base")
python3 -I rdte/r90/normalize.py "$RUNNER_TEMP/raw.tar" "$RUNNER_TEMP/r89.tar" "$base_layer" "$source_sha" >evidence/image.txt
id=$(cat evidence/image.txt)
rm "$RUNNER_TEMP/raw.tar"
sha256sum "$RUNNER_TEMP/r89.tar" | cut -d' ' -f1 >evidence/archive.txt
docker image rm "$image"
docker load -i "$RUNNER_TEMP/r89.tar"
rm "$RUNNER_TEMP/r89.tar"
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$id"
sudo chown 10001:10001 "$state"
for phase in 1 2 3; do
  export BTSE_R76_LOCAL_TOKEN=$(openssl rand -hex 32)
  docker run --name btse-r89 --network none --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --pids-limit 128 --memory 768m --cpus 2 --tmpfs /tmp:rw,noexec,nosuid,size=64m --mount type=bind,source="$state",target=/state -e BTSE_R76_LOCAL_TOKEN -e BTSE_FIXTURE_STAGE_BYTES=25288608 -e BTSE_R90_RECLAIM_FIXTURE=1 -d "$id" --source "$source_sha"
  docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}} {{.HostConfig.Privileged}}' btse-r89 >"evidence/isolation-$phase.txt"
  test "$(cat "evidence/isolation-$phase.txt")" = "none true 10001:10001 false"
  docker inspect --format '{{json .Mounts}}' btse-r89 | python3 -c '
import sys,json
binds=[m for m in json.load(sys.stdin) if m["Type"]=="bind"]
assert len(binds)==1
m=binds[0]
assert m["Source"]==sys.argv[1] and m["Destination"]=="/state" and m["RW"] is True
' "$state"
  docker inspect --format '{{.Image}} {{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}} {{len .HostConfig.PortBindings}}' btse-r89 >"evidence/runtime-$phase.txt"
  test "$(cat "evidence/runtime-$phase.txt")" = "$id 805306368 2000000000 128 0"
  sudo --preserve-env=BTSE_R76_LOCAL_TOKEN python3 rdte/r91/probe.py "$state" "$phase" >"evidence/health-$phase.json"
  docker stop -t 90 btse-r89
  test "$(docker inspect --format '{{.State.ExitCode}}' btse-r89)" = 0
  docker logs btse-r89 >"evidence/phase-$phase.jsonl"
  docker rm btse-r89
  sudo test ! -e "$state/btse-r76.sock"
  sudo test ! -e "$state/.r81-socket.json"
  if (( phase > 1 )); then sudo sha256sum -c "$RUNNER_TEMP/prior" >/dev/null; fi
  sudo find "$state" -type f \( -name tasks.json -o -name foundry.jsonl -o -name anchor.json \) -exec sha256sum {} + >"$RUNNER_TEMP/prior"
  test "$(wc -l < "$RUNNER_TEMP/prior")" = "$((phase*12))"
done
for i in $(seq -w 0001 0012); do
  for file in state/tasks.json foundry.jsonl anchor.json; do
    sudo cat "$state/job-$i/$file" >"evidence/job-$i-${file##*/}"
  done
done
sudo rm -rf -- "$state"
test ! -e "$state"
test -z "$(docker ps -aq --filter name=^/btse-r89$)"
docker image rm "$image"
trap - EXIT
echo retired >evidence/retirement.txt
