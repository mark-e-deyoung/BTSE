#!/usr/bin/env bash
# Exact R52 fixture-only lifecycle donor, with R57 state-path marker and daemon readback.
# No peer/provider network. Never use this owned disposable fixture cleanup on an appliance.
set -euo pipefail
STATE=$(mktemp -d /tmp/btse-r50-generated.XXXXXX)
printf "%s\n" "$STATE" > "$RUNNER_TEMP/r57-state-path.txt"
cleanup() {
  docker logs btse-r50-ci > evidence/container.log 2>&1 || true
  docker rm -f btse-r50-ci >/dev/null 2>&1 || true
  sudo rm -rf -- "$STATE"
}
trap cleanup EXIT
sudo chown 10001:10001 "$STATE"
sudo chmod 0700 "$STATE"
docker run --name btse-r50-ci --network none --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges --pids-limit 64 --memory 128m -e BTSE_R42_GENERATED_ONLY=1 --mount type=bind,source="$STATE",target=/state -d btse-r50:fixture
probe() {
  for i in $(seq 1 60); do
    if sudo setpriv --reuid=10001 --regid=10001 --clear-groups curl --silent --fail --unix-socket "$STATE/btse.sock" http://localhost/healthz > evidence/health.json; then
      return 0
    fi
    sleep .1
  done
  docker logs btse-r50-ci || true
  return 1
}
request() { BTSE_R42_GENERATED_ONLY=1 /tmp/btse-r50-request "$1"; }
invoke() { sudo setpriv --reuid=10001 --regid=10001 --clear-groups /tmp/btse-r50-cli -socket "$STATE/btse.sock"; }
taskcall() { request "$1" | invoke; }
state() { python3 -c 'import json,sys; assert json.load(open(sys.argv[1]))["state"] == sys.argv[2]' "$1" "$2"; }
probe
python3 -c 'import json; d=json.load(open("evidence/health.json")); assert d["production_ready"] is False and d["acquisition_api"] is False'
taskcall prepare | tee evidence/prepare.json
state evidence/prepare.json QUEUED
taskcall prepare | tee evidence/duplicate.json
state evidence/duplicate.json QUEUED
# Only the disposable test harness owns this mount/container. The
# product deliberately refuses occupied sockets. Do not remove any
# socket in a real deployment; native lifecycle admission is separate.
managed_recover() {
  local phase="$1"
  sudo python3 -c 'import json,os,stat,sys; p=os.lstat(sys.argv[1]); assert stat.S_ISSOCK(p.st_mode) and stat.S_IMODE(p.st_mode)==0o600 and p.st_uid==10001; print(json.dumps([p.st_dev,p.st_ino,p.st_uid,p.st_mode]))' "$STATE/btse.sock" > "evidence/socket-$phase.json"
  sudo sha256sum "$STATE/tasks.json" > "evidence/journal-before-$phase.txt"
  docker kill --signal KILL btse-r50-ci
  docker inspect --format '{{.State.ExitCode}}' btse-r50-ci | tee "evidence/abrupt-exit-$phase.txt"
  test "$(cat "evidence/abrupt-exit-$phase.txt")" = 137
  docker start btse-r50-ci
  timeout 15s docker wait btse-r50-ci | tee "evidence/stale-refusal-$phase.txt"
  test "$(cat "evidence/stale-refusal-$phase.txt")" = 79
  test "$(docker inspect --format '{{.State.Running}}' btse-r50-ci)" = false
  sudo sha256sum "$STATE/tasks.json" > "evidence/journal-after-refusal-$phase.txt"
  cmp "evidence/journal-before-$phase.txt" "evidence/journal-after-refusal-$phase.txt"
  # Exact observed inode, mode, owner and harness-exclusive stopped
  # container: test-only managed recovery, never generic auto-unlink.
  sudo python3 -c 'import json,os,stat,sys; p=os.lstat(sys.argv[1]); expected=json.load(open(sys.argv[2])); assert stat.S_ISSOCK(p.st_mode) and stat.S_IMODE(p.st_mode)==0o600 and p.st_uid==10001 and [p.st_dev,p.st_ino,p.st_uid,p.st_mode]==expected; os.unlink(sys.argv[1]); assert not os.path.lexists(sys.argv[1])' "$STATE/btse.sock" "evidence/socket-$phase.json"
  sudo sha256sum "$STATE/tasks.json" > "evidence/journal-after-cleanup-$phase.txt"
  cmp "evidence/journal-before-$phase.txt" "evidence/journal-after-cleanup-$phase.txt"
  docker start btse-r50-ci
  probe
}
managed_recover queued
taskcall status | tee evidence/reopened.json
state evidence/reopened.json QUEUED
if request cancel | python3 -c 'import json,sys; d=json.load(sys.stdin); d["Token"]="R50_GENERATED_INVALID"; json.dump(d,sys.stdout)' | invoke > evidence/refused.json 2> evidence/refused.stderr; then
  echo 'Invalid generated credential unexpectedly accepted' >&2
  exit 1
else
  rc=$?
  test "$rc" = 4
fi
python3 -c 'import json; d=json.load(open("evidence/refused.json")); assert d["http_status"]==401'
taskcall status | tee evidence/after-refusal.json
state evidence/after-refusal.json QUEUED
taskcall cancel | tee evidence/cancelled.json
state evidence/cancelled.json CANCELLED
managed_recover cancelled
taskcall status | tee evidence/terminal-reopened.json
state evidence/terminal-reopened.json CANCELLED
docker inspect --format '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}}' btse-r50-ci | tee evidence/isolation.txt
test "$(cat evidence/isolation.txt)" = 'none true 10001:10001'
python3 rdte/r57/witness.py running --state "$STATE" --out evidence/runtime.json
sudo env PYTHONPATH="$PYTHONPATH" PYTHONDONTWRITEBYTECODE=1 GITHUB_ACTIONS="$GITHUB_ACTIONS" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" python3 rdte/r58/kernel_witness.py --state "$STATE" --marker "$RUNNER_TEMP/r57-owned.txt" --out evidence/kernel.json
docker stop btse-r50-ci
echo 'R57_REPLAY direct_stale_restart_refused=true fixture_managed_recovery=true queued_preserved=true http_401=true cancelled_terminal_preserved=true generated_only=true' | tee evidence/result.txt
