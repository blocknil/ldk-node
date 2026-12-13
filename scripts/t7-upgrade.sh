#!/usr/bin/env bash
# Blocknil (R2, T7 part 1 and T7b): drives tests/upgrade_r1_r2.rs across the R1 and R2 builds of
# ldk-node, as infra `docs/notes/upstream-sync-r2-t7-design.md` (v3) sets out.
#
#   scripts/t7-upgrade.sh build          copy the harness into the R1 worktree, compile both [R11]
#   scripts/t7-upgrade.sh t7             T7 part 1: the R1 → R2 run, its R1 → R1 control, item 4
#   scripts/t7-upgrade.sh t7b            T7b: B1, B1', B2 and the #5803 trials; then B1's control
#   scripts/t7-upgrade.sh red <name>     one red run (design, "How each check is proven red")
#   scripts/t7-upgrade.sh reds           every red run the test file can make
#   scripts/t7-upgrade.sh all            build, t7, t7b, reds
#
# Each run gets fresh daemons (bitcoind 31.1 and electrs-esplora a33e97e1 from ~/fork-gates/bin) on
# a fresh datadir with fixed ports, checked free first [S-e], and a fresh run directory: a
# directory R2 has touched is never reused [R10]. The run directories stay for the record (this
# script deletes nothing). Take a rust lane first: ~/satoshi/heavy-lock.sh take <name> rust.
#
# Environment (defaults in brackets):
#   T7_R1_TREE      the R1 worktree, detached at ldk-node 50c03307 [worktrees/ldk-r1-t7]
#   T7_R1_TARGET    its CARGO_TARGET_DIR; T7_R2_TARGET this worktree's
#   T7_SCRATCH      where run directories go [the session scratchpad]/t7-runs
#   T7_PORT_BASE    the first of the fixed ports [38400]
#   T7B_TRIALS      the #5803 trials [20]
set -euo pipefail

R2_TREE=$(cd "$(dirname "$0")/.." && pwd)
SCRATCHPAD=/private/tmp/claude-501/s/332430091435/scratchpad
R1_TREE=${T7_R1_TREE:-/Users/esraa/satoshi/blocknil/worktrees/ldk-r1-t7}
R1_REV=50c033079d218c595fa0a8306a7fdb0d0ff70196
R1_TARGET=${T7_R1_TARGET:-$SCRATCHPAD/r1-50c0-target}
R2_TARGET=${T7_R2_TARGET:-$SCRATCHPAD/r2-t7-ldk-target}
SCRATCH=${T7_SCRATCH:-$SCRATCHPAD/t7-runs}
PORT_BASE=${T7_PORT_BASE:-38400}
BITCOIND=$HOME/fork-gates/bin/bitcoind-31.1
ELECTRS=$HOME/fork-gates/bin/electrs-esplora_a33e97e1a1fc63fa9c20a116bb92579bbf43b254
export RUSTFLAGS="--cfg no_download --cfg buggy_electrum_sync"

# Fixed ports: nodes at base+0..59 (T7, ten per pair) or base+0..2 (T7b); the daemons above.
RPC_PORT=$((PORT_BASE + 200))
HTTP_PORT=$((PORT_BASE + 202))
ELECTRUM_PORT=$((PORT_BASE + 203))
MONITOR_PORT=$((PORT_BASE + 204))

log() { printf '%s t7: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "FAIL: $*"; exit 1; }

# ---------------------------------------------------------------------------------------------
# Builds [R11]: both, before any R1 phase starts.
# ---------------------------------------------------------------------------------------------

bin_of() { cat "$SCRATCH/bin-$1"; }

compile() { # <build> <tree> <target>
	local build=$1 tree=$2 target=$3 out
	log "compiling $build in $tree"
	out=$(cd "$tree" && T7_BUILD=$build CARGO_TARGET_DIR=$target \
		cargo test --features blip36-test-peer --test upgrade_r1_r2 --no-run --message-format=json \
		| python3 -c 'import json,sys
for l in sys.stdin:
    try: m = json.loads(l)
    except ValueError: continue
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "upgrade_r1_r2" and m.get("executable"):
        print(m["executable"])')
	[ -x "$out" ] || die "no $build test binary"
	mkdir -p "$SCRATCH"
	# The binary is copied, so a later build of the other worktree can't swap it under a run.
	cp "$out" "$SCRATCH/upgrade_r1_r2-$build"
	echo "$SCRATCH/upgrade_r1_r2-$build" > "$SCRATCH/bin-$build"
	log "$build: $(bin_of "$build")"
}

cmd_build() {
	# R1 is a scratch detached worktree: only the test file is added there [R12].
	[ "$(git -C "$R1_TREE" rev-parse HEAD)" = "$R1_REV" ] || die "$R1_TREE is not at $R1_REV"
	local dirty
	dirty=$(git -C "$R1_TREE" status --porcelain | grep -v '^?? tests/upgrade_r1_r2.rs$' || true)
	[ -z "$dirty" ] || die "$R1_TREE has other changes: $dirty"
	cp "$R2_TREE/tests/upgrade_r1_r2.rs" "$R1_TREE/tests/upgrade_r1_r2.rs"
	compile r2 "$R2_TREE" "$R2_TARGET"
	compile r1 "$R1_TREE" "$R1_TARGET"
}

# ---------------------------------------------------------------------------------------------
# The chain: fresh daemons per run.
# ---------------------------------------------------------------------------------------------

port_free() { ! lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

check_ports() {
	local p
	for p in $(seq "$PORT_BASE" $((PORT_BASE + 59))) "$RPC_PORT" "$HTTP_PORT" "$ELECTRUM_PORT" "$MONITOR_PORT"; do
		port_free "$p" || die "port $p is in use"
	done
}

CHAIN_PIDS=()

chain_start() { # <run dir> [extra bitcoind args...]
	local run=$1; shift
	check_ports
	mkdir -p "$run/chain/bitcoind" "$run/chain/electrs"
	"$BITCOIND" -regtest -datadir="$run/chain/bitcoind" -server=1 -listen=0 -rpcport="$RPC_PORT" \
		-rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -txindex=1 -rest -fallbackfee=0.0002 \
		-printtoconsole=0 "$@" &
	CHAIN_PIDS+=($!)
	local cookie=$run/chain/bitcoind/regtest/.cookie i
	for i in $(seq 1 60); do [ -s "$cookie" ] && break; sleep 1; done
	[ -s "$cookie" ] || die "bitcoind didn't start"
	# The cookie is read from its file by electrs's argv only for this regtest scratch chain.
	"$ELECTRS" --network regtest --db-dir "$run/chain/electrs" --cookie "$(cat "$cookie")" \
		--daemon-dir "$run/chain/bitcoind" --daemon-rpc-addr "127.0.0.1:$RPC_PORT" --jsonrpc-import \
		--electrum-rpc-addr "127.0.0.1:$ELECTRUM_PORT" --monitoring-addr "127.0.0.1:$MONITOR_PORT" \
		--http-addr "127.0.0.1:$HTTP_PORT" >"$run/chain/electrs.log" 2>&1 &
	CHAIN_PIDS+=($!)
	for i in $(seq 1 120); do
		curl -sf "http://127.0.0.1:$HTTP_PORT/blocks/tip/height" >/dev/null && break
		sleep 1
	done
	curl -sf "http://127.0.0.1:$HTTP_PORT/blocks/tip/height" >/dev/null || die "electrs didn't start"
	export T7_BITCOIND_RPC=127.0.0.1:$RPC_PORT T7_BITCOIND_COOKIE=$cookie
	export T7_ESPLORA_URL=http://127.0.0.1:$HTTP_PORT
	log "chain up: bitcoind ${CHAIN_PIDS[0]}, electrs ${CHAIN_PIDS[1]}"
}

chain_stop() {
	local p
	for p in "${CHAIN_PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
	for p in "${CHAIN_PIDS[@]:-}"; do [ -n "$p" ] && wait "$p" 2>/dev/null || true; done
	CHAIN_PIDS=()
}

ROLE_PIDS=()

cleanup() {
	local p
	for p in "${ROLE_PIDS[@]:-}"; do [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true; done
	chain_stop
}
trap cleanup EXIT

new_run() { # <name>
	local run
	run=$SCRATCH/$1-$(date +%Y%m%dT%H%M%S)-$$
	mkdir -p "$run/logs"
	echo "$run"
}

# ---------------------------------------------------------------------------------------------
# Roles: the test binary of a build, in its own process.
# ---------------------------------------------------------------------------------------------

# Not in `$(...)`: the process must be this shell's child, to be waited on. Sets ROLE_PID.
ROLE_PID=
start_role() { # <run> <build> <role> <log name> [VAR=value...]
	local run=$1 build=$2 role=$3 name=$4; shift 4
	env T7_ROLE="$role" T7_RUN_DIR="$run" T7_PORT_BASE="$PORT_BASE" "$@" \
		"$(bin_of "$build")" --ignored --exact t7_harness --nocapture --test-threads=1 \
		>>"$run/logs/$name.log" 2>&1 &
	ROLE_PID=$!
}

# [R10] Every process that ever started on a node directory has exited: each `t7-owner` line's pid
# no longer runs with that start time.
confirm_exited() { # <run> <build>
	local run=$1 build=$2 line pid start now
	while IFS= read -r line; do
		case $line in "$build":*) ;; *) continue ;; esac
		pid=${line#*:}; pid=${pid%%:*}; start=${line#*:*:}
		now=$(ps -o lstart= -p "$pid" 2>/dev/null | sed 's/^ *//;s/ *$//' || true)
		[ "$now" != "$start" ] || die "the $build process $pid ($start) still runs"
	done < <(find "$run/nodes" -name t7-owner -exec cat {} + 2>/dev/null)
	log "every $build process has exited"
}

wait_role() { # <pid> <what>: fails on a non-zero exit
	local status=0
	wait "$1" || status=$?
	[ "$status" -eq 0 ] || die "$2 exited with $status"
}

# ---------------------------------------------------------------------------------------------
# T7 part 1.
# ---------------------------------------------------------------------------------------------

t7_run() { # <second build: r2, or r1 for the control> [extra bitcoind args...]; prints the run
	local second=$1; shift
	local run pid
	run=$(new_run "t7-$second")
	log "T7 run ($second) in $run"
	chain_start "$run" "$@" >&2
	start_role "$run" r1 t7-r1 r1-phase
	pid=$ROLE_PID
	wait_role "$pid" "the R1 phase" >&2
	confirm_exited "$run" r1 >&2
	start_role "$run" "$second" t7-upgrade "$second-phase"
	pid=$ROLE_PID
	wait_role "$pid" "the $second phase" >&2
	chain_stop
	echo "$run"
}

cmd_t7() {
	local r2 control pid
	r2=$(t7_run r2)
	control=$(t7_run r1)
	start_role "$r2" r2 t7-compare compare T7_RESULTS_R2="$r2/results/r2.json" \
		T7_RESULTS_CONTROL="$control/results/control.json"
	pid=$ROLE_PID
	wait_role "$pid" "item 4's comparison"
	log "T7 green: $r2 against $control"
}

# ---------------------------------------------------------------------------------------------
# T7b: two roles in two processes; if either fails (`steps/failed`), both are killed [S-d].
# ---------------------------------------------------------------------------------------------

alive() { kill -0 "$1" 2>/dev/null; }

kill_on_failure() { # <run> <pids...>: returns 1 if `failed` appeared
	local run=$1; shift
	if [ -e "$run/steps/failed" ]; then
		local p
		for p in "$@"; do kill -9 "$p" 2>/dev/null || true; done
		log "failed: $(cat "$run/steps/failed")"
		return 1
	fi
}

t7b_run() { # <provider build after setup: r2, or r1 for B1's control>
	local pb=$1 run provider customer status trials=${T7B_TRIALS:-20}
	[ "$pb" = r2 ] || trials=0
	run=$(new_run "t7b-$pb")
	log "T7b run ($pb) in $run"
	chain_start "$run"
	# B1 1-3, both on R1.
	start_role "$run" r1 t7b-provider setup-provider T7B_PHASE=setup
	provider=$ROLE_PID
	start_role "$run" r1 t7b-customer setup-customer T7B_PHASE=setup
	customer=$ROLE_PID
	while alive "$provider" || alive "$customer"; do
		kill_on_failure "$run" "$provider" "$customer" || die "T7b setup"
		sleep 1
	done
	wait_role "$customer" "T7b's setup customer"
	wait_role "$provider" "T7b's setup provider"
	confirm_exited "$run" r1
	# B1 4-5: the provider on its new build; the R1 customer starts again.
	start_role "$run" "$pb" t7b-provider b1-provider T7B_PHASE=b1
	provider=$ROLE_PID
	while [ ! -e "$run/steps/b1-provider-up" ]; do
		kill_on_failure "$run" "$provider" || die "B1"
		alive "$provider" || die "B1's provider exited"
		sleep 1
	done
	start_role "$run" r1 t7b-customer b1-customer T7B_PHASE=b1 T7B_TRIALS="$trials"
	customer=$ROLE_PID
	while alive "$provider"; do
		kill_on_failure "$run" "$provider" "$customer" || die "B1"
		sleep 1
	done
	wait_role "$provider" "B1's provider"
	# B1': the provider restarts, the R1 customer running; then B2 and the trials.
	start_role "$run" "$pb" t7b-provider b1p-provider T7B_PHASE=b1p T7B_TRIALS="$trials"
	provider=$ROLE_PID
	while alive "$customer"; do
		kill_on_failure "$run" "$provider" "$customer" || die "B1'"
		sleep 1
	done
	wait_role "$customer" "B1's customer"
	# B2: the R1 customer restarts. Each trial kills it by abort; it is started again until the
	# provider is done.
	local phase=b2 n=0
	while alive "$provider"; do
		start_role "$run" r1 t7b-customer "customer-$phase-$n" T7B_PHASE=$phase T7B_TRIALS="$trials"
		customer=$ROLE_PID
		while alive "$customer"; do
			kill_on_failure "$run" "$provider" "$customer" || die "T7b"
			sleep 0.2
		done
		status=0; wait "$customer" || status=$?
		kill_on_failure "$run" "$provider" || die "T7b"
		# 134 is SIGABRT: a trial's kill. Anything else but 0 fails.
		[ "$status" -eq 0 ] || [ "$status" -eq 134 ] || die "T7b's customer exited with $status"
		[ "$status" -eq 0 ] && break
		phase=trials; n=$((n + 1))
	done
	wait_role "$provider" "T7b's provider"
	confirm_exited "$run" r1
	chain_stop
	echo "$run"
}

cmd_t7b() {
	t7b_run r2
	t7b_run r1
	log "T7b green"
}

# ---------------------------------------------------------------------------------------------
# Red runs: each with its fault in, and each must fail on its own check.
# ---------------------------------------------------------------------------------------------

# The fault's name (T7_RED), the flow it runs in, and the text its failure must carry.
red_case() {
	case $1 in
		force_close) echo "t7 item 5|a channel closed" ;;
		bad_broadcast) echo "t7 item 5: a failed broadcast" ;;
		money_skip_fee | money_double_fee) echo "t7 item 3" ;;
		old_state) echo "t7 item [0-9]|a channel closed" ;;
		delete_purchase_key) echo "t7 item 8" ;;
		s3_confirm) echo "t7 S3: " ;;
		s4_release) echo "t7 S4 \\(N4\\)" ;;
		stfu_match | stfu_offset0) echo "t7 item 6" ;;
		forced_same) echo "t7b rule N2" ;;
		sentinel) echo "probe T7 sentinel: an R1 role refuses" ;;
		reason_5803) echo "none" ;;
		*) die "unknown red run $1" ;;
	esac
}

cmd_red() {
	local name=$1 spec flow pattern run status=0
	spec=$(red_case "$name"); flow=${spec%% *}; pattern=${spec#* }
	export T7_RED=$name
	case $flow in
		none)
			# The #5803 reason rule's fault (R2 stops sending #5803's reason) lives in
			# rust-lightning, not in the test file: it needs a scratch patch of R2's library.
			log "red $name: not made here: it needs a scratch rust-lightning patch"
			return 2 ;;
		probe)
			run=$(new_run red-sentinel)
			mkdir -p "$run/nodes/probe"
			local pid
			start_role "$run" r2 sentinel-probe probe-r2 T7_PROBE_DIR="$run/nodes/probe"
			pid=$ROLE_PID
			wait_role "$pid" "the R2 probe"
			start_role "$run" r1 sentinel-probe probe-r1 T7_PROBE_DIR="$run/nodes/probe"
			pid=$ROLE_PID
			wait "$pid" || status=$? ;;
		t7)
			local extra=()
			# A replacement bitcoind refuses (BIP 125's increment over the relay fee).
			[ "$name" = bad_broadcast ] && extra=(-incrementalrelayfee=0.01)
			( t7_run r2 ${extra[@]+"${extra[@]}"} ) || status=$?
			run=$(ls -dt "$SCRATCH"/t7-r2-* | head -1) ;;
		t7b)
			( t7b_run r2 ) || status=$?
			run=$(ls -dt "$SCRATCH"/t7b-r2-* | head -1) ;;
	esac
	[ "$status" -ne 0 ] || die "red $name: the run passed with the fault in"
	if grep -Eq "$pattern" "$run/steps/failed" "$run"/logs/*.log 2>/dev/null; then
		log "red $name: failed as it must ($pattern), in $run"
	else
		die "red $name: failed, but not on its check ($pattern): see $run"
	fi
	unset T7_RED
}

cmd_reds() {
	local r
	for r in force_close bad_broadcast money_skip_fee money_double_fee old_state delete_purchase_key \
		s3_confirm s4_release stfu_match stfu_offset0 forced_same sentinel; do
		cmd_red "$r"
	done
	log "every red run failed on its check; reason_5803 isn't made by the test file"
}

case ${1:-} in
	build) cmd_build ;;
	t7) cmd_t7 ;;
	t7b) cmd_t7b ;;
	red) cmd_red "${2:?red <name>}" ;;
	reds) cmd_reds ;;
	all) cmd_build; cmd_t7; cmd_t7b; cmd_reds ;;
	*) sed -n '2,22p' "$0"; exit 2 ;;
esac
