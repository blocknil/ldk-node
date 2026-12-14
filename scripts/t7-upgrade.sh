#!/usr/bin/env bash
# Blocknil (R2, T7 part 1 and T7b): drives tests/upgrade_r1_r2.rs across the R1 and R2 builds of
# ldk-node, as infra `docs/notes/upstream-sync-r2-t7-design.md` (v3) sets out.
#
#   scripts/t7-upgrade.sh build          copy the harness into the R1 worktree, compile both [R11]
#   scripts/t7-upgrade.sh build-red5803  make and compile the #5803 reason-rule red's scratch R2
#   scripts/t7-upgrade.sh t7             T7 part 1: the R1 → R2 run, its R1 → R1 control, item 4
#   scripts/t7-upgrade.sh t7b            T7b: B1, B1', B2 and the #5803 trials; then B1's control
#   scripts/t7-upgrade.sh red <name>     one red run (design, "How each check is proven red")
#   scripts/t7-upgrade.sh reds           every red run
#   scripts/t7-upgrade.sh all            build, build-red5803, t7, t7b, reds
#
# Each run gets fresh daemons (bitcoind 31.1 and electrs-esplora a33e97e1 from ~/fork-gates/bin) on
# a fresh datadir with fixed ports, checked free first [S-e], and a fresh run directory: a
# directory R2 has touched is never reused [R10]. A run fails if a role exits non-zero or any
# process wrote `steps/failed`. Run directories stay for the record (this script deletes nothing).
# Take a rust lane first: ~/satoshi/heavy-lock.sh take <name> rust.
#
# Environment:
#   T7_SCRATCH      required: where run directories, binaries and scratch trees go
#   T7_R1_TREE      the R1 worktree, detached at ldk-node 50c03307 [worktrees/ldk-r1-t7]
#   T7_R1_TARGET    its CARGO_TARGET_DIR [$T7_SCRATCH/r1-50c0-target]
#   T7_R2_TARGET    this worktree's [$T7_SCRATCH/r2-t7-ldk-target]
#   T7_RED_TARGET   the #5803 red's [$T7_SCRATCH/r2-red5803-target]
#   T7_RL_REPO      a rust-lightning fork checkout holding f04be5e28 [worktrees/rl-r10]
#   T7_PORT_BASE    the first of the fixed ports [38400]
#   T7B_TRIALS      the #5803 trials [20]
set -uo pipefail

SCRATCH=${T7_SCRATCH:?set T7_SCRATCH to a scratch directory}
R2_TREE=$(cd "$(dirname "$0")/.." && pwd)
WORKTREES=/Users/esraa/satoshi/blocknil/worktrees
R1_TREE=${T7_R1_TREE:-$WORKTREES/ldk-r1-t7}
R1_REV=50c033079d218c595fa0a8306a7fdb0d0ff70196
R2_REV=4d9da283e05862422f45ad6c330189a5ff1035fc
RL_REV=f04be5e288bee46ebdd3cb9228f708f9197d6e38
RL_REPO=${T7_RL_REPO:-$WORKTREES/rl-r10}
R1_TARGET=${T7_R1_TARGET:-$SCRATCH/r1-50c0-target}
R2_TARGET=${T7_R2_TARGET:-$SCRATCH/r2-t7-ldk-target}
RED_TARGET=${T7_RED_TARGET:-$SCRATCH/r2-red5803-target}
RED_RL=$SCRATCH/rl-r10-red5803
RED_LDK=$SCRATCH/ldk-r2-red5803
RUNS=$SCRATCH/t7-runs
PORT_BASE=${T7_PORT_BASE:-38400}
BITCOIND=$HOME/fork-gates/bin/bitcoind-31.1
ELECTRS=$HOME/fork-gates/bin/electrs-esplora_a33e97e1a1fc63fa9c20a116bb92579bbf43b254
export RUSTFLAGS="--cfg no_download --cfg buggy_electrum_sync"

# Fixed ports: nodes at base+0..69 (T7, ten per pair) or base+0..2 (T7b); the daemons above.
RPC_PORT=$((PORT_BASE + 200))
HTTP_PORT=$((PORT_BASE + 202))
ELECTRUM_PORT=$((PORT_BASE + 203))
MONITOR_PORT=$((PORT_BASE + 204))

log() { printf '%s t7: %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
# A failure inside a run: logged, and returned, so the run is torn down and a red run can go on.
fail() { log "FAIL: $*"; return 1; }
die() { log "FAIL: $*"; exit 1; }

# The current run's directory, set by new_run (never returned through `$(...)`: a run's processes
# must be this shell's children, and its daemons must be torn down by this shell).
RUN=
CHAIN_PIDS=()
ROLE_PIDS=()

# ---------------------------------------------------------------------------------------------
# Builds [R11]: both, before any R1 phase starts.
# ---------------------------------------------------------------------------------------------

bin_of() { cat "$SCRATCH/bin-$1"; }

compile() { # <name> <T7_BUILD> <tree> <target>
	local name=$1 build=$2 tree=$3 target=$4 out pid
	log "compiling $name ($build) in $tree"
	(cd "$tree" && T7_BUILD=$build CARGO_TARGET_DIR=$target \
		cargo test --features blip36-test-peer --test upgrade_r1_r2 --no-run --message-format=json \
		>"$SCRATCH/build-$name.json" 2>"$SCRATCH/build-$name.log") &
	pid=$!
	# Low priority: cargo (the subshell's child) is reniced once it runs; rustc inherits it.
	sleep 1
	renice -n 19 -p "$pid" $(pgrep -P "$pid") >/dev/null 2>&1 || true
	wait "$pid" || die "$name: cargo failed, see $SCRATCH/build-$name.log"
	out=$(python3 -c 'import json,sys
for l in open(sys.argv[1]):
    try: m = json.loads(l)
    except ValueError: continue
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "upgrade_r1_r2" and m.get("executable"):
        print(m["executable"])' "$SCRATCH/build-$name.json")
	[ -x "$out" ] || die "no $name test binary"
	# Copied, so a later build of the same tree can't swap the binary under a run; copied beside it
	# and renamed into place, so a run already started keeps its own (a copy over it in place
	# would rewrite the file a running role has mapped).
	cp "$out" "$SCRATCH/upgrade_r1_r2-$name.new" || die "copying the $name binary"
	mv -f "$SCRATCH/upgrade_r1_r2-$name.new" "$SCRATCH/upgrade_r1_r2-$name" || die "placing the $name binary"
	echo "$SCRATCH/upgrade_r1_r2-$name" >"$SCRATCH/bin-$name"
	log "$name: $(bin_of "$name")"
}

cmd_build() {
	mkdir -p "$SCRATCH"
	# R1 is a scratch detached worktree: only the test file is added there [R12].
	[ "$(git -C "$R1_TREE" rev-parse HEAD)" = "$R1_REV" ] || die "$R1_TREE is not at $R1_REV"
	local dirty
	dirty=$(git -C "$R1_TREE" status --porcelain | grep -v '^?? tests/upgrade_r1_r2.rs$' || true)
	[ -z "$dirty" ] || die "$R1_TREE has other changes: $dirty"
	cp "$R2_TREE/tests/upgrade_r1_r2.rs" "$R1_TREE/tests/upgrade_r1_r2.rs" || die "copying to R1"
	compile r2 r2 "$R2_TREE" "$R2_TARGET"
	compile r1 r1 "$R1_TREE" "$R1_TARGET"
}

# The #5803 reason rule's red (design, red table): R2 with AbortReason::PreviouslySignedTransaction's
# text changed, so its refusals carry another reason. A scratch copy of ldk-node 4d9da283 (git
# archive) whose rust-lightning patch points, by path, at a scratch detached worktree of the fork at
# f04be5e28 with that one line changed. Neither the fork's checkout nor this worktree is edited.
cmd_build_red5803() {
	mkdir -p "$SCRATCH"
	if [ ! -d "$RED_RL" ]; then
		git -C "$RL_REPO" worktree add --detach "$RED_RL" "$RL_REV" || die "the scratch rust-lightning worktree"
	fi
	[ "$(git -C "$RED_RL" rev-parse HEAD)" = "$RL_REV" ] || die "$RED_RL is not at $RL_REV"
	local file=$RED_RL/lightning/src/ln/interactivetxs.rs
	python3 - "$file" <<'PY' || die "changing the #5803 reason"
import sys
p = sys.argv[1]
s = open(p).read()
old = '"Negotiated transaction was already signed for in an abandoned negotiation"'
new = '"T7 red: the #5803 reason, changed"'
if new not in s:
    assert s.count(old) == 1, "the #5803 reason, not once"
    s = s.replace(old, new)
    open(p, "w").write(s)
PY
	# The only change in the scratch fork.
	[ "$(git -C "$RED_RL" diff --numstat | wc -l | tr -d ' ')" = 1 ] || die "$RED_RL has other changes"
	if [ ! -d "$RED_LDK" ]; then
		mkdir -p "$RED_LDK"
		git -C "$R2_TREE" archive "$R2_REV" | tar -x -C "$RED_LDK" || die "archiving ldk-node $R2_REV"
	fi
	python3 - "$RED_LDK/Cargo.toml" "$RED_RL" "$RL_REV" <<'PY' || die "pointing the patch at $RED_RL"
import re, sys
p, rl, rev = sys.argv[1:]
s = open(p).read()
pat = re.compile(r'^(lightning[a-z-]*) = \{ git = "https://github.com/blocknil/rust-lightning", rev = "' + rev + r'" \}$', re.M)
s, n = pat.subn(lambda m: f'{m.group(1)} = {{ path = "{rl}/{m.group(1)}" }}', s)
assert n in (0, 12), f"{n} patch lines"
assert s.count(f'path = "{rl}/') == 12, "the 12 crates by path"
open(p, "w").write(s)
PY
	cp "$R2_TREE/tests/upgrade_r1_r2.rs" "$RED_LDK/tests/upgrade_r1_r2.rs" || die "copying the harness"
	compile r2red r2 "$RED_LDK" "$RED_TARGET"
}

# ---------------------------------------------------------------------------------------------
# The chain: fresh daemons per run.
# ---------------------------------------------------------------------------------------------

# A JSON-RPC call to this run's bitcoind; the cookie goes to curl on stdin, not its argv.
rpc() { # <method> <params as JSON>
	printf 'user = "%s"\n' "$(cat "$RUN/chain/bitcoind/regtest/.cookie")" |
		curl -s -K - -H 'content-type: text/plain' \
			--data "{\"jsonrpc\":\"1.0\",\"id\":\"t7\",\"method\":\"$1\",\"params\":$2}" \
			"http://127.0.0.1:$RPC_PORT/"
}

port_free() { ! lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

check_ports() {
	local p
	for p in $(seq "$PORT_BASE" $((PORT_BASE + 69))) "$RPC_PORT" "$HTTP_PORT" "$ELECTRUM_PORT" "$MONITOR_PORT"; do
		port_free "$p" || fail "port $p is in use" || return 1
	done
}

chain_start() { # [extra bitcoind args...]
	check_ports || return 1
	mkdir -p "$RUN/chain/bitcoind" "$RUN/chain/electrs"
	"$BITCOIND" -regtest -datadir="$RUN/chain/bitcoind" -server=1 -listen=0 -rpcport="$RPC_PORT" \
		-rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -txindex=1 -rest -fallbackfee=0.0002 \
		-printtoconsole=0 "$@" &
	CHAIN_PIDS+=($!)
	local cookie=$RUN/chain/bitcoind/regtest/.cookie i
	for i in $(seq 1 60); do [ -s "$cookie" ] && break; sleep 1; done
	[ -s "$cookie" ] || fail "bitcoind didn't start" || return 1
	# One block before electrs: a fresh regtest chain (genesis only) reports
	# `initialblockdownload: true` until a block is mined, and electrs-esplora a33e97e1 serves HTTP
	# only after its initial sync, which waits for bitcoind to leave IBD (seen 2026-12-13: no HTTP
	# in 30 s at height 0, HTTP 6 s after one block). It pays `raw(51)` (OP_TRUE), no wallet's; the
	# harness's premine counts from the height it finds (`Chain::premine`).
	for i in $(seq 1 60); do rpc getblockcount '[]' | grep -q '"result":[0-9]' && break; sleep 1; done
	rpc generatetodescriptor '[1,"raw(51)#8lvh9jxk"]' | grep -q '"result":\["*[0-9a-f]\{64\}' \
		|| fail "mining the first block" || return 1
	# The cookie goes to electrs's argv: a regtest scratch chain's, for this run only.
	"$ELECTRS" --network regtest --db-dir "$RUN/chain/electrs" --cookie "$(cat "$cookie")" \
		--daemon-dir "$RUN/chain/bitcoind" --daemon-rpc-addr "127.0.0.1:$RPC_PORT" --jsonrpc-import \
		--electrum-rpc-addr "127.0.0.1:$ELECTRUM_PORT" --monitoring-addr "127.0.0.1:$MONITOR_PORT" \
		--http-addr "127.0.0.1:$HTTP_PORT" >"$RUN/chain/electrs.log" 2>&1 &
	CHAIN_PIDS+=($!)
	for i in $(seq 1 120); do
		curl -sf "http://127.0.0.1:$HTTP_PORT/blocks/tip/height" >/dev/null && break
		sleep 1
	done
	curl -sf "http://127.0.0.1:$HTTP_PORT/blocks/tip/height" >/dev/null || fail "electrs didn't start" || return 1
	export T7_BITCOIND_RPC=127.0.0.1:$RPC_PORT T7_BITCOIND_COOKIE=$cookie
	export T7_ESPLORA_URL=http://127.0.0.1:$HTTP_PORT
	log "chain up: bitcoind ${CHAIN_PIDS[0]}, electrs ${CHAIN_PIDS[1]}"
}

# Ends a run, passed or failed: every role it started is killed, then its daemons stop.
end_run() {
	local p
	for p in ${ROLE_PIDS[@]+"${ROLE_PIDS[@]}"}; do kill -9 "$p" 2>/dev/null || true; done
	for p in ${ROLE_PIDS[@]+"${ROLE_PIDS[@]}"}; do wait "$p" 2>/dev/null || true; done
	ROLE_PIDS=()
	for p in ${CHAIN_PIDS[@]+"${CHAIN_PIDS[@]}"}; do kill "$p" 2>/dev/null || true; done
	for p in ${CHAIN_PIDS[@]+"${CHAIN_PIDS[@]}"}; do wait "$p" 2>/dev/null || true; done
	CHAIN_PIDS=()
}
trap end_run EXIT

new_run() { # <name>: sets RUN
	RUN=$RUNS/$1-$(date +%Y%m%dT%H%M%S)-$$
	mkdir -p "$RUN/logs"
	log "run $RUN"
}

# ---------------------------------------------------------------------------------------------
# Roles: the test binary of a build, in its own process.
# ---------------------------------------------------------------------------------------------

# Not in `$(...)`: the process must be this shell's child, to be waited on and killed. Sets
# ROLE_PID, and adds it to ROLE_PIDS so a failure on either side kills both.
ROLE_PID=
start_role() { # <build> <role> <log name> [VAR=value...]
	local build=$1 role=$2 name=$3; shift 3
	env T7_ROLE="$role" T7_RUN_DIR="$RUN" T7_PORT_BASE="$PORT_BASE" "$@" \
		"$(bin_of "$build")" --ignored --exact t7_harness --nocapture --test-threads=1 \
		>>"$RUN/logs/$name.log" 2>&1 &
	ROLE_PID=$!
	ROLE_PIDS+=("$ROLE_PID")
}

no_failure() { # fails if any process of the run wrote `steps/failed`
	[ ! -e "$RUN/steps/failed" ] || fail "steps/failed: $(cat "$RUN/steps/failed")"
}

wait_role() { # <pid> <what>: fails on a non-zero exit, or on `steps/failed`
	local status=0
	# `steps/failed` while the role still runs fails the run at once; `fail` returns, the caller
	# returns, and `end_run` kills the role and the chain. A role that failed but hangs can't hold
	# the run (and the slot).
	watch "$2" "$1" || return 1
	wait "$1" || status=$?
	[ "$status" -eq 0 ] || fail "$2 exited with $status" || return 1
	no_failure
}

# [R10] Every process that ever started on a node directory of this build has exited: each
# `t7-owner` line's pid no longer runs with that start time. There must be such lines.
confirm_exited() { # <build>
	local build=$1 line pid start now lines=0
	while IFS= read -r line; do
		case $line in "$build":*) ;; *) continue ;; esac
		lines=$((lines + 1))
		pid=${line#*:}; pid=${pid%%:*}; start=${line#*:*:}
		now=$(ps -o lstart= -p "$pid" 2>/dev/null | sed 's/^ *//;s/ *$//' || true)
		[ "$now" != "$start" ] || fail "the $build process $pid ($start) still runs" || return 1
	done < <(find "$RUN/nodes" -name t7-owner -exec cat {} + 2>/dev/null)
	[ "$lines" -gt 0 ] || fail "no $build line in any t7-owner" || return 1
	log "every $build process has exited ($lines starts)"
}

alive() { kill -0 "$1" 2>/dev/null; }

# ---------------------------------------------------------------------------------------------
# T7 part 1.
# ---------------------------------------------------------------------------------------------

t7_run() { # <second build: r2, or r1 for the control> [extra bitcoind args...]
	local second=$1; shift
	new_run "t7-$second"
	chain_start "$@" || return 1
	start_role r1 t7-r1 r1-phase
	wait_role "$ROLE_PID" "the R1 phase" || return 1
	confirm_exited r1 || return 1
	start_role "$second" t7-upgrade "$second-phase"
	wait_role "$ROLE_PID" "the $second phase" || return 1
	end_run
}

cmd_t7() {
	local r2 control
	t7_run r2 || die "T7 (R2) in $RUN"
	r2=$RUN
	t7_run r1 || die "T7's control in $RUN"
	control=$RUN
	RUN=$r2
	start_role r2 t7-compare compare T7_RESULTS_R2="$r2/results/r2.json" \
		T7_RESULTS_CONTROL="$control/results/control.json"
	wait_role "$ROLE_PID" "item 4's comparison" || die "item 4"
	log "T7 green: $r2 against $control"
}

# ---------------------------------------------------------------------------------------------
# T7b: two roles in two processes; if either fails (`steps/failed`), both are killed [S-d].
# ---------------------------------------------------------------------------------------------

watch() { # <what> <pids...>: while the first runs, fails at once on `steps/failed`
	local what=$1; shift
	while alive "$1"; do
		no_failure || fail "$what" || return 1
		sleep 0.2
	done
}

t7b_run() { # <provider build after setup: r2, r1 (B1's control) or r2red>
	local pb=$1 provider customer status trials=${T7B_TRIALS:-20}
	[ "$pb" != r1 ] || trials=0
	new_run "t7b-$pb"
	chain_start || return 1
	# B1 1-3, both on R1.
	start_role r1 t7b-provider setup-provider T7B_PHASE=setup
	provider=$ROLE_PID
	start_role r1 t7b-customer setup-customer T7B_PHASE=setup
	customer=$ROLE_PID
	watch "T7b's setup" "$customer" || return 1
	wait_role "$customer" "T7b's setup customer" || return 1
	wait_role "$provider" "T7b's setup provider" || return 1
	confirm_exited r1 || return 1
	# B1 4-5: the provider on its new build; the R1 customer starts again.
	start_role "$pb" t7b-provider b1-provider T7B_PHASE=b1
	provider=$ROLE_PID
	while [ ! -e "$RUN/steps/b1-provider-up" ]; do
		no_failure || return 1
		alive "$provider" || fail "B1's provider exited" || return 1
		sleep 0.2
	done
	start_role r1 t7b-customer b1-customer T7B_PHASE=b1 T7B_TRIALS="$trials"
	customer=$ROLE_PID
	watch "B1" "$provider" || return 1
	wait_role "$provider" "B1's provider" || return 1
	# B1': the provider restarts, the R1 customer running; then B2 and the trials.
	start_role "$pb" t7b-provider b1p-provider T7B_PHASE=b1p T7B_TRIALS="$trials"
	provider=$ROLE_PID
	watch "B1'" "$customer" || return 1
	wait_role "$customer" "B1's customer" || return 1
	# B2: the R1 customer restarts. Each trial kills it by abort; it is started again until the
	# provider is done.
	local phase=b2 n=0
	while alive "$provider"; do
		start_role r1 t7b-customer "customer-$phase-$n" T7B_PHASE=$phase T7B_TRIALS="$trials"
		customer=$ROLE_PID
		watch "T7b" "$customer" || return 1
		status=0; wait "$customer" || status=$?
		no_failure || return 1
		# 134 is SIGABRT: a trial's kill. Anything else but 0 fails.
		[ "$status" -eq 0 ] || [ "$status" -eq 134 ] || fail "T7b's customer exited with $status" || return 1
		[ "$status" -eq 0 ] && break
		phase=trials; n=$((n + 1))
	done
	wait_role "$provider" "T7b's provider" || return 1
	confirm_exited r1 || return 1
	end_run
}

cmd_t7b() {
	t7b_run r2 || die "T7b in $RUN"
	t7b_run r1 || die "B1's control in $RUN"
	log "T7b green"
}

# ---------------------------------------------------------------------------------------------
# Red runs: each with its fault in, and each must fail on its own check: its assertion's message
# in `steps/failed`, never a line of a passing check or a timeout.
# ---------------------------------------------------------------------------------------------

red_flow() {
	case $1 in
		force_close | bad_broadcast | money_skip_fee | money_double_fee | old_state | \
			delete_purchase_key | s3_confirm | s4_release | stfu_match | stfu_offset0) echo t7 ;;
		forced_same | step5_no_abort) echo t7b ;;
		reason_5803) echo t7b-red5803 ;;
		sentinel) echo probe ;;
		*) die "unknown red run $1" ;;
	esac
}

red_pattern() { # an extended regex, matched against `steps/failed` only
	case $1 in
		# Item 5's broadcast and spend checks, not item 1's "a channel closed".
		force_close | old_state)
			echo 'item 5: [0-9a-f]{64} spends the funding [0-9a-f]{64}:[0-9]+ and isn.t an expected splice|item 5: the funding [0-9a-f]{64}:[0-9]+ is spent by [0-9a-f]{64}, not an expected splice' ;;
		# Narrowed to the red's own replacement by `cmd_red`, from the txid the red writes.
		bad_broadcast) echo 'item 5: a failed broadcast, decoded: [0-9a-f]{64}' ;;
		money_skip_fee) echo 'item 3 s[0-9a-z]+: the customer moved by X less the fee' ;;
		money_double_fee) echo 'item 3 s[0-9a-z]+: totals conserved to the sat, less bitcoind.s fees' ;;
		delete_purchase_key) echo 'item 8: s1 provider purchases \(item 8\): ' ;;
		s3_confirm) echo 'S3: the splice in the mempool|S3: in no block|S3: no block mined' ;;
		s4_release) echo 'S4 \(N4\): held parts|S4 \(N4\): a part Held' ;;
		stfu_match | stfu_offset0) echo 'item 6 s[0-9a-z]+: the (provider|customer).s stfu count' ;;
		forced_same) echo 'the forced different round was refused \(#5803, rule N2\)' ;;
		step5_no_abort) echo 'trial [0-9]+: the provider got the customer.s tx_signatures for the aborted round [0-9a-f]{64}: a harness fault' ;;
		reason_5803) echo 'trial [0-9]+: the provider aborted a round with another reason: .*T7 red: the #5803 reason, changed' ;;
		sentinel) echo 'T7 sentinel: an R1 role refuses .*: R2 has run on it' ;;
	esac
}

cmd_red() {
	local name=$1 flow pattern status=0
	flow=$(red_flow "$name"); pattern=$(red_pattern "$name")
	export T7_RED=$name
	case $flow in
		probe)
			new_run red-sentinel
			mkdir -p "$RUN/nodes/probe"
			start_role r2 sentinel-probe probe-r2 T7_PROBE_DIR="$RUN/nodes/probe"
			wait_role "$ROLE_PID" "the R2 probe" || die "red sentinel: the R2 probe"
			start_role r1 sentinel-probe probe-r1 T7_PROBE_DIR="$RUN/nodes/probe"
			wait "$ROLE_PID" || status=$? ;;
		t7) t7_run r2 || status=$? ;;
		t7b) t7b_run r2 || status=$? ;;
		t7b-red5803)
			[ -s "$SCRATCH/bin-r2red" ] || die "red reason_5803: run build-red5803 first"
			t7b_run r2red || status=$? ;;
	esac
	end_run
	unset T7_RED
	[ "$status" -ne 0 ] || die "red $name: the run passed with the fault in ($RUN)"
	if [ "$name" = bad_broadcast ]; then
		# Item 5 must fail on the replacement the red broadcast, not on any failed broadcast.
		local txid
		txid=$(cat "$RUN/steps/red-bad-broadcast-txid" 2>/dev/null) || true
		printf '%s' "$txid" | grep -Eqx '[0-9a-f]{64}' \
			|| die "red $name: no replacement txid in steps/red-bad-broadcast-txid ($RUN)"
		pattern="item 5: a failed broadcast, decoded: $txid "
	fi
	if grep -Eq "$pattern" "$RUN/steps/failed" 2>/dev/null; then
		log "red $name: failed on its check, in $RUN"
	else
		die "red $name: failed, but not on its check ($pattern): $(cat "$RUN/steps/failed" 2>/dev/null)"
	fi
}

cmd_reds() {
	local r
	for r in force_close bad_broadcast money_skip_fee money_double_fee old_state delete_purchase_key \
		s3_confirm s4_release stfu_match stfu_offset0 forced_same step5_no_abort reason_5803 sentinel; do
		cmd_red "$r"
	done
	log "every red run failed on its check"
}

case ${1:-} in
	build) cmd_build ;;
	build-red5803) cmd_build_red5803 ;;
	t7) cmd_t7 ;;
	t7b) cmd_t7b ;;
	red) cmd_red "${2:?red <name>}" ;;
	reds) cmd_reds ;;
	all) cmd_build; cmd_build_red5803; cmd_t7; cmd_t7b; cmd_reds ;;
	*) sed -n '2,28p' "$0"; exit 2 ;;
esac
