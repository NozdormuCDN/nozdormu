#!/usr/bin/env bash
# D6.1: Long-horizon cluster coordinator v2 for VM 307.
# Pure Bash; preserves /var/lib/nozdormu-evolution/{coordinator.sh,ledger} untouched.
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/bin
unset GLOBIGNORE

readonly V1_STATE=/var/lib/nozdormu-evolution
readonly V1_LEDGER=$V1_STATE/ledger
readonly STATE=/var/lib/nozdormu-evolution-v2
readonly LEDGER=$STATE/ledger_v2
readonly LOG=$STATE/write_log_v2.jsonl
readonly FENCE=$STATE/pending_fence
readonly HOST_EXPECTED=nozdormu-client

[[ $(hostname -s) == "$HOST_EXPECTED" ]] || exit 2
[[ ! -L $STATE && -d $STATE && $(stat -c %u:%a "$STATE") == "$EUID:700" ]] || exit 2

sha_str() { printf '%s' "$1" | sha256sum | cut -d' ' -f1; }
sha_file() { sha256sum "$1" | cut -d' ' -f1; }

check_v1_released() {
    [[ -f $V1_LEDGER && ! -L $V1_LEDGER ]] || return 3
    [[ $(tail -c1 "$V1_LEDGER" | wc -l) == 1 ]] || return 3
    local last g r o p h d x
    last=$(tail -n1 "$V1_LEDGER")
    read -r g r o p h d x <<< "$last" || return 3
    [[ $g =~ ^(0|[1-9][0-9]{0,14})$ && $p == released && -z ${x:-} ]] || return 3
    V1_LAST_GEN=$g
    V1_LAST_SHA=$(sha_file "$V1_LEDGER")
    return 0
}

cd "$STATE"
exec 9< .
flock -n 9 || { echo busy; exit 3; }

if [[ ${1:-} == init ]]; then
    check_v1_released || { echo v1-not-released; exit 3; }
    if (( $# >= 2 )); then
        [[ $2 == "$V1_LAST_GEN" ]] || { echo v1-gen-mismatch; exit 3; }
    fi
    if (( $# >= 3 )); then
        [[ $3 == "$V1_LAST_SHA" ]] || { echo v1-sha-mismatch; exit 3; }
    fi
    [[ ! -e $LEDGER && ! -e $LOG && ! -e $FENCE ]] || { echo already-initialized; exit 1; }
    now=$EPOCHSECONDS
    genesis_payload="0|init|0|released|$now|v1_gen=$V1_LAST_GEN|v1_sha256=$V1_LAST_SHA"
    genesis_hash=$(sha_str "$genesis_payload")
    log_body="{\"seq\":0,\"gen\":0,\"run\":\"init\",\"event\":\"genesis\",\"mono_s\":$now,\"v1_gen\":$V1_LAST_GEN,\"v1_ledger_sha256\":\"$V1_LAST_SHA\",\"migration_committed\":false,\"prev_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\""
    log_hash=$(sha_str "$log_body")
    set -C
    printf '0 init 0 released %s %s 0 0 0 %s %s\n' "$now" "$genesis_hash" "$V1_LAST_GEN" "$V1_LAST_SHA" > "$LEDGER"
    printf '%s,"entry_sha256":"%s"}\n' "$log_body" "$log_hash" > "$LOG"
    chmod 600 "$LEDGER" "$LOG"
    sync "$LEDGER" "$LOG" . ..
    echo "0 released $genesis_hash"
    exit 0
fi

# Validate state files & invariants before any read/write operation.
[[ -f $LEDGER && ! -L $LEDGER && -f $LOG && ! -L $LOG ]] || exit 2
[[ $(stat -c %u:%a "$LEDGER") == "$EUID:600" && $(stat -c %u:%a "$LOG") == "$EUID:600" ]] || exit 2
[[ $(tail -c1 "$LEDGER" | wc -l) == 1 && $(tail -c1 "$LOG" | wc -l) == 1 ]] || exit 3

gen=0
run=init
owner=0
phase=released
heartbeat=0
head=''
lease_s=0
max_events=0
event_count=0
migration_committed=0
checks=0
pending_intent=''
ticket_deadline=0
baseline_digest='-'
recheck_digest='-'
committed_writes=0
claim_start=0
prev_log_hash='0000000000000000000000000000000000000000000000000000000000000000'
expected_seq=0

replay_state() {
    local line
    while IFS= read -r line; do
        [[ -n $line ]] || return 3
        local f_gen f_run f_owner f_phase f_hb f_head f_lease f_max f_ev f_a f_b f_extra
        read -r f_gen f_run f_owner f_phase f_hb f_head f_lease f_max f_ev f_a f_b f_extra <<< "$line" || return 3
        [[ -z ${f_extra:-} ]] || return 3
        [[ $f_gen =~ ^(0|[1-9][0-9]{0,14})$ ]] || return 3
        [[ $f_run =~ ^[a-zA-Z0-9_-]{1,64}$ ]] || return 3
        [[ $f_owner =~ ^[0-9]+$ && $f_hb =~ ^[0-9]+$ ]] || return 3
        [[ $f_head =~ ^[0-9a-f]{64}$ ]] || return 3
        [[ $f_phase =~ ^(held|recovering|isolated|checked|released)$ ]] || return 3
        [[ $f_lease =~ ^[0-9]+$ && $f_max =~ ^[0-9]+$ && $f_ev =~ ^[0-9]+$ ]] || return 3
        if (( f_hb < heartbeat )); then return 3; fi
        gen=$f_gen run=$f_run owner=$f_owner phase=$f_phase heartbeat=$f_hb head=$f_head
        lease_s=$f_lease max_events=$f_max event_count=$f_ev
        if [[ $f_a == mc=1 ]]; then migration_committed=1; fi
    done < "$LEDGER"

    local l_line
    while IFS= read -r l_line; do
        [[ $l_line =~ \"seq\":([0-9]+),.*\"prev_sha256\":\"([0-9a-f]{64})\".*\"entry_sha256\":\"([0-9a-f]{64})\"\}$ ]] || return 3
        local l_seq=${BASH_REMATCH[1]} l_prev=${BASH_REMATCH[2]} l_entry=${BASH_REMATCH[3]}
        [[ $l_seq == "$expected_seq" && $l_prev == "$prev_log_hash" ]] || return 3
        local prefix=${l_line%,\"entry_sha256\":\"*}
        [[ $(sha_str "$prefix") == "$l_entry" ]] || return 3
        if [[ $l_line == *'"migration_committed":true'* ]]; then
            migration_committed=1
        fi
        if [[ $l_line == *'"event":"claim"'* ]]; then
            checks=0; pending_intent=''; baseline_digest='-'; recheck_digest='-'; committed_writes=0
            if [[ $l_line =~ \"mono_s\":([0-9]+) ]]; then claim_start=${BASH_REMATCH[1]}; fi
        elif [[ $l_line == *'"event":"recover"'* ]]; then
            checks=0; pending_intent=''; recheck_digest='-'
        elif [[ $l_line == *'"event":"baseline"'* && $l_line =~ \"digest\":\"([0-9a-f]{64})\" ]]; then
            baseline_digest=${BASH_REMATCH[1]}
        elif [[ $l_line == *'"event":"recheck"'* && $l_line =~ \"digest\":\"([0-9a-f]{64})\" ]]; then
            local rd=${BASH_REMATCH[1]}
            if [[ $recheck_digest == '-' ]]; then recheck_digest=$rd; fi
            if [[ $rd == "$recheck_digest" && $checks -lt 2 ]]; then ((checks+=1)); fi
        elif [[ $l_line == *'"event":"intent"'* && $l_line =~ \"ticket\":\"([0-9a-f]{64})\" ]]; then
            pending_intent=${BASH_REMATCH[1]}
        elif [[ $l_line == *'"event":"commit"'* ]]; then
            pending_intent=''
            ((committed_writes+=1))
        elif [[ $l_line == *'"event":"release"'* ]]; then
            checks=0; pending_intent=''; baseline_digest='-'; recheck_digest='-'; committed_writes=0
        fi
        prev_log_hash=$l_entry
        ((expected_seq+=1))
    done < "$LOG"
    (( expected_seq > 0 )) || return 3
}

replay_state || exit 3

links=$(stat -c %h "$LEDGER")
if [[ $phase == released ]]; then
    [[ $links == 1 && ! -e $FENCE ]] || exit 3
else
    [[ $links == 2 && -f $FENCE && ! -L $FENCE && $FENCE -ef $LEDGER ]] || exit 3
fi

if [[ ${1:-} == status ]]; then
    v1_ok=0
    if check_v1_released; then v1_ok=1; fi
    printf 'gen=%s run=%s phase=%s heartbeat=%s lease_s=%s max_events=%s event_count=%s migration_committed=%s v1_released=%s head=%s\n' \
        "$gen" "$run" "$phase" "$heartbeat" "$lease_s" "$max_events" "$event_count" "$migration_committed" "$v1_ok" "$head"
    [[ $phase == released ]] || { echo recovery-required; exit 3; }
    exit 0
fi

if [[ ${1:-} == verify-chain ]]; then
    echo "chain_ok seq=$expected_seq gen=$gen phase=$phase migration_committed=$migration_committed head=$prev_log_hash"
    exit 0
fi

append_event() {
    local ev_name=$1 extra_json=$2 flag_tag=${3:-mc=$migration_committed}
    local now=$EPOCHSECONDS
    (( now >= heartbeat )) || return 3
    heartbeat=$now
    ((event_count+=1))
    local body="{\"seq\":$expected_seq,\"gen\":$gen,\"run\":\"$run\",\"event\":\"$ev_name\",\"mono_s\":$now,\"migration_committed\":$([[ $migration_committed == 1 ]] && echo true || echo false)${extra_json},\"prev_sha256\":\"$prev_log_hash\""
    local entry_hash
    entry_hash=$(sha_str "$body")
    local ledger_payload="$gen|$run|$$|$phase|$now|$entry_hash|$lease_s|$max_events|$event_count|$flag_tag"
    local next_head
    next_head=$(sha_str "$ledger_payload")
    printf '%s,"entry_sha256":"%s"}\n' "$body" "$entry_hash" >> "$LOG"
    sync "$LOG"
    printf '%s %s %s %s %s %s %s %s %s %s -\n' \
        "$gen" "$run" "$$" "$phase" "$now" "$next_head" "$lease_s" "$max_events" "$event_count" "$flag_tag" >> "$LEDGER"
    sync "$LEDGER"
    prev_log_hash=$entry_hash
    head=$next_head
    ((expected_seq+=1))
}

case ${1:-} in
    claim)
        [[ $phase == released && ! -e $FENCE ]] || { echo recovery-required; exit 3; }
        check_v1_released || { echo v1-not-released; exit 3; }
        run=${2:-}
        lease_s=${3:-432000}
        max_events=${4:-500000}
        hb_ttl=${5:-10}
        [[ $run =~ ^[a-zA-Z0-9_-]{1,64}$ && $run != init ]] || exit 2
        [[ $lease_s =~ ^[1-9][0-9]{0,8}$ && $lease_s -ge 60 ]] || exit 2
        [[ $max_events =~ ^[1-9][0-9]{0,9}$ && $max_events -ge 100 ]] || exit 2
        [[ $hb_ttl =~ ^[1-9][0-9]?$ && $hb_ttl -ge 1 && $hb_ttl -le 10 ]] || exit 2
        ((gen+=1))
        event_count=0
        checks=0
        pending_intent=''
        baseline_digest='-'
        recheck_digest='-'
        committed_writes=0
        claim_start=$EPOCHSECONDS
        phase=held
        ln -T "$LEDGER" "$FENCE"
        sync "$LEDGER" .
        append_event claim ",\"lease_s\":$lease_s,\"max_events\":$max_events,\"heartbeat_ttl\":$hb_ttl"
        ;;
    recover)
        [[ $phase =~ ^(held|isolated|recovering|checked)$ && $run == "${2:-}" && $gen == "${3:-}" && ${4:-} == confirmed-stopped ]] || exit 3
        [[ $owner == 0 || ! -d /proc/$owner ]] || { echo owner-still-running; exit 3; }
        hb_ttl=${5:-10}
        [[ $hb_ttl =~ ^[1-9][0-9]?$ && $hb_ttl -ge 1 && $hb_ttl -le 10 ]] || exit 2
        ((gen+=1))
        checks=0
        pending_intent=''
        recheck_digest='-'
        phase=recovering
        append_event recover ",\"recovered_gen\":$((gen-1)),\"heartbeat_ttl\":$hb_ttl"
        ;;
    *) exit 2 ;;
esac

echo "$gen $phase $$ $head"

write_ttl=30
while true; do
    now=$EPOCHSECONDS
    remaining_lease=$((claim_start + lease_s - now))
    if (( remaining_lease <= 0 || event_count >= max_events )); then
        phase=isolated
        append_event isolated ",\"reason\":\"lease_or_capacity_exhausted\""
        exit 3
    fi
    wait_t=$hb_ttl
    if (( remaining_lease < wait_t )); then wait_t=$remaining_lease; fi
    line=''
    if ! IFS= read -r -t "$wait_t" line; then
        phase=isolated
        append_event isolated ",\"reason\":\"heartbeat_timeout\""
        exit 3
    fi
    now=$EPOCHSECONDS
    if (( now < heartbeat || now - heartbeat > hb_ttl || now > claim_start + lease_s || event_count >= max_events )); then
        phase=isolated
        append_event isolated ",\"reason\":\"lease_expired\""
        exit 3
    fi
    read -r token action a1 a2 a3 extra <<< "$line" || { phase=isolated; append_event isolated ",\"reason\":\"malformed\""; exit 3; }
    if [[ $token != "$gen" || -n ${extra:-} ]]; then
        phase=isolated
        append_event isolated ",\"reason\":\"bad_token_or_arity\""
        exit 3
    fi
    case $action in
        tick|heartbeat)
            if [[ -n ${a1:-} ]]; then phase=isolated; append_event isolated ",\"reason\":\"bad_tick\""; exit 3; fi
            append_event tick ""
            echo "$gen $phase $head"
            ;;
        baseline)
            if [[ $phase == held && $baseline_digest == '-' && ${a1:-} =~ ^[0-9a-f]{64}$ && ${a2:-} == 0 && -z ${a3:-} ]]; then
                baseline_digest=$a1
                append_event baseline ",\"digest\":\"$a1\""
                echo "$gen $phase $head"
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_baseline\""; exit 3
            fi
            ;;
        checkpoint)
            if [[ ${a1:-} =~ ^[a-zA-Z0-9_.:-]{1,64}$ && ${a2:-} =~ ^[0-9a-f]{64}$ && -z ${a3:-} ]]; then
                append_event checkpoint ",\"label\":\"$a1\",\"digest\":\"$a2\""
                echo "$gen checkpoint $head"
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_checkpoint\""; exit 3
            fi
            ;;
        barrier)
            if [[ ${a1:-} =~ ^[a-zA-Z0-9_-]{1,64}$ && ${a2:-} =~ ^[a-zA-Z0-9_,-]{1,128}$ && ${a3:-} =~ ^[0-9a-f]{64}$ ]]; then
                append_event barrier ",\"barrier_id\":\"$a1\",\"writers\":\"$a2\",\"digest\":\"$a3\""
                echo "$gen barrier $head"
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_barrier\""; exit 3
            fi
            ;;
        intent)
            if [[ $phase == held && -z $pending_intent && ${a1:-} =~ ^[1-9][0-9]{0,6}$ && ${a2:-} =~ ^[a-zA-Z0-9_.-]{1,64}$ && ${a3:-} =~ ^[0-9a-f]{64}$ ]]; then
                ticket_deadline=$((now + write_ttl))
                ticket_val=$(sha_str "$gen|$run|$a1|$a2|$a3|$now")
                pending_intent=$ticket_val
                append_event intent ",\"write_seq\":$a1,\"target\":\"$a2\",\"preimage_sha256\":\"$a3\",\"ticket\":\"$ticket_val\",\"ticket_deadline_s\":$ticket_deadline"
                echo "$gen intent $ticket_val $head"
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_intent\""; exit 3
            fi
            ;;
        commit)
            if [[ $phase == held && -n $pending_intent && ${a1:-} =~ ^[1-9][0-9]{0,6}$ && ${a2:-} == "$pending_intent" && ${a3:-} =~ ^[0-9a-f]{64}$ && $now -le $ticket_deadline ]]; then
                pending_intent=''
                ((committed_writes+=1))
                append_event commit ",\"write_seq\":$a1,\"ticket\":\"$a2\",\"postimage_sha256\":\"$a3\""
                echo "$gen commit $head"
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_or_expired_commit\""; exit 3
            fi
            ;;
        migration_commit)
            if [[ $phase == held && $migration_committed == 0 && -z $pending_intent && ${a1:-} =~ ^[0-9a-f]{64}$ && ${a2:-} =~ ^[0-9a-f]{64}$ && -z ${a3:-} ]]; then
                migration_committed=1
                append_event migration_commit ",\"a_prime_sha256\":\"$a1\",\"checks_digest\":\"$a2\"" "mc=1"
                echo "$gen migration_committed $head"
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_migration_commit\""; exit 3
            fi
            ;;
        recheck)
            if [[ -z $pending_intent && ${a1:-} =~ ^[0-9a-f]{64}$ && ${a2:-} == 0 && -z ${a3:-} ]]; then
                if [[ $phase == held && $committed_writes == 0 && $baseline_digest != '-' && $a1 != "$baseline_digest" ]]; then
                    phase=isolated; append_event isolated ",\"reason\":\"recheck_baseline_mismatch\""; exit 3
                fi
                if [[ $recheck_digest == '-' ]]; then
                    recheck_digest=$a1
                fi
                if [[ $a1 == "$recheck_digest" && $checks -lt 2 ]]; then
                    ((checks+=1))
                    phase=checked
                    append_event recheck ",\"digest\":\"$a1\",\"checks\":$checks"
                    echo "$gen checked $checks $head"
                else
                    phase=isolated; append_event isolated ",\"reason\":\"recheck_mismatch\""; exit 3
                fi
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_recheck\""; exit 3
            fi
            ;;
        release)
            if [[ $checks == 2 && -z $pending_intent && ${a1:-} == "$head" && -z ${a2:-} ]]; then
                phase=released
                append_event release ",\"released_head\":\"$head\""
                rm "$FENCE"
                sync .
                echo "$gen released $head"
                exit 0
            else
                phase=isolated; append_event isolated ",\"reason\":\"bad_release\""; exit 3
            fi
            ;;
        *)
            phase=isolated; append_event isolated ",\"reason\":\"unknown_action\""; exit 3
            ;;
    esac
done
