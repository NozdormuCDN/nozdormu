#!/usr/bin/env bash
# G1.1 bounded-slot-v2 load-tree watchdog driver for VM 307.
# Keeps <=10s liveness heartbeat separate from 30s sample windows and self-stops <=30s orphan-free.
set -uo pipefail
export LC_ALL=C

[[ $# -ge 1 && $# -le 3 && $1 =~ ^[1-9][0-9]{0,14}$ && -p /dev/stdin && -p /dev/stdout && -p /dev/stderr ]] || exit 2
gen=$1
hb_ttl=${2:-10}
max_stop=${3:-30}
[[ $hb_ttl =~ ^[1-9][0-9]?$ && $hb_ttl -ge 1 && $hb_ttl -le 10 ]] || exit 2
[[ $max_stop =~ ^[1-9][0-9]?$ && $max_stop -ge $hb_ttl && $max_stop -le 30 ]] || exit 2

trap '' PIPE

now_cs() {
    local up rest
    read -r up rest < /proc/uptime || return 1
    echo $((10#${up/./}))
}

# Wait for initial live lease confirmation: "<gen> held <seq>"
IFS= read -r -t "$hb_ttl" -n 256 line || exit 3
[[ $line =~ ^${gen}\ held\ [1-9][0-9]*$ ]] || exit 3
last_hb=$(now_cs) || exit 3
echo "ack $line"

# Spawn a dedicated load-tree coprocess whose children exit cleanly on pipe EOF.
coproc LOAD_TREE {
    seq=0
    printf 'worker_pid %d\n' "$BASHPID" >&2 || exit 6
    while IFS= read -r -t 2 token; do
        [[ $token == stop ]] && break
        ((++seq))
        printf 'unit %d\n' "$seq" || exit 7
        /bin/sleep 0.05 || break
    done
    exit 0
}
tree_pid=$LOAD_TREE_PID
tree_in=${LOAD_TREE[1]}
tree_out=${LOAD_TREE[0]}

completed=0
reason=lost
while true; do
    cur=$(now_cs) || { reason=clock_err; break; }
    if (( cur - last_hb >= hb_ttl * 100 )); then
        reason=heartbeat_expired
        break
    fi
    # Check if manager sent a heartbeat/stop without blocking load unit dispatch
    if IFS= read -r -t 0.1 -n 256 line; then
        if [[ $line == "$gen stop" ]]; then
            reason=clean_stop
            break
        elif [[ $line =~ ^${gen}\ (held|tick)\ [1-9][0-9]*$ ]]; then
            last_hb=$(now_cs) || { reason=clock_err; break; }
            echo "ack $line"
        else
            reason=bad_lease_token
            break
        fi
    else
        rc=$?
        if (( rc <= 128 )) && [[ -z $line ]]; then
            # EOF on stdin (manager disappeared) -> stop immediately!
            reason=manager_eof
            break
        fi
    fi
    if ! printf 'go\n' >&"$tree_in" 2>/dev/null || ! IFS= read -r -t 1 -u "$tree_out" uline; then
        reason=tree_failed
        break
    fi
    ((++completed))
done

# Orphan-free close: signal stop, close pipe, wait for entire coprocess tree
printf 'stop\n' >&"$tree_in" 2>/dev/null || true
exec {tree_in}>&-
wait "$tree_pid" 2>/dev/null
tree_rc=$?
printf 'stopped %d %s %d %d\n' "$tree_pid" "$reason" "$completed" "$tree_rc" >&2
[[ $reason == clean_stop && $tree_rc == 0 ]] && exit 0
exit 3
