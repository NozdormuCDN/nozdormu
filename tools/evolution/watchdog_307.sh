#!/bin/bash -p
# Local fixed workload only. stdin = sample_307.sh replies; stdout = unchanged
# samples/ticks; stderr = private evidence pipe. No PID signalling, even on error.
set -uo pipefail
export LC_ALL=C
[[ $# == 1 && $1 =~ ^[1-9][0-9]{0,14}$ && -p /dev/stdin && -p /dev/stdout && -p /dev/stderr ]] || exit 2
[[ -x /usr/bin/sha256sum && -x /usr/bin/sleep ]] || exit 2
ulimit -c 0 && ulimit -t 3 && ulimit -v 65536 && ulimit -n 64 || exit 2
trap '' PIPE
gen=$1
clock() {
    local up rest
    read -r up rest < /proc/uptime && [[ $up =~ ^[0-9]{1,12}\.[0-9]{2}$ && -n $rest ]] || return 1
    now=$((10#${up/./}))
}

# At most one in flight. Both pipeline stages are foreground descendants of
# the coprocess; neither can issue a new grant or retain its write end.
hash_units() {
    local until_cs digest rc
    printf 'hash %d\n' "$BASHPID" >&2 || return 6
    while :; do
        IFS= read -r -t 2 until_cs
        rc=$?
        (( rc != 1 )) || return 0
        (( rc == 0 )) && clock && (( now < until_cs )) || return 6
        digest=$(/usr/bin/sha256sum <<< 'G1 offline digest unit') || return 7
        printf '%s\n' "$digest" || return 7
    done
}
count_units() {
    local digest n=0
    printf 'counter %d\n' "$BASHPID" >&2 || return 6
    while IFS= read -r digest; do
        [[ $digest == 'e5da36e905dff91afd9736177c40c290d7b85e78c963d88dec3a29612f37b010  -' ]] || return 8
        ((++n))
        printf 'work %d\n' "$n" >&2 && printf '%d\n' "$n" || return 8
        /usr/bin/sleep 0.08 || return 8
    done
    return 0
}

# Samples refer to the last ACK; only a fresh sequential tick renews the lease.
seq=0
ack() {
    local stamp finish
    clock || return 1
    if (( seq == 0 )); then
        [[ $line =~ ^sample\ $gen\ 1\ ([1-9][0-9]{0,13})\ [1-9][0-9]{0,14}\ (0|[1-9][0-9]{0,14})$ ]] || return 1
        stamp=${BASH_REMATCH[1]}
        start=$stamp
        due=$((start + 3000))
    elif [[ $line =~ ^sample\ $gen\ $seq\ ([1-9][0-9]{0,13})\ [1-9][0-9]{0,14}\ (0|[1-9][0-9]{0,14})\ $due\ ([1-9][0-9]{0,13})$ ]]; then
        stamp=${BASH_REMATCH[1]}
        finish=${BASH_REMATCH[3]}
        (( last <= stamp && due <= stamp && stamp <= finish && finish <= now &&
           now - stamp < 50 && now < last + 800 && stamp < due + 3000 )) || return 1
        due=$((due + 3000))
        printf '%s\n' "$line"
        return
    else
        [[ $line =~ ^tick\ $gen\ $((seq+1))\ ([1-9][0-9]{0,13})$ ]] || return 1
        stamp=${BASH_REMATCH[1]}
        (( stamp - last >= 400 && stamp - last < 800 && now - seen >= 400 && now - seen < 800 &&
           now < last + 800 && stamp < due + 800 )) || return 1
    fi
    (( stamp <= now && now - stamp < 50 )) || return 1
    last=$stamp
    seen=$now
    ((++seq))
    printf '%s\n' "$line"
}

IFS= read -r -t 8 -n 128 line && ack || exit 3
coproc TASK {
    hash_units | count_units
    codes=("${PIPESTATUS[@]}")
    printf 'joined %d %d %d\n' "$BASHPID" "${codes[@]}" >&2 || exit 5
    (( codes[0] == 0 && codes[1] == 0 )) || exit 4
}
job=$TASK_PID
send=${TASK[1]}
recv=${TASK[0]}
completed=0
reason=lost
while clock && (( now >= last && now < last + 800 && now < start + 9600 && now < due + 800 && completed < 480 )); do
    # A pending ACK, EOF or partial record takes priority over another unit.
    if ! IFS= read -r -t 0; then
        if ! printf '%d\n' "$((last+800))" >&"$send" ||
           ! IFS= read -r -t 1 -u "$recv" reply || [[ $reply != "$((completed+1))" ]]; then
            reason=job_failed
            break
        fi
        ((++completed))
        if (( due > start + 9000 && last >= start + 9000 )); then
            reason=drill_only
            break
        fi
    fi
    IFS= read -r -t 0.21 -n 128 line
    status=$?
    if (( status == 0 )); then
        ack || break
    elif (( status <= 128 )) || [[ -n $line ]]; then
        break
    fi
done
# Bash may already have closed a failed coprocess. Never signal a cached PID.
printf 'closing %d\n' "$completed" >&2 || reason=missing
exec {send}>&-
wait "$job"
rc=$?
[[ $reason != missing ]] && (( rc == 0 || rc == 4 )) || exit 5
if (( rc == 4 )); then reason=job_failed; fi
clock && printf 'stopped %d %s %d %d %d %d\n' "$job" "$reason" "$completed" "$seq" "$last" "$now" >&2 || exit 5
case $reason in
    drill_only) exit 0 ;;
    job_failed) exit 4 ;;
    *) exit 3 ;;
esac
