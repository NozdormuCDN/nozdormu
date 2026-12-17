#!/usr/bin/env bash
# E03: one process on the registered client owns this read-only round.
set -euo pipefail
umask 077
state=/var/lib/nozdormu-evolution
[[ $(hostname -s) == nozdormu-client && ! -L $state && -d $state && $(stat -c %u:%a "$state") == "$EUID:700" ]] || exit 2
cd "$state"
# Never unlink or replace the locked inode, including after an interrupted run.
exec 9< .
flock -n 9 || { echo busy; exit 3; }
if [[ ${1:-} == init ]]; then
    set -C
    printf '0 init 0 released %s -\n' "$EPOCHSECONDS" > ledger
    sync ledger . ..
    exit
fi
[[ -f ledger && ! -L ledger && $(stat -c %u:%a:%h ledger) == "$EUID:600:1" ]] || exit 2
last() {
    [[ $(tail -c1 ledger | wc -l) == 1 ]] || exit 3
    tail -n1 ledger
}
record=$(last)
read -r gen run owner phase heartbeat digest extra <<< "$record"
[[ $gen =~ ^(0|[1-9][0-9]{0,14})$ && $run =~ ^[a-zA-Z0-9_-]{1,64}$ && $owner =~ ^[0-9]+$ && $heartbeat =~ ^[0-9]+$ && -z $extra ]] || exit 3
[[ $digest == - || $digest =~ ^[0-9a-f]{64}$ ]] || exit 3
[[ $phase =~ ^(held|recovering|isolated|checked|released)$ ]] || exit 3
if [[ $phase == released && $digest == - ]]; then
    [[ $gen == 0 && $run == init && $owner == 0 ]] || exit 3
fi
if [[ ${1:-} == status ]]; then
    echo "$record"
    [[ $phase == released ]] || { echo recovery-required; exit 3; }
    exit
fi
case ${1:-} in
    claim)
        [[ $phase == released ]] || { echo recovery-required; exit 3; }
        run=${2:-}
        [[ $run =~ ^[a-zA-Z0-9_-]{1,64}$ && $run != init ]] || exit 2
        digest=-
        phase=held ;;
    recover)
        [[ $phase =~ ^(held|isolated|recovering|checked)$ && $run == "${2:-}" && $gen == "${3:-}" && ${4:-} == confirmed-stopped ]] || exit 3
        phase=recovering ;;
    *) exit 2 ;;
esac
gen=$((gen+1))
append() {
    [[ $(last) == "$record" ]] || exit 3
    heartbeat=$EPOCHSECONDS
    record="$gen $run $$ $phase $heartbeat $digest"
    printf '%s\n' "$record" >> ledger
    sync ledger
    echo "$gen $phase"
}
append
while true; do
    if ! read -r -t 30 token action value residue extra || [[ $token != "$gen" || -n $extra || $EPOCHSECONDS -lt $heartbeat || $((EPOCHSECONDS-heartbeat)) -ge 30 ]]; then
        phase=isolated
    elif [[ $action == tick && -z $value && -z $residue ]]; then
        :
    elif [[ $action == baseline && $phase == held && $digest == - && $value =~ ^[0-9a-f]{64}$ && $residue == 0 ]]; then
        digest=$value
    elif [[ $action == recheck && $value =~ ^[0-9a-f]{64}$ && $residue == 0 && ( $value == "$digest" || ( $phase == recovering && $digest == - ) ) ]]; then
        digest=$value
        if [[ $phase == checked ]]; then phase=released; else phase=checked; fi
    else
        phase=isolated
    fi
    append
    case $phase in
        isolated) exit 3 ;;
        released) exit 0 ;;
    esac
done
