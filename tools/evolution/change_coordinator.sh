#!/usr/bin/env bash
# G4.1 offline only. One disposable fixture, one run, two fixed objects.
set -euo pipefail
umask 077
export LC_ALL=C PATH=/usr/bin:/bin TMPDIR=.
unset GLOBIGNORE
shopt -s dotglob nullglob
readonly coord=f7ba00db9951386228d7242121f70c81867031da5820134982442cb7af46af0d
readonly ledger=state/ledger log=change-v1.log fence=change-v1.pending witness=change-v1.heads
readonly ttl=30 lifetime=600
readonly invariants='healthy synced headroom default-limit default-quota artifact-A policy-A business-A resolution-A certificate-A residue=0'
readonly run=${2:-}
[[ $run =~ ^run-[0-9a-f]{16}$ ]] || exit 2
case $1 in
    claim) [[ $# == 3 ]] || exit 2 ;;
    recover) [[ $# == 6 && $6 == confirmed-stopped ]] || exit 2 ;;
    reconcile)
        [[ $# == 3 && $3 =~ ^[1-9][0-9]{0,14}$ ]] || exit 2
        # No partial replay or failed observation is an instruction to recover.
        trap 'echo isolated; exit 4' EXIT ;;
    *) exit 2 ;;
esac
# No path argument. Even the location of the disposable working directory is restricted.
base=$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)
root=$(pwd -P)
[[ ${root%/*} == "$base" && ${root##*/} =~ ^g4-[a-z0-9_]{8}$ ]] || exit 2

private() {
    [[ -d $1 && ! -L $1 && $(stat -c %u:%a "$1") == "$EUID:700" ]]
}
regular() {
    local info size
    [[ -f $1 && ! -L $1 ]]
    info=$(stat -c %u:%a:%h:%s "$1")
    size=${info##*:}
    [[ ${info%:*} == "$EUID:600:${2:-1}" && $size -le ${3:-256} ]]
}
sha() { sha256sum | cut -d' ' -f1; }
hash_line() { printf '%s\n' "$1" | sha; }
exact() { printf '%s' "$2" | cmp -s - "$1"; }
private .
private state
exec 9< state
flock -n 9 || { trap - EXIT; echo busy; exit 3; }
state_id=$(stat -c %d:%i state)
ledger_id=$(stat -c %d:%i "$ledger")
links=1
if [[ $1 == recover || ( $1 == reconcile && -e $fence ) ]]; then links=2; fi

inventory() {
    local entries=(*) files=(state/*) count=8
    private .
    private state
    [[ state -ef /proc/$$/fd/9 && ${#files[@]} == 2 ]]
    regular state/coordinator.sh 1 8192
    [[ $(sha < state/coordinator.sh) == "$coord" ]]
    regular "$ledger" "$links" 262144
    [[ $(stat -c %d:%i "$ledger") == "$ledger_id" ]]
    regular "$log" 1 262144
    regular "$witness" 1 65536
    if (( links == 2 )); then
        regular "$fence" 2 262144
        [[ $fence -ef $ledger ]]
        ((count+=1))
    fi
    if [[ -e next || -L next ]]; then regular next; ((count+=1)); fi
    regular edge; regular dns; regular edge.before; regular dns.before; regular facts
    [[ ${#entries[@]} == "$count" ]]
}

# Only reconcile may accept a legacy suffix, starting from the replayed release.
legacy_history() {
    local line g r p phase t digest last_gen=-1 last_phase='' last_pid='' last_run='' last_time=0 last_digest=
    if [[ $1 == suffix ]]; then
        last_gen=$gen last_phase=released last_time=$clock
    fi
    while IFS= read -r line; do
        (( ${#line} <= 256 ))
        read -r g r p phase t digest <<< "$line"
        if [[ $1 == prefix && $phase == change-v1 ]]; then break; fi
        [[ $g =~ ^(0|[1-9][0-9]{0,14})$ && $r =~ ^[A-Za-z0-9_-]{1,64}$ && ( $1 == suffix || $r != "$run" ) ]]
        [[ $t =~ ^(0|[1-9][0-9]{0,9})$ && $t -ge $last_time && $line == "$g $r $p $phase $t $digest" ]]
        if (( last_gen == -1 )); then
            [[ $line == "0 init 0 released $t -" ]]
        else
            [[ $p =~ ^[1-9][0-9]{0,9}$ && ( $digest == - || $digest =~ ^[0-9a-f]{64}$ ) ]]
            if (( g == last_gen+1 )); then
                if [[ $last_phase == released ]]; then
                    [[ $phase == held && $r != init && $digest == - ]]
                else
                    [[ $phase == recovering && $r == "$last_run" && $digest == "$last_digest" ]]
                fi
            else
                [[ $g == "$last_gen" && $r == "$last_run" && $p == "$last_pid" ]]
                [[ $last_phase =~ ^(held|recovering|checked)$ && ( $last_digest == - || $digest == "$last_digest" ) ]]
                case $phase in
                    held) [[ $last_phase == held ]] ;;
                    recovering) [[ $last_phase == recovering && $digest == "$last_digest" ]] ;;
                    isolated) [[ $digest == "$last_digest" ]] ;;
                    checked) [[ $digest != - && ( $last_phase == recovering || $last_digest == "$digest" ) ]] ;;
                    released) [[ $last_phase == checked && $digest != - ]] ;;
                    *) exit 3 ;;
                esac
            fi
        fi
        anchors+="$line"$'\n'
        last_gen=$g last_phase=$phase last_pid=$p last_run=$r last_time=$t last_digest=$digest
    done
    (( last_time <= EPOCHSECONDS ))
    if [[ $1 == prefix ]]; then
        [[ $last_phase == released ]]
        gen=$last_gen clock=$last_time
        origin=$((gen+1))
        head=$(printf '%s' "$anchors" | sha)
    fi
}

# Closed grammar. Rebuild each row and its old-ledger anchor from the same state
# machine on replay and on append. Disk input never supplies a shell expression.
declare -A image digest expected seen actual
declare -a targets
for domain in edge dns; do
    for rev in 1 2 3; do
        payload=A
        if (( rev == 2 )); then payload=B; fi
        image[$domain,$rev]="$run $domain ctrl=$rev agent=$rev payload=$payload"
        digest[$domain,$rev]=$(hash_line "${image[$domain,$rev]}")
    done
    expected[$domain]=1
done
facts_hash=$(hash_line "$invariants")
mode=idle owner=0 heartbeat=0 expires=0 checks=0 pending=0 applied=0 undo=0
rows='' receipts='' ticket='' deadline=0 ticket_gen=0 event_count=0

advance() {
    local op=$1 seq=$2 target=$3 now=$4 pid=$5 data=- phase=change-v1 old_owner=$owner
    [[ $now =~ ^[1-9][0-9]{0,9}$ && $now -ge $clock && $pid =~ ^[1-9][0-9]{0,9}$ ]]
    [[ $mode != released && $event_count -lt 256 ]]
    case $op in
        intent|applied|undo|resume|verified)
            [[ $seq =~ ^[12]$ && $target =~ ^(edge|dns)$ ]] ;;
        *) [[ $seq == 0 && $target == - ]] ;;
    esac
    if [[ $op == claim || $op == takeover ]]; then
        ((gen+=1))
        (( gen < 1000000000000000 ))
        owner=$pid heartbeat=$now checks=0
    else
        [[ $mode =~ ^(held|recovering)$ && $pid == "$owner" ]]
        if [[ $op != lost ]]; then (( now-heartbeat < ttl && now < expires )); fi
    fi
    case $op in
        claim)
            [[ $mode == idle ]]
            mode=held expires=$((now+lifetime))
            data="state=$state_id ledger=$ledger_id expires=$expires facts=$facts_hash edge=${digest[edge,1]} dns=${digest[dns,1]}" ;;
        takeover)
            [[ $mode != idle && $now -lt $expires ]]
            mode=recovering data="stopped=$old_owner confirmed-stopped" ;;
        tick) heartbeat=$now ;;
        lost) mode=isolated checks=0 ;;
        intent)
            [[ $mode == held && $pending == "$applied" && $seq == "$((applied+1))" && ! ${seen[$target]+yes} ]]
            targets[seq]=$target seen[$target]=1 pending=$seq
            deadline=$((now+ttl)) ticket_gen=$gen
            data="owner=$run ref=$target.before before=${digest[$target,1]} after=${digest[$target,2]} inverse=restore-new-revision restored=${digest[$target,3]} deadline=$deadline" ;;
        applied)
            [[ $mode == held && $seq == "$pending" && $seq -gt $applied && $target == "${targets[seq]}" && $now -lt $deadline ]]
            applied=$seq expected[$target]=2 data="observed=${digest[$target,2]}" ;;
        undo|resume)
            [[ $mode == recovering && $pending == "$seq" && $target == "${targets[seq]}" ]]
            [[ ( $op == undo && $undo == 0 ) || ( $op == resume && $undo == 1 && $ticket_gen != "$gen" ) ]]
            undo=1 deadline=$((now+ttl)) ticket_gen=$gen
            data="observed=${digest[$target,2]} restored=${digest[$target,3]} deadline=$deadline" ;;
        verified)
            [[ $mode == recovering && $pending == "$seq" && $target == "${targets[seq]}" ]]
            if (( undo )); then expected[$target]=3; else (( seq > applied )); fi
            data="observed=${digest[$target,${expected[$target]}]}"
            pending=$((pending-1)) undo=0 ;;
        recheck|release)
            [[ $mode == recovering && $pending == 0 ]]
            if [[ $op == release ]]; then
                [[ $checks == 2 ]]
                mode=released phase=released
            else
                (( checks < 2 ))
                ((checks+=1))
            fi
            data="checks=$checks facts=$facts_hash edge=${digest[edge,${expected[edge]}]} dns=${digest[dns,${expected[dns]}]}" ;;
        *) exit 3 ;;
    esac
    clock=$now
    row="v1 $origin $gen $run $owner $now $op $seq $target $head $data"
    head=$(hash_line "$row")
    anchor="$gen $run $owner $phase $clock $head"
    case $op in intent|undo|resume) ticket=$head ;; esac
    rows+="$row"$'\n' anchors+="$anchor"$'\n' receipts+="$head"$'\n'
    ((event_count+=1))
}

consistent() {
    inventory
    exact "$log" "$rows"
    exact "$ledger" "$anchors"
    exact "$witness" "$receipts"
}

fresh() {
    local now=$EPOCHSECONDS
    (( now >= clock && now-heartbeat < ttl && now < expires && owner == $$ ))
}
record() {
    consistent
    advance "$1" "${2:-0}" "${3:--}" "$EPOCHSECONDS" "$$"
    printf '%s\n' "$row" >> "$log"
    sync "$log"
    printf '%s\n' "$anchor" >> "$ledger"
    sync "$ledger"
    printf '%s\n' "$head" >> "$witness"
    sync "$witness"
    consistent
    if [[ $1 != lost ]]; then fresh; fi
}

observe() {
    local d n candidate
    exact facts "$invariants"$'\n'
    for d in edge dns; do
        exact "$d.before" "${image[$d,1]}"$'\n'
        n=${expected[$d]}
        if (( pending )) && [[ $d == "${targets[pending]}" ]]; then
            if (( undo )); then n='2 3'; elif (( pending > applied )); then n='1 2'; fi
        fi
        actual[$d]=0
        for candidate in $n; do
            if exact "$d" "${image[$d,$candidate]}"$'\n'; then actual[$d]=$candidate; break; fi
        done
        [[ ${actual[$d]} != 0 ]]
    done
}

replace() {
    local d=$1 n=$2
    [[ $ticket_gen == "$gen" && ${actual[$d]} == "$((n-1))" ]]
    (( EPOCHSECONDS < deadline ))
    (set -C; printf '%s\n' "${image[$d,$n]}" > next)
    sync next .
    consistent
    observe
    exact next "${image[$d,$n]}"$'\n'
    [[ ${actual[$d]} == "$((n-1))" && $ticket_gen == "$gen" ]]
    consistent
    fresh
    (( EPOCHSECONDS < deadline ))
    mv -T next "$d"
    sync .
    consistent
    observe
    [[ ${actual[$d]} == "$n" ]]
    fresh
    (( EPOCHSECONDS < deadline ))
}

check_stage() {
    local d
    (( pending && (undo || pending > applied) ))
    d=${targets[pending]}
    exact next "${image[$d,$((2+undo))]}"$'\n'
    [[ ${actual[$d]} == "$((1+undo))" ]]
}

inventory
anchors=
legacy_history prefix < "$ledger"
while IFS= read -r raw; do
    (( ${#raw} <= 1024 ))
    read -r _ _ _ _ pid at op seq target _ <<< "$raw"
    advance "$op" "$seq" "$target" "$at" "$pid"
    [[ $raw == "$row" ]]
done < "$log"
if [[ $1 == reconcile && $mode == released ]]; then
    # Do not follow the latest legacy owner. Validate the suffix without
    # replacing this run's generation, chain head or expected terminal images.
    {
        IFS= read -r -N "${#anchors}" segment
        [[ $segment == "$anchors" ]]
        legacy_history suffix
    } < "$ledger"
fi
consistent
observe
if [[ $1 == reconcile ]]; then
    [[ $3 == "$origin" ]]
    if [[ $mode == released ]]; then
        [[ $links == 1 && ! -e next ]]
        trap - EXIT
        printf '%s released %s %s\n' "$origin" "$gen" "$head"
        exit 0
    fi
    [[ $mode =~ ^(held|isolated|recovering)$ && $links == 2 ]]
    (( clock <= EPOCHSECONDS && EPOCHSECONDS < expires && event_count < 256 ))
    if [[ -e next ]]; then check_stage; fi
    trap - EXIT
    printf '%s recovery-required %s %s\n' "$origin" "$gen" "$head"
    exit 3
fi
if [[ $1 == claim ]]; then
    [[ $mode == idle && $3 == "$gen" && ! -e next && $origin -lt 999999999999999 ]]
    ln -T "$ledger" "$fence"
    sync "$ledger" .
    links=2
    record claim
else
    [[ $mode =~ ^(held|isolated|recovering)$ && $3 == "$gen" && $4 == "$owner" && $5 == "$head" ]]
    [[ -d /proc/$$ && ! -d /proc/$owner ]]
    # A torn stage must not consume a generation or invalidate recovery arguments.
    if [[ -e next ]]; then check_stage; fi
    record takeover
    if [[ -e next ]]; then
        check_stage
        fresh
        rm next
        sync .
    fi
fi
printf '%s %s %s %s\n' "$gen" "$mode" "$$" "$head"

# Bash read normally discards NUL. Use a NUL delimiter and one byte at a time,
# with a single lease budget even for a stalled partial record.
read_command() {
    local ch left
    command_line=
    while (( ${#command_line} < 128 )); do
        left=$((heartbeat+ttl-EPOCHSECONDS))
        (( left > 0 && left <= ttl )) || return 1
        IFS= read -r -d '' -n 1 -t "$left" ch || return 1
        if [[ $ch == $'\n' ]]; then return 0; fi
        [[ $ch =~ ^[a-z0-9\ -]$ ]] || return 1
        command_line+=$ch
    done
    return 1
}

while read_command; do
    consistent
    observe
    [[ ! -e next ]]
    fresh
    read -r token op a b <<< "$command_line"
    [[ $token == "$gen" && $command_line == "$gen $op${a:+ $a}${b:+ $b}" ]]
    case $op in
        tick)
            [[ -z $a ]]
            record tick ;;
        intent)
            [[ $a =~ ^[12]$ && $b =~ ^(edge|dns)$ ]]
            record intent "$a" "$b" ;;
        commit|revert)
            [[ $pending != 0 && $a == "$pending" && $b == "$ticket" ]]
            d=${targets[pending]}
            if [[ $op == commit ]]; then
                [[ $mode == held && $pending -gt $applied ]]
                replace "$d" 2
            else
                [[ $mode == recovering && $undo == 1 ]]
                replace "$d" 3
            fi ;;
        confirm)
            [[ $mode == held && $a == "$pending" && $pending -gt $applied && $b == "$ticket" ]]
            d=${targets[pending]}
            [[ ${actual[$d]} == 2 ]]
            record applied "$a" "$d" ;;
        restore)
            [[ -z $a && $mode == recovering && $checks == 0 ]]
            if (( !pending )); then
                printf '%s restored 0 %s\n' "$gen" "$head"
                continue
            fi
            d=${targets[pending]}
            if [[ ${actual[$d]} == 2 ]]; then
                if (( !undo )); then record undo "$pending" "$d"
                elif [[ $ticket_gen != "$gen" ]]; then record resume "$pending" "$d"
                fi
                printf '%s undo %s %s\n' "$gen" "$pending" "$ticket"
                continue
            fi
            record verified "$pending" "$d" ;;
        recheck)
            [[ -z $a ]]
            record recheck ;;
        release)
            [[ $a == "$head" && -z $b ]]
            record release
            observe
            consistent
            [[ ! -e next ]]
            fresh
            rm "$fence"
            sync .
            links=1
            consistent
            printf '%s released %s\n' "$gen" "$head"
            exit 0 ;;
        *) exit 3 ;;
    esac
    printf '%s %s %s %s\n' "$gen" "$op" "$pending" "$head"
done
record lost
exit 3
