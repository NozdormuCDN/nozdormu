#!/bin/bash -p
# Local observer only. /proc/uptime is boot time in centiseconds, NOT ns.
set -euo pipefail
export LC_ALL=C
[[ $# == 1 && $1 =~ ^[1-9][0-9]{0,14}$ && -p /dev/stdin ]] || exit 2
gen=$1
clock() {
    local up rest
    read -r up rest < /proc/uptime
    [[ $up =~ ^[0-9]{1,12}\.[0-9]{2}$ && -n $rest ]]
    now=$((10#${up/./}))
}
snapshot() {
    local rss=0 key value unit stat taken=$now
    while read -r key value unit; do
        if [[ $key == VmRSS: ]]; then
            [[ $unit == kB && $value =~ ^[1-9][0-9]*$ ]] || exit 3
            rss=$((10#$value * 1024))
            break
        fi
    done < /proc/self/status
    (( rss > 0 )) || exit 3
    read -r -a stat < /proc/self/stat
    [[ ${stat[13]} =~ ^[0-9]+$ && ${stat[14]} =~ ^[0-9]+$ ]] || exit 3
    clock
    (( now >= taken && now < last + 800 )) || exit 3
    # Retain the original six-field first ACK. Later samples never renew it.
    if (( due == start )); then
        printf 'sample %s %s %s %s %s\n' "$gen" "$seq" "$taken" "$rss" "$((stat[13]+stat[14]))"
    else
        printf 'sample %s %s %s %s %s %s %s\n' "$gen" "$seq" "$taken" "$rss" "$((stat[13]+stat[14]))" "$due" "$now"
    fi
}
clock
last=$now
seq=1
IFS= read -r -t 8 -n 64 line && [[ $line == "$gen held 1" ]] || exit 3
clock
(( now >= last && now < last + 800 )) || exit 3
start=$now
last=$now
due=$start
snapshot
due=$((start + 3000))
while (( seq < 18000 && due <= start + 8640000 )); do
    clock
    (( now >= last && now < last + 800 )) || exit 3
    if (( now >= due )); then
        (( now < due + 3000 )) || exit 3
        snapshot
        due=$((due + 3000))
        continue
    fi
    # Wake on an ACK, the absolute sample deadline or lease expiry, whichever
    # comes first. A partial ACK at timeout is a loss, never a renewal.
    left=$(( (due < last + 800 ? due : last + 800) - now ))
    printf -v timeout '%d.%02d' "$((left / 100))" "$((left % 100))"
    if IFS= read -r -t "$timeout" -n 64 line; then
        ((++seq))
        [[ $line == "$gen held $seq" ]] || exit 3
        clock
        (( now >= last && now < last + 800 )) || exit 3
        last=$now
        printf 'tick %s %s %s\n' "$gen" "$seq" "$now"
    else
        (( $? > 128 )) && [[ -z $line ]] || exit 3
    fi
done
(( due > start + 8640000 )) || exit 3
