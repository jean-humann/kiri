#!/bin/bash
# Creating and writing files on a macOS bind mount sends no FUSE request that
# can't change the result (#1043): no FUSE_FLUSH at close, one GETXATTR
# security.capability per open of a file rather than one per write(), and no
# GETATTR of the directory after each create. Counts the requests of N
# stat-then-create loops, each file written three times and then reopened and
# appended to once, with the guest's fuse_request_send tracepoint, from a
# privileged container:
#   DOCKER_CONTEXT=kiri tests/bind-write-requests.sh
# Prints "write-requests-ok" and the counts, or what is over and the counts.
set -eu

D=${D:-docker}
N=${N:-200}
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
cleanup() { rm -rf "$bind"; }
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM

# set_event_pid takes the VM's pid of the shell, hence --pid=host; the
# shell's builtins do all the work, so its pid alone sees every request.
counts=$($D run --rm --privileged --pid=host -e N="$N" -v "$bind:/w" alpine sh -euc '
  t=/sys/kernel/tracing
  [ -d $t/instances ] || mount -t tracefs nodev $t
  i=$t/instances/kiri-e2e-requests-$$
  mkdir $i
  trap "echo 0 > $i/tracing_on; rmdir $i" EXIT
  echo 1 > $i/options/event-fork
  echo $$ > $i/set_event_pid
  echo 1 > $i/events/fuse/fuse_request_send/enable
  n=0
  while [ $n -lt "$N" ]; do
    n=$((n + 1))
    [ -e /w/f$n ] || { echo a; echo b; echo c; } > /w/f$n
    echo d >> /w/f$n
  done
  echo 0 > $i/tracing_on
  grep -o "(FUSE_[A-Z]*)" $i/trace | tr -d "()" | sort | uniq -c |
    awk "{printf \"%s=%s \", substr(\$2, 6), \$1}"
')
count() { local v; v=$(tr ' ' '\n' <<<"$counts" | sed -n "s/^$1=//p"); echo "${v:-0}"; }

files=$(find "$bind" -name 'f*' -type f | wc -l | tr -d ' ')
over=
[ "$files" -eq "$N" ] || over="$over files=$files"
[ "$(count CREATE)" -eq "$N" ] || over="$over CREATE"
[ "$(count FLUSH)" -eq 0 ] || over="$over FLUSH"
# One per open (its first write): the LOOKUP of the reopen for the append
# refreshes the file's attributes, which forgets the absence. A few more when
# the attribute timeout (1 s) ends between the writes of one open.
[ "$(count GETXATTR)" -le $((2 * N + N / 10)) ] || over="$over GETXATTR"
# None per file: the directory's mode stays valid after a create, so the next
# path walk needs no GETATTR. A few when its attributes time out (1 s).
[ "$(count GETATTR)" -le $((N / 10)) ] || over="$over GETATTR"
# Three per file: the stat's and the create's (Apple's server caches no
# missing name), and the one #902 forces when the append opens with O_CREAT.
[ "$(count LOOKUP)" -le $((3 * N + N / 10)) ] || over="$over LOOKUP"
if [ -z "$over" ]; then
  echo "write-requests-ok $counts"
else
  echo "over:$over; $counts"
  exit 1
fi
