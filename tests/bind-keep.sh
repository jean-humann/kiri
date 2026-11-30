#!/bin/bash
# Names and attributes the guest keeps past Apple's one-second cache timeout
# on a macOS bind mount (guest/kernel/patches/0015, #1044) must still follow
# the Mac: each file is looked at, then again once that timeout has run out,
# so only what is kept can answer; then the Mac changes it. The container
# must see the change as soon as FSEvents reports it, with and without an
# inotify watcher. Seven steps a round, as a second link, a name the guest
# can't be told of, or a folder renamed or deleted ends everything kept:
#   1. files changed in place, replaced, renamed or deleted, under another
#      case of their name or their folder's too; a file renamed over one in
#      another folder, whose time changes
#   2. a file given a second name (ln): its link count
#   3. a known name replaced by a second name for another file (ln -f): the
#      other file's link count
#   4. a file given a second name outside the bind source, of which FSEvents
#      names only the file's folder: its link count
#   5. a name the guest can't be told of (Icon\r) created in a kept folder
#   6. folders renamed and deleted, one of them a process's working folder
#   7. a process's working folder the Mac's watcher never saw, renamed away
#      with another made in its place at once
# This checks that what is kept follows the Mac, not that anything is kept:
# #1044's timings show that.
#   DOCKER_CONTEXT=kiri tests/bind-keep.sh
# WATCHED=no or yes runs only without or only with the watcher (e2e.sh runs
# one row for each, to stay within its 60 s a check); ROUNDS, 2 by default.
set -eu

D=${D:-docker}
modes=${WATCHED:-no yes}
for m in $modes; do
  case $m in no | yes) ;; *) echo "WATCHED: no or yes, not $m" >&2; exit 2 ;; esac
done
rounds=$(seq 1 "${ROUNDS:-2}")
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
# Outside the bind source, on the same volume: a second name made here.
outside=$(mktemp -d)
container="kiri-bind-keep-$$"
cleanup() {
  $D rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$bind" "$outside"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM
failed=0
fail() {
  echo "FAIL $*" >&2
  failed=1
}

# CASE, CASE2 and DIRCASE are case and case2 and dircase on the Mac.
step1="chmod touch grow gone moved moved2 saved dir dir/child CASE CASE2 DIRCASE/f udir over over/f"
step2="linked link2"
step3="lnsrc lnf"
step4="out4 out4/outsrc"
step5="icondir"
step6="dirmv dirmv/f dirmv2 dirmv2/f dirgone dirgone/f cwd cwd/f cwdmv cwdmv/f"
step7="rep rep/f rep.old rep.old/f"
# Mode, size, mtime, links and contents of files; mode, mtime and names
# of folders (a carriage return as ?); "-" for nothing.
mac() {
  cd "$bind/$1"
  shift
  for f; do
    if [ -d "$f" ]; then
      printf '%s %s %s\n' "$f" "$(stat -f '%Lp %m' "$f")" "$(ls "$f" | tr '\r\n' '?,')"
    elif [ -e "$f" ]; then
      printf '%s %s %s\n' "$f" "$(stat -f '%Lp %z %m %l' "$f")" "$(tr '\n' , < "$f")"
    else
      printf '%s -\n' "$f"
    fi
  done
}
guest() {
  $D exec "$container" sh -c '
    cd "/w/$1"; shift
    for f; do
      if [ -d "$f" ]; then
        printf "%s %s %s\n" "$f" "$(stat -c "%a %Y" "$f")" "$(ls "$f" | tr "\r\n" "?,")"
      elif [ -e "$f" ]; then
        printf "%s %s %s\n" "$f" "$(stat -c "%a %s %Y %h" "$f")" "$(tr "\n" , < "$f")"
      else
        printf "%s -\n" "$f"
      fi
    done' sh "$@" 2>&1
}
# Look twice, past Apple's timeout, so that what follows is answered from
# what the guest keeps.
look() {
  guest "$@" >/dev/null
  sleep 1.5
  guest "$@" >/dev/null
}
# What the Mac shows now, against what the container shows once FSEvents
# has had its 50 ms, and a little more under load: something kept that no
# event expired stays wrong.
check() {
  local step=$1 want got n=0
  shift
  want=$(mac "$@")
  sleep 0.25
  got=$(guest "$@")
  while [ "$got" != "$want" ] && [ "$n" -lt 8 ]; do
    sleep 0.25
    got=$(guest "$@")
    n=$((n + 1))
  done
  [ "$got" = "$want" ] || fail "watcher: $watched, round $i, step $step:$(diff <(echo "$want") <(echo "$got") | grep '^[<>]' | tr '\n' ' ')"
}
# A process working in folder $2 of $1 reads f there every 50 ms, by its
# relative name, into the container's /tmp/$3.
work() {
  $D exec -d "$container" sh -c 'cd "/w/$1/$2" && n=0 && while [ ! -e "/tmp/stop-$3" ] && [ "$n" -lt 2000 ]; do
      stat -c %a f > "/tmp/$3.new" 2>&1; mv "/tmp/$3.new" "/tmp/$3"; sleep 0.05; n=$((n + 1)); done' sh "$@"
}
# What that process sees for f must become 600.
seen600() {
  local step=$1 name=$2 seen n=0
  sleep 0.25
  seen=$($D exec "$container" cat "/tmp/$name")
  while [ "$seen" != 600 ] && [ "$n" -lt 8 ]; do
    sleep 0.25
    seen=$($D exec "$container" cat "/tmp/$name")
    n=$((n + 1))
  done
  [ "$seen" = 600 ] || fail "watcher: $watched, round $i, step $step: the process working in the renamed folder sees mode $seen for f, not 600"
}

# Folders here before the bind source is watched, and changed by nothing
# until step 7: the Mac's watcher has never seen them.
for watched in $modes; do
  for i in $rounds; do
    mkdir -p "$bind/pre-$watched-$i/rep"
    echo old > "$bind/pre-$watched-$i/rep/f"
  done
done

for watched in $modes; do
  if [ "$watched" = yes ]; then
    $D run -d --name "$container" -v "$bind:/w" alpine inotifyd - /w:ncwdeym >/dev/null
  else
    $D run -d --name "$container" -v "$bind:/w" alpine sleep 300 >/dev/null
  fi
  # The daemon scans for new bind sources once a second, and the guest
  # keeps nothing until the watcher covers them.
  sleep 3
  for i in $rounds; do
    d="$watched-$i"
    for f in dir icondir udir dircase dirmv dirgone cwd over over2 out4; do mkdir -p "$bind/$d/$f"; done
    for f in chmod touch grow gone moved saved linked lnsrc lnf out4/outsrc case case2 dircase/f dirmv/f dirgone/f cwd/f over/f over2/g; do
      echo old > "$bind/$d/$f"
    done
    work "$d" cwd "cwd-$d"
    work "pre-$d" rep "rep-$d"
    # Let the creations' events pass first.
    sleep 0.2
    look "$d" $step1 $step2 $step3 $step4 $step5 $step6

    chmod 600 "$bind/$d/chmod"
    touch -t 202001020304.05 "$bind/$d/touch"
    echo more >> "$bind/$d/grow"
    rm "$bind/$d/gone"
    mv "$bind/$d/moved" "$bind/$d/moved2"
    # An editor's save: a new file renamed over the old one.
    echo new > "$bind/$d/.saved.swp"
    mv "$bind/$d/.saved.swp" "$bind/$d/saved"
    mkdir "$bind/$d/dir/child"
    chmod 700 "$bind/$d/dir"
    # The guest knows these under another case.
    rm "$bind/$d/case"
    chmod 600 "$bind/$d/case2" "$bind/$d/dircase/f"
    # A name beyond ASCII, which the guest keeps nothing under.
    : > "$bind/$d/udir/é"
    # Renamed in from another folder: FSEvents names over/f and over2/g,
    # not over, whose time changes.
    echo over > "$bind/$d/over2/g"
    mv "$bind/$d/over2/g" "$bind/$d/over/f"
    check 1 "$d" $step1

    # A second name for a file: what is kept ends, or the guest would show
    # one link for it, here and in the next two steps. FSEvents names the
    # new name and the file's folder, not the file.
    look "$d" $step2
    ln "$bind/$d/linked" "$bind/$d/link2"
    check 2 "$d" $step2

    look "$d" $step3
    ln -f "$bind/$d/lnsrc" "$bind/$d/lnf"
    check 3 "$d" $step3

    # FSEvents names only the file's folder, here alone in its own so that
    # no earlier step's link is found there.
    look "$d" $step4
    ln "$bind/$d/out4/outsrc" "$outside/$d"
    check 4 "$d" $step4

    # A name the guest's agent can't write to the kernel: what is kept ends.
    look "$d" $step5
    echo x > "$bind/$d/icondir/Icon"$'\r'
    check 5 "$d" $step5

    look "$d" $step6
    mv "$bind/$d/dirmv" "$bind/$d/dirmv2"
    rm -r "$bind/$d/dirgone"
    mv "$bind/$d/cwd" "$bind/$d/cwdmv"
    # The process looks at f again once these have passed; then f changes
    # under the folder's new name.
    sleep 0.5
    chmod 600 "$bind/$d/cwdmv/f"
    seen600 6 "cwd-$d"
    check 6 "$d" $step6

    # The watcher never saw the folder moved away: FSEvents' flags give a
    # folder created under each name, and nothing for what is below the old
    # one, yet what is kept there must end.
    look "pre-$d" rep rep/f
    mv "$bind/pre-$d/rep" "$bind/pre-$d/rep.old" && mkdir "$bind/pre-$d/rep"
    sleep 0.5
    chmod 600 "$bind/pre-$d/rep.old/f"
    seen600 7 "rep-$d"
    check 7 "pre-$d" $step7
    $D exec "$container" touch "/tmp/stop-cwd-$d" "/tmp/stop-rep-$d"
  done
  $D rm -f "$container" >/dev/null
done
if [ "$failed" = 0 ]; then
  echo "PASS kept names and attributes followed the Mac's changes (watcher: $modes; ${ROUNDS:-2} rounds of 7 steps each)"
fi
exit "$failed"
