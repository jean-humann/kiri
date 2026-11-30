#!/bin/bash
# What the requests a macOS bind mount no longer sends (#1043) used to
# guarantee, and must still:
#   caps   a security.capability set from the VM, or on the Mac while the VM
#          keeps the file open, is still removed by the VM's next write (past
#          the attribute timeout for the Mac, and after the VM has refreshed
#          the file's attributes), as Linux does; on the Mac, the watcher's
#          event for the xattr (a ctime change) invalidates the mode first,
#          the refresh must then forget the cached absence, and the timeout
#          is the backstop;
#   close  data the VM wrote, with write() or through a shared mmap, is on
#          the Mac once the file is closed (the mapping still in place),
#          without FUSE_FLUSH;
#   dir    a directory's mtime, size and listing change at once after a
#          create or unlink, though its mode stays cached.
#   DOCKER_CONTEXT=kiri tests/bind-write-coherence.sh caps|close|dir
set -eu

D=${D:-docker}
bind=$(mktemp -d)
bind=$(cd "$bind" && pwd -P)
container="kiri-bind-coherence-$$"
cleanup() {
  $D rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$bind"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP ALRM

case ${1:-} in
caps)
  $D run -d --name "$container" -v "$bind:/w" python:3.13-alpine sleep 120 >/dev/null
  # The Mac's half waits for /w/ready, sets the xattr and makes /w/go.
  $D exec "$container" python3 -c '
import os, struct, time
CAP = "security.capability"
# VFS_CAP_REVISION_2, effective, permitted CAP_NET_BIND_SERVICE.
BLOB = struct.pack("<5I", 0x02000001, 1 << 10, 0, 0, 0)

def has(p):
    try:
        os.getxattr(p, CAP)
        return True
    except OSError:
        return False

def opened(p):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
    os.write(fd, b"a")  # finds no capability
    return fd

fd = opened("/w/vm")
os.setxattr("/w/vm", CAP, BLOB)
set_ = has("/w/vm")
os.write(fd, b"b")
left = has("/w/vm")
os.close(fd)
print("caps-vm" if set_ and not left else "vm: set %s, left after write %s" % (set_, left), end=" ")

fd = opened("/w/mac")
open("/w/ready", "w").close()
for _ in range(200):
    if os.path.exists("/w/go"):
        break
    time.sleep(0.05)
time.sleep(1.5)
os.fstat(fd)  # refreshes the attributes, which must not revive the absence
os.write(fd, b"b")
os.close(fd)
print("mac-written" if not has("/w/mac") else "mac: left after write", end=" ")
' > "$bind/.out" 2>&1 &
  writer=$!
  for _ in $(seq 100); do [ -e "$bind/ready" ] && break; sleep 0.05; done
  [ -e "$bind/ready" ] || { wait "$writer" || true; echo "caps: the VM never got ready: $(cat "$bind/.out")"; exit 1; }
  xattr -wx security.capability 0100000200040000000000000000000000000000 "$bind/mac"
  set_mac=$(xattr -px security.capability "$bind/mac" 2>/dev/null | tr -d ' \n')
  touch "$bind/go"
  wait "$writer" || true
  out=$(cat "$bind/.out")
  [ "$set_mac" = 0100000200040000000000000000000000000000 ] || out="$out mac: xattr not set ($set_mac)"
  case $out in
  *mac-written*) xattr -p security.capability "$bind/mac" >/dev/null 2>&1 && out="${out/mac-written/mac: kept on the Mac}" || out="${out/mac-written/caps-mac}" ;;
  esac
  echo "$out"
  ;;
close)
  $D run -d --name "$container" -v "$bind:/w" python:3.13-alpine sleep 120 >/dev/null
  out=
  for v in short much-longer-than-before x; do
    $D exec "$container" sh -c 'printf %s "$1" > /w/written' sh "$v"
    [ "$(cat "$bind/written")" = "$v" ] || out="$out write: $(cat "$bind/written") not $v"
  done
  [ -z "$out" ] && out="write-ok"
  # The VM closes the file with the mapping still in place and unmaps it only
  # once the Mac has read the file: munmap() writes dirty pages back by
  # itself, so close() must have done it before. The Mac makes the file and
  # lets its events settle first, so that the only change the Mac sees is that
  # write-back, and no watcher event can write the page back instead.
  head -c 4096 /dev/zero > "$bind/mapped"
  sleep 1.5
  $D exec "$container" python3 -c '
import mmap, os, time
fd = os.open("/w/mapped", os.O_RDWR)
m = mmap.mmap(fd, 4096)
m[:6] = b"mapped"
os.close(fd)
open("/w/closed", "w").close()
for _ in range(200):
    if os.path.exists("/w/read"):
        break
    time.sleep(0.05)
m.close()
' &
  mapper=$!
  for _ in $(seq 100); do [ -e "$bind/closed" ] && break; sleep 0.05; done
  got=$(head -c 6 "$bind/mapped" | tr -d '\0')
  touch "$bind/read"
  wait "$mapper" || true
  [ "$got" = mapped ] && out="$out mmap-ok" || out="$out mmap: '$got'"
  echo "$out"
  ;;
dir)
  # The mtime and the size are compared on their own: each must change.
  $D run --rm -v "$bind:/w" alpine sh -euc '
    mkdir /w/d
    at=$(stat -c %y /w/d) as=$(stat -c %s /w/d)
    : > /w/d/x
    bt=$(stat -c %y /w/d) bs=$(stat -c %s /w/d)
    ls /w/d | grep -qx x || { echo "x not listed"; exit 1; }
    rm /w/d/x
    ct=$(stat -c %y /w/d) cs=$(stat -c %s /w/d)
    [ -z "$(ls /w/d)" ] || { echo "x still listed"; exit 1; }
    bad=
    [ "$at" != "$bt" ] || bad="$bad mtime-after-create"
    [ "$as" != "$bs" ] || bad="$bad size-after-create"
    [ "$bt" != "$ct" ] || bad="$bad mtime-after-unlink"
    [ "$bs" != "$cs" ] || bad="$bad size-after-unlink"
    [ -z "$bad" ] && echo dir-ok || echo "unchanged:$bad ($at $as / $bt $bs / $ct $cs)"
  '
  ;;
*)
  echo "usage: $0 caps|close|dir" >&2
  exit 2
  ;;
esac
