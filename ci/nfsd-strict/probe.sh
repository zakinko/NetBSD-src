#!/bin/sh
# Owner (u1) and a non-owner given the same rights through the group
# (u2), over NFSv3, with the given export options.  The server's own
# view of the file and its READ/WRITE counters show whether the
# client's calls reached it.
# Usage: probe.sh label [export options]
label=$1; shift
printf '/export -alldirs -maproot=root %s\n' "$*" > /etc/exports
kill -HUP $(cat /var/run/mountd.pid); sleep 2
rw() { nfsstat -s | awk '/Readlink/ && !d { getline; print "read " $5 " write " $6; d = 1 }'; }
mkdir -p /m3
mount -t nfs -o nfsv3 localhost:/export /m3
for who in u1 u2; do
  f=/export/e/$who
  rm -f $f; printf 'hello\n' > $f; chown u1:g2 $f; chmod 660 $f
  sd=/var/tmp/sync-$who; rm -rf $sd; mkdir -m 777 $sd
  su -m $who -c "/var/tmp/probe /m3/e/$who $sd" > /var/tmp/out-$who 2>&1 &
  pid=$!
  i=0; while [ ! -e $sd/ready ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i+1)); done
  [ -e $sd/ready ] || { echo "$label $who: probe did not open"; cat /var/tmp/out-$who; continue; }
  c0=$(rw)
  chmod 000 $f
  touch $sd/go; wait $pid || true
  w=owner; [ $who = u2 ] && w=non-owner
  sed "s/^/$label v3 $w /" /var/tmp/out-$who
  echo "$label v3 $w server rpc $c0 -> $(rw), file $(od -An -c $f | head -1)"
done
[ -x /var/tmp/probe-create ] || cc -O -Wall -o /var/tmp/probe-create "$(dirname "$0")/create.c"
rm -f /export/e/c-$label
su -m u1 -c "/var/tmp/probe-create /m3/e/c-$label" 2>&1 | sed "s/^/$label v3 owner-ro /"
umount -f /m3
