#!/bin/sh
# In the VM: stop nfsd(8) and start it again as v3-server-nb.sh did, for
# v3excl.py.  The last nfsd to exit has the kernel forget what the
# server held (nfsrv_init()).  Fails if no nfsd was there, or if the old
# ones do not go.
set -u
pids() { ps -ax -o pid= -o command= | awk '$2 ~ /(^|\/)nfsd:?$/ { print $1 }' | tr '\n' ' '; }
ps -ax -o pid,ppid,stat,command | grep -i '[n]fs'
old=$(pids)
echo "nfsd was: $old"
[ -n "$old" ] || exit 1
kill $old
i=0
while [ -n "$(pids)" ]; do
	i=$((i + 1))
	[ $i -lt 20 ] || { echo "nfsd did not exit: $(pids)"; exit 1; }
	sleep 1
done
/usr/sbin/nfsd -u -n 4 || exit 1
sleep 2
new=$(pids)
echo "nfsd is: $new"
[ -n "$new" ]
