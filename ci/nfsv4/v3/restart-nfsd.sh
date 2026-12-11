#!/bin/sh
# In the VM: stop nfsd(8) and start it again as v3-server-nb.sh did, for
# v3excl.py.  The last nfsd to exit has the kernel forget what the
# server held (nfsrv_init()).  Fails if the old processes do not go.
set -u
echo "nfsd was: $(pgrep -x nfsd | tr '\n' ' ')"
pkill -x nfsd
i=0
while pgrep -x nfsd >/dev/null; do
	i=$((i + 1))
	[ $i -lt 20 ] || { echo "nfsd did not exit"; exit 1; }
	sleep 1
done
/usr/sbin/nfsd -u -n 4 || exit 1
sleep 2
echo "nfsd is: $(pgrep -x nfsd | tr '\n' ' ')"
pgrep -x nfsd >/dev/null
