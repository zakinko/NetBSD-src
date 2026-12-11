#!/bin/sh
# Compare aclscope=file and aclscope=directory, with and without the
# kept ACL (vfs.zfs.aclscope_cache), for stat, open and create as an
# unprivileged user, with 4 and 64 entries on the directory, cold (just
# after import) and warm (the same pass again).  As the FreeBSD
# prototype's aclscope-bench.sh, less its DEBUG variants.
#   aclscope-bench.sh DIR-OF-THIS-SCRIPT [N] [R]
set -eu
export LD_LIBRARY_PATH=/lib
here=$1 N=${2:-2000} R=${3:-20}
cc -O2 -Wall -Wextra -o /var/tmp/aclscope-bench $here/aclscope-bench.c
groupadd -g 4100 asgrp 2>/dev/null || true
useradd -u 4103 -g 4100 -s /bin/sh -m benchu 2>/dev/null || true
img=/var/tmp/bench.img
dd if=/dev/zero of=$img bs=1m count=1 seek=2047 2>/dev/null
zpool create -f -O aclinherit=passthrough -O atime=off bench $img
echo "scope aces mode pass ns_per_op"
for aces in 4 64; do
	for scope in file directory directory-nocache; do
		cache=1
		[ $scope = directory-nocache ] && cache=0
		sysctl -w vfs.zfs.aclscope_cache=$cache >/dev/null
		zfs create -o aclscope=${scope%%-*} bench/$scope-$aces
		d=/bench/$scope-$aces/d
		mkdir $d; chmod 0700 $d; setfacl -b $d
		k=0
		while [ $k -lt $((aces - 2)) ]; do
			setfacl -a 0 user:$((6000 + k)):r:fdi:allow $d
			k=$((k + 1))
		done
		setfacl -a 0 user:benchu:rwpdaARWcs:fdi:allow $d
		setfacl -a 0 user:benchu:rwxpDaRcs:d:allow $d
		i=0
		while [ $i -lt $N ]; do : > $d/f$i; i=$((i + 1)); done
		chown benchu $d/f*
		for mode in stat open create; do
			zpool export bench
			zpool import -d /var/tmp bench
			for pass in cold warm; do
				r=$R; [ $pass = cold ] && r=1
				ns=$(su benchu -c "/var/tmp/aclscope-bench $d $N $r $mode")
				echo "$scope $aces $mode $pass $ns"
			done
		done
	done
done
echo "--- the directory and a file, aclscope=directory, 64 entries"
getfacl /bench/directory-64/d | head -6
getfacl /bench/directory-64/d/f0 | head -6
sysctl -w vfs.zfs.aclscope_cache=1 >/dev/null
zpool destroy bench
rm -f $img
