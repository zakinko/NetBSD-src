#!/bin/sh
# The FreeBSD client, run on the runner against the VM "freebsd" whose
# port 2049 reaches the server: the everyday operations, byte-range
# locks against a process on the server, and a restart of the server
# with a lock held (RFC 8881 s8.4.2).  client-freebsd.sh OUT MINOR
OUT=$1
MINOR=${2:-1}
LOG=$OUT/client-freebsd-4.$MINOR.txt
X=/export/pynfs
m=/mnt/fb
fails=0
t() {
	echo "\$ $*"
	if timeout 300 "$@"; then echo "ok"; else echo "FAILED ($?)"; fails=$((fails + 1)); fi
}
f() { ssh freebsd "$@"; }
{
	f uname -a
	scp -q "$(dirname "$0")/rangetry.c" "$(dirname "$0")/rangeget.c" netbsd:/var/tmp/nfsv4/ &&
	    ssh netbsd 'cc -o /var/tmp/nfsv4/rangetry /var/tmp/nfsv4/rangetry.c && cc -o /var/tmp/nfsv4/rangeget /var/tmp/nfsv4/rangeget.c'
	scp -q "$(dirname "$0")/rangetry.c" freebsd:/root/ && f 'cc -o /root/rangetry /root/rangetry.c'
	# Numeric owners with AUTH_SYS, as the server sends them (s5.9).
	f 'sysctl vfs.nfs.enable_uidtostring=1 vfs.nfsd.enable_stringtouid=1 >/dev/null 2>&1; mkdir -p /mnt/fb'
	t ssh freebsd "mount -t nfs -o nfsv4,minorversion=$MINOR,tcp,port=2049 127.0.0.1:$X $m"
	f "mount | grep $m"
	t ssh freebsd "mkdir -p $m/fb$MINOR && echo hello >$m/fb$MINOR/a && test \"\$(cat $m/fb$MINOR/a)\" = hello"
	t ssh freebsd "dd if=/dev/random of=/root/bin bs=1m count=8 status=none && cp /root/bin $m/fb$MINOR/b && cmp /root/bin $m/fb$MINOR/b"
	t ssh freebsd "umount $m && mount -t nfs -o nfsv4,minorversion=$MINOR,tcp,port=2049 127.0.0.1:$X $m && cmp /root/bin $m/fb$MINOR/b"
	t ssh freebsd "mv $m/fb$MINOR/b $m/fb$MINOR/c && cmp /root/bin $m/fb$MINOR/c && test ! -e $m/fb$MINOR/b"
	t ssh freebsd "ln -s c $m/fb$MINOR/s && test \"\$(readlink $m/fb$MINOR/s)\" = c"
	t ssh freebsd "ln $m/fb$MINOR/c $m/fb$MINOR/h && test \"\$(stat -f %l $m/fb$MINOR/c)\" = 2"
	t ssh freebsd "chmod 640 $m/fb$MINOR/c && test \"\$(stat -f %Lp $m/fb$MINOR/c)\" = 640"
	t ssh freebsd "truncate -s 1000 $m/fb$MINOR/c && test \"\$(stat -f %z $m/fb$MINOR/h)\" = 1000"
	t ssh freebsd "touch -t 200102030405.06 $m/fb$MINOR/a && test \"\$(stat -f %Sm -t %Y%m%d%H%M%S $m/fb$MINOR/a)\" = 20010203040506"
	t ssh freebsd "mkdir -p $m/fb$MINOR/d/e/f && for i in 1 2 3 4 5 6 7 8 9 10; do : >$m/fb$MINOR/d/n\$i; done && test \"\$(ls $m/fb$MINOR/d | wc -l | tr -d ' ')\" = 11 && rm -rf $m/fb$MINOR/d"
	# lockf(1) without -w opens the file read-only and its flock(2) is a
	# write lock: the server answers NFS4ERR_OPENMODE (RFC 8881 s18.10.4
	# leaves it to the file system).  Recorded, not counted.
	echo '$ lockf without -w, on a read-only open'
	ssh freebsd "lockf -k -t 0 $m/fb$MINOR/a true; echo rc \$?"
	echo '$ a lock held on the server refuses the client'
	ssh netbsd "/var/tmp/nfsv4/lockhold $X/fb$MINOR/a 8" &
	h=$!; sleep 3
	t sh -c "! ssh freebsd 'lockf -k -w -t 0 $m/fb$MINOR/a true'"
	wait $h
	t ssh freebsd "lockf -k -w -t 0 $m/fb$MINOR/a true"
	echo '$ a range held by the client refuses the server'
	f "lockf -k -w $m/fb$MINOR/a sleep 600" &
	h=$!; sleep 3
	t sh -c "! ssh netbsd '/var/tmp/nfsv4/lockhold $X/fb$MINOR/a 0 </dev/null & p=\$!; sleep 3; if kill -0 \$p 2>/dev/null; then kill \$p; exit 1; fi; wait \$p'"
	echo '$ the server sees the lock, before the restart'
	t ssh netbsd "/var/tmp/nfsv4/rangeget $X/fb$MINOR/a"
	echo '$ restart of the server with that lock held'
	ssh netbsd 'sh /var/tmp/nfsv4/restart.sh'
	t ssh freebsd "stat $m/fb$MINOR/a"
	# The client reclaims on its own schedule (a 4.0 client at its next
	# RENEW).  Look without taking: F_GETLK on the server, each 5 s.
	i=0; while ! ssh netbsd "/var/tmp/nfsv4/rangeget $X/fb$MINOR/a" 2>/dev/null && [ $i -lt 48 ]; do
		sleep 5; i=$((i+1)); done
	echo "the lock is back on the server after about $((i * 5))s (48 = never, 240s)"
	t ssh freebsd "stat $m/fb$MINOR/a"
	t sh -c "! ssh netbsd '/var/tmp/nfsv4/lockhold $X/fb$MINOR/a 0 </dev/null & p=\$!; sleep 3; if kill -0 \$p 2>/dev/null; then kill \$p; exit 1; fi; wait \$p'"
	f "pkill -f 'lockf -k -w $m/fb$MINOR/a'" ; wait $h
	t ssh freebsd "echo after >>$m/fb$MINOR/a && test \"\$(cat $m/fb$MINOR/a | tr '\n' ' ')\" = 'hello after '"
	t ssh freebsd "rm -rf $m/fb$MINOR"
	t ssh freebsd "umount $m"
	f 'dmesg | grep -iE "nfs|lock" | tail -10'
	echo "failures: $fails"
} >"$LOG" 2>&1
cat "$LOG"
