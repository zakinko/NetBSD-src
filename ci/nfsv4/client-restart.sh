#!/bin/sh
# The Linux client across a restart of the server (RFC 8881 s8.4.2,
# RFC 7530 s9.6.2): a file held open with a byte-range lock while
# restart.sh ends the server and starts it again.  The client has to
# reclaim both in the grace period, the lock has to be held on the
# server afterwards, and the data written before and after has to be
# there.  client-restart.sh OUT, VERS=4.0 or 4.1.
OUT=$1
VERS=${VERS:-4.1}
LOG=$OUT/client-restart-$VERS${LOCAL:+-local}.txt
X=/export/pynfs
m=/mnt/nfsv4restart
fails=0
locks() {
	awk -v m=" $m " 'index($0, "device ") == 1 { on = index($0, m) != 0 }
	    on && $1 == "LOCK:" { print $2; exit }' /proc/self/mountstats
}
t() {
	echo "\$ $*"
	if timeout 300 "$@"; then echo "ok"; else echo "FAILED ($?)"; fails=$((fails + 1)); fi
}
{
	uname -a
	scp -q "$(dirname "$0")/rangetry.c" netbsd:/var/tmp/nfsv4/ &&
	    ssh netbsd 'cc -o /var/tmp/nfsv4/rangetry /var/tmp/nfsv4/rangetry.c'
	sudo mkdir -p "$m"
	t sudo mount -v -t nfs -o vers=$VERS,proto=tcp,port=2049,addr=127.0.0.1,clientaddr=127.0.0.1,sec=sys,hard,timeo=100,retrans=2 \
	    127.0.0.1:$X "$m"
	t sudo mkdir -p "$m/rs"
	t sudo chmod 1777 "$m/rs"
	t sh -c "echo before >$m/rs/a"
	# Holds bytes 0-9 for a long time, then writes and reads again.
	python3 -c "
import fcntl,os,sys,time
f=open('$m/rs/a','r+')
fcntl.lockf(f,fcntl.LOCK_EX,10,0)
open('$OUT/rs.locked','w').close()
while not os.path.exists('$OUT/rs.go'): time.sleep(1)
f.seek(0,2); f.write('after\n'); f.flush(); os.fsync(f.fileno())
f.seek(0); print('holder read:', f.read().split())
fcntl.lockf(f,fcntl.LOCK_UN,10,0)
" >"$OUT/rs.holder" 2>&1 &
	h=$!
	i=0; while [ ! -e "$OUT/rs.locked" ] && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
	t test -e "$OUT/rs.locked"
	echo '$ the probe, before the restart: refused'
	t sh -c "! ssh netbsd '/var/tmp/nfsv4/rangetry $X/rs/a'"
	l0=$(locks)
	echo '$ restart of the server'
	ssh netbsd 'sh /var/tmp/nfsv4/restart.sh'
	if [ -n "${LOCAL:-}" ]; then
		# In the grace period, before the client has reclaimed: a
		# process on the server takes the range and holds it for a while.
		echo '$ a process on the server takes the range in the grace period'
		ssh netbsd "/var/tmp/nfsv4/rangetry $X/rs/a 40; echo local rc \$?" &
		lh=$!
		sleep 3
	fi
	# The client finds the restart on its own schedule (a 4.0 client at
	# its next RENEW); wait for its LOCK count to grow, the reclaim.
	t stat "$m/rs/a"
	i=0; while [ "$(locks)" = "$l0" ] && [ $i -lt 150 ]; do
		cat "$m/rs/a" >/dev/null 2>&1; sleep 2; i=$((i+1)); done
	echo "LOCK calls before $l0 after $(locks), after $((i * 2))s"
	t test "$(locks)" -gt "$l0"
	echo '$ a lock on the server side on the bytes the client holds'
	if ssh netbsd "/var/tmp/nfsv4/rangetry $X/rs/a"; then
		echo 'FAILED: the server granted it: the lock was not reclaimed'
		fails=$((fails + 1))
	else
		echo ok
	fi
	[ -n "${LOCAL:-}" ] && wait $lh
	touch "$OUT/rs.go"
	wait $h; echo "holder exit $?"
	cat "$OUT/rs.holder"
	echo '$ the probe, after the client unlocked: granted'
	t ssh netbsd "/var/tmp/nfsv4/rangetry $X/rs/a"
	t grep -q "holder read: \['before', 'after'\]" "$OUT/rs.holder"
	t test "$(ssh netbsd "cat $X/rs/a" | tr '\n' ' ')" = 'before after '
	echo '$ the server log since the restart'
	ssh netbsd 'tail -20 /var/tmp/nfsv4/nfsv4d.log' || true
	grep -E 'OPEN:|LOCK:|RECLAIM_COMPLETE|EXCHANGE_ID|SETCLIENTID' /proc/self/mountstats | head -8
	t sudo rm -rf "$m/rs"
	t sudo umount "$m"
	sudo dmesg | grep -iE 'nfs|lock|reclaim' | tail -10
	echo "failures: $fails"
} >"$LOG" 2>&1
rm -f "$OUT/rs.locked" "$OUT/rs.go" "$OUT/rs.holder"
cat "$LOG"
