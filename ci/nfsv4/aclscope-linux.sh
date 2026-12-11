#!/bin/sh
# aclscope=directory (only directories carry ACLs, as in AFS) on ZFS,
# exported by this server, from the Linux client of the runner: what a
# file's ACL and mode look like, what chmod and nfs4_setfacl on a file
# do, whether the tools that copy modes stop (a vi-style save, cp -p,
# tar -xp, rsync -a), and how long a change to the directory's ACL
# takes to reach access(2) and open(2) for each attribute cache setting.
# aclscope=file is the control for chmod and the tools.
#   aclscope-linux.sh OUT
OUT=$1
VERS=${VERS:-4.1}
LOG=$OUT/aclscope-linux.txt
exec >"$LOG" 2>&1
set -x
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q nfs-common nfs4-acl-tools rsync vim-tiny bc tcpdump tshark strace >/dev/null 2>&1
sudo modprobe nfs || {
	sudo apt-get install -y -q "linux-modules-extra-$(uname -r)" >/dev/null 2>&1
	sudo modprobe nfs
}
sudo modprobe nfsv4
echo 40100 | sudo tee /sys/module/nfs/parameters/callback_tcpport >/dev/null
echo Y | sudo tee /sys/module/nfs/parameters/nfs4_disable_idmapping >/dev/null
uname -r
# AUTH_SYS carries numbers, so the same ones on both sides.
sudo groupadd -g 5000 nfsg
sudo useradd -u 5001 -g 5000 -m nu1
sudo useradd -u 5002 -g 5000 -m nu2
vm() { timeout 60 ssh -o ConnectTimeout=10 netbsd "export LD_LIBRARY_PATH=/lib; $*"; }
vm 'groupadd -g 5000 nfsg; useradd -u 5001 -g 5000 nu1; useradd -u 5002 -g 5000 nu2'
# Two datasets: directory, and file as the control.  In each, d has an
# ACL of the AFS kind: nu1 may read and write the files, nu2 may only
# look the directory up.
vm 'for s in directory file; do
	zfs create -o aclinherit=passthrough -o aclscope=$s tank/as$s || exit 1
	d=/tank/as$s/d; mkdir $d; chmod 0700 $d; setfacl -b $d
	setfacl -a 0 user:nu2:s:fdi:allow $d
	setfacl -a 0 user:nu2:x:d:allow $d
	setfacl -a 0 user:nu1:rwpdaARWcs:fdi:allow $d
	setfacl -a 0 user:nu1:rwxpDaRcs:d:allow $d
	chmod 0755 /tank/as$s
	echo "/tank/as$s -maproot=root -noresvport" >>/etc/exports
done
kill -HUP $(cat /var/run/mountd.pid); sleep 2
zfs get -H aclscope tank/asdirectory tank/asfile
getfacl /tank/asdirectory/d'
mnt() {
	sudo mount -t nfs -o vers=$VERS,proto=tcp,port=2049,addr=127.0.0.1,clientaddr=127.0.0.1,sec=sys,hard,timeo=100,retrans=2${2:+,$2} \
	    127.0.0.1:/tank/as$1 /mnt/as$1
}
sudo mkdir -p /mnt/asdirectory /mnt/asfile
mnt directory; mnt file
grep ' /mnt/as' /proc/mounts
srvacl() { vm "getfacl -q /tank/as$1/d/$2" 2>&1 | grep -v '^#'; }

set +x
for s in directory file; do
	m=/mnt/as$s/d
	echo "=== aclscope=$s: a file as the client sees it"
	sudo -u nu1 sh -c "echo hello > $m/f"; echo "nu1 create rc=$?"
	sudo ls -ln $m/f
	sudo nfs4_getfacl $m/f
	echo "=== aclscope=$s: chmod by the owner nu1"
	b=$(srvacl $s f)
	for md in 000 0444 0600 0644; do
		sudo -u nu1 chmod $md $m/f; rc=$?
		a=$(srvacl $s f)
		sudo -u nu1 cat $m/f >/dev/null 2>&1; r=$?
		[ "$a" = "$b" ] && same=same || same=CHANGED
		echo "chmod $md rc=$rc mode=$(sudo stat -c %a $m/f) acl=$same nu1-read-rc=$r"
	done
	echo "--- server getfacl after the chmods"; srvacl $s f
	sudo -u nu1 chmod 0644 $m/f
	echo "=== aclscope=$s: nfs4_setfacl on the file"
	sudo timeout 20 tcpdump -i lo -s 0 -w /tmp/as-$s.pcap port 2049 >/dev/null 2>&1 &
	sleep 2
	sudo -u nu1 nfs4_setfacl -a A::5002:r $m/f; echo "nu1 nfs4_setfacl rc=$?"
	sudo nfs4_setfacl -a A::5002:r $m/f; echo "root nfs4_setfacl rc=$?"
	sleep 2; sudo pkill -INT -x tcpdump; sleep 1
	echo "--- NFS status of the SETATTR replies (tshark)"
	sudo tshark -r /tmp/as-$s.pcap -Y 'nfs.opcode == 34 && rpc.msgtyp == 1' -V 2>/dev/null | grep -E '^ +(Opcode|Status):' | sort | uniq -c
	sudo dmesg | grep -i 'nfs4_map_errors\|NFSv4 error' | tail -3
	echo "=== aclscope=$s: tools that carry modes, as nu1"
	sudo -u nu1 sh -c "cd /home/nu1 && mkdir -p src && echo src1 > src/a && chmod 0600 src/a && echo src2 > src/b && chmod 0640 src/b && tar cf src.tar src && echo plain > p && chmod 0755 p"
	b=$(srvacl $s f)
	sudo -u nu1 vim.tiny -u NONE -i NONE -n -es -c 's/hello/edited/' -c 'wq' $m/f
	echo "vi (in place) rc=$? content=$(sudo cat $m/f)"
	sudo -u nu1 vim.tiny -u NONE -i NONE -n -es -c 'set backupcopy=no writebackup' -c 's/edited/renamed/' -c 'wq' $m/f
	echo "vi (backupcopy=no) rc=$? content=$(sudo cat $m/f) mode=$(sudo stat -c %a $m/f)"
	sudo -u nu1 sed -i 's/renamed/sed/' $m/f; echo "sed -i rc=$? content=$(sudo cat $m/f)"
	sudo -u nu1 strace -f -e trace=chmod,fchmod,fchmodat,setxattr,fsetxattr,lsetxattr cp -p /home/nu1/p $m/p.st 2>&1 | grep -v "^+++\|resumed" | tail -6
	sudo -u nu1 cp -p /home/nu1/p $m/p; echo "cp -p rc=$? mode=$(sudo stat -c %a $m/p) content=$(sudo cat $m/p)"
	sudo -u nu1 tar -xpf /home/nu1/src.tar -C $m; echo "tar -xpf rc=$? (want 600 640) modes=$(sudo stat -c %a $m/src/a $m/src/b | tr '\n' ' ')"
	sudo -u nu1 rsync -a /home/nu1/src/ $m/rs/; echo "rsync -a rc=$? (want 600 640) modes=$(sudo stat -c %a $m/rs/a $m/rs/b 2>&1 | tr '\n' ' ')"
	[ "$(srvacl $s f)" = "$b" ] && echo "acl of f after the tools: same" || { echo "acl of f after the tools: CHANGED"; srvacl $s f; }
	echo "--- server getfacl of files the tools made"
	for x in p src/a rs/b; do echo "$x:"; srvacl $s $x; done
	sudo -u nu2 cat $m/p >/dev/null 2>&1; echo "nu2 read p rc=$? (the directory gives nu2 no read)"
done

# The rest on aclscope=directory only.
m=/mnt/asdirectory/d
f=$m/f
flip=/tmp/aclscope-flip
mkdir -p $flip; chmod 1777 $flip
# watch test|cat WANTRC SERVERCMD: seconds from the change on the server
# to the new answer, from one long-lived shell of nu2's (Linux does not
# trust an access cache entry older than the caller's login, so a new
# sudo for every check would not see the cache), or never in 120 s.
watch() {
	rm -f $flip/t
	sudo -u nu2 bash -c '
		f=$1; how=$2; want=$3; out=$4
		if [ $how = test ]; then test -r $f; else cat $f >/dev/null 2>&1; fi
		end=$((SECONDS + 120))
		while [ $SECONDS -lt $end ]; do
			if [ $how = test ]; then test -r $f; else cat $f >/dev/null 2>&1; fi
			[ $? -eq $want ] && { date +%s.%N > $out; exit 0; }
			sleep 0.05
		done' _ $f $1 $2 $flip/t &
	pid=$!
	sleep 2
	vm "$3" >/dev/null
	t0=$(date +%s.%N)
	wait $pid
	if [ -s $flip/t ]; then echo "$(cat $flip/t) - $t0" | bc; else echo never; fi
}
GRANT='setfacl -a 0 user:nu2:raRcs:fdi:allow /tank/asdirectory/d'
REVOKE='setfacl -x 0 /tank/asdirectory/d'
for dl in default 0; do
[ $dl = 0 ] && vm "sysctl -w vfs.nfsv4.delegations=0"
vm "sysctl vfs.nfsv4.delegations"
for opts in "" actimeo=10 actimeo=30 noac; do
	sudo umount /mnt/asdirectory
	mnt directory "$opts"
	echo "=== [${opts:-default}] $(grep ' /mnt/asdirectory ' /proc/mounts | grep -o 'ac[a-z]*=[0-9]*' | tr '\n' ' ')"
	for how in test cat; do
		echo "[deleg=$dl ${opts:-default}] grant $how seconds: $(watch $how 0 "$GRANT")"
		echo "[deleg=$dl ${opts:-default}] revoke $how seconds: $(watch $how 1 "$REVOKE")"
	done
done
done

echo "=== rename and hard links across directories"
vm 'e=/tank/asdirectory/e; mkdir $e && chmod 0700 $e && setfacl -b $e &&
    setfacl -a 0 user:nu2:raRcs:fdi:allow $e && setfacl -a 0 user:nu2:xaRcs:d:allow $e &&
    setfacl -a 0 user:nu1:wpxaRcs:d:allow $e'
sudo -u nu2 test -r $f; echo "nu2 test -r d/f before rename: $?"
sudo -u nu1 mv $f /mnt/asdirectory/e/f; echo "nu1 mv d/f e/f rc=$?"
sudo -u nu2 cat /mnt/asdirectory/e/f >/dev/null; echo "nu2 cat e/f right after: $?"
sudo -u nu1 sh -c ": > $m/g"
sudo ln $m/g /mnt/asdirectory/e/g; echo "cross-dir ln rc=$?"
sudo ln $m/g $m/g2; echo "same-dir ln rc=$?"
sudo umount /mnt/asdirectory /mnt/asfile
vm 'dmesg | tail -5'
echo "aclscope-linux done"
