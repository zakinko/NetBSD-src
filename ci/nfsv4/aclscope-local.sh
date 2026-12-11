#!/bin/sh
# aclscope=directory on the server itself: the six ZTS cases of the
# FreeBSD prototype (tests/functional/acl/aclscope/aclscope_00[1-6]_pos),
# in sh for NetBSD, where the ZTS does not run.  Each case runs once with
# aclscope=file, the control, where it is expected to fail, and once with
# aclscope=directory, where it is expected to pass.
#   aclscope-local.sh POOL	(an imported pool, e.g. tank)
# Prints "PASS <scope> <case>" or "FAIL <scope> <case>: <what>".
set -u
# The port installs its libraries in /lib, outside the default search.
export LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-/lib}
POOL=${1:-tank}
FS=$POOL/aclscope
T=/$FS
U1=asu1 U2=asu2
groupadd -g 4100 asgrp 2>/dev/null
useradd -u 4101 -g 4100 -s /bin/sh -m $U1 2>/dev/null
useradd -u 4102 -g 4100 -s /bin/sh -m $U2 2>/dev/null
DIRRW="rwxpDaRcs" FILERW="rwpdaARWcs" FILER="raRcs"

as() { u=$1; shift; su $u -c "$*" >/dev/null 2>&1; }
# must/mustnot DESC CMD...: the first that does not hold ends the case
must() { _w=$1; shift; "$@" >/dev/null 2>&1 || { why="must: $_w"; return 1; }; }
mustnot() { _w=$1; shift; "$@" >/dev/null 2>&1 && { why="mustnot: $_w"; return 1; }; return 0; }

# dir DIR [USER DIRPERMS FILEPERMS]...: only these entries, as AFS has
diracl() {
	dd=$1; shift
	chmod 0700 $dd && setfacl -b $dd || return 1
	while [ $# -ge 3 ]; do
		setfacl -a 0 user:$1:$3:fdi:allow $dd || return 1
		setfacl -a 0 user:$1:$2:d:allow $dd || return 1
		shift 3
	done
}

c1() {	# chmod changes the mode and not access
	d=$T/d f=$T/d/f
	mkdir $d && diracl $d $U1 $DIRRW $FILERW $U2 x s || { why=setup; return 1; }
	must "u1 create" as $U1 "echo hello > $f" || return 1
	before=$(getfacl -q $f 2>&1)
	must "u1 chmod 000" as $U1 chmod 000 $f || return 1
	[ "$(stat -f %Lp $f)" = 0 ] || { why="mode not 0"; return 1; }
	must "u1 cat after chmod 000" as $U1 cat $f || return 1
	must "u1 append after chmod 000" as $U1 "echo again >> $f" || return 1
	[ "$before" = "$(getfacl -q $f 2>&1)" ] || { why="ACL changed by chmod"; return 1; }
	chmod 0777 $f
	mustnot "u2 cat after root chmod 0777" as $U2 cat $f || return 1
	mustnot "u2 append after root chmod 0777" as $U2 "echo no >> $f"
}

c2() {	# a directory ACL change applies at once
	d=$T/d f=$T/d/f
	mkdir $d && diracl $d $U1 $DIRRW $FILERW $U2 x s || { why=setup; return 1; }
	must "u1 create" as $U1 "echo hello > $f" || return 1
	mustnot "u2 cat before grant" as $U2 cat $f || return 1
	setfacl -a 0 user:$U2:$FILER:fdi:allow $d
	must "u2 cat after grant" as $U2 cat $f || return 1
	must "u1 cat" as $U1 cat $f || return 1
	setfacl -a 0 user:$U1:r:fdi:deny $d
	mustnot "u1 cat after deny" as $U1 cat $f || return 1
	must "root cat" cat $f
}

c3() {	# links stay in one directory, rename follows
	d=$T/d e=$T/e
	mkdir $d $e && diracl $d $U1 $DIRRW $FILERW &&
	    diracl $e $U2 $DIRRW $FILERW $U1 x s || { why=setup; return 1; }
	must "u1 create" as $U1 "echo hello > $d/f" || return 1
	must "same-dir ln" ln $d/f $d/g || return 1
	ln $d/f $e/g 2>&1 | grep -qi "cross-device" ||
	    { why="cross-dir ln not EXDEV"; return 1; }
	rm -f $d/g $e/g
	must "u1 cat d/f" as $U1 cat $d/f || return 1
	mustnot "u2 cat d/f" as $U2 cat $d/f || return 1
	must "mv d/f e/f" mv $d/f $e/f || return 1
	must "u2 cat e/f" as $U2 cat $e/f || return 1
	mustnot "u1 cat e/f" as $U1 cat $e/f
}

c4() {	# no implicit owner rights, root keeps its own
	d=$T/d f=$T/d/f
	mkdir $d && diracl $d $U1 $DIRRW $FILERW || { why=setup; return 1; }
	must "u1 create" as $U1 "echo hello > $f" || return 1
	[ "$(stat -f %Su $f)" = $U1 ] || { why="owner not u1"; return 1; }
	mustnot "u1 chmod 04755" as $U1 chmod 04755 $f || return 1
	diracl $d $U1 $DIRRW s
	mustnot "u1 (owner) cat with s only" as $U1 cat $f || return 1
	mustnot "u1 (owner) chmod 0600" as $U1 chmod 0600 $f || return 1
	mustnot "u1 setfacl on file" as $U1 setfacl -a 0 user:$U1:r::allow $f || return 1
	setfacl -a 0 user:$U2:r::allow $f 2>&1 | grep -q "Operation not supported" ||
	    { why="root setfacl on file not EOPNOTSUPP"; return 1; }
	must "root cat" cat $f || return 1
	must "root chmod 0600" chmod 0600 $f
}

c5() {	# getfacl shows the ACL that decides, with and without the cache
	d=$T/d f=$T/d/f
	mkdir $d && diracl $d $U1 $DIRRW $FILERW $U2 x s || { why=setup; return 1; }
	setfacl -a 0 owner@:rw:fdi:allow $d
	setfacl -a 0 group@:r:fdi:allow $d
	must "u1 create" as $U1 "echo hello > $f" || return 1
	acl=$(getfacl -q $f 2>&1)
	echo "$acl" | grep -q "user:$U1:" || { why="u1 entry missing"; return 1; }
	echo "$acl" | grep -qE "owner@|group@" && { why="owner@/group@ shown"; return 1; }
	for k in 1 0; do
		must "sysctl cache=$k" sysctl -w vfs.zfs.aclscope_cache=$k || return 1
		mustnot "u2 cat before grant (cache=$k)" as $U2 cat $f || return 1
		setfacl -a 0 user:$U2:$FILER:fdi:allow $d
		must "u2 cat after grant (cache=$k)" as $U2 cat $f || return 1
		getfacl -q $f | grep -q "user:$U2:r" ||
		    { why="u2 entry not shown (cache=$k)"; return 1; }
		setfacl -x 0 $d
	done
}

c6() {	# zfs_aclscope_links lists files linked across directories (made before)
	d=$T/d e=$T/e
	# Links made before aclscope=directory was set, which it refuses now.
	zfs set aclscope=file $FS
	mkdir $d $e
	echo one > $d/f; echo two > $d/h
	ln $d/f $e/g; ln $d/h $d/h2
	zfs set aclscope=$scope $FS
	ino=$(ls -i $d/f | awk '{print $1}')
	out=$(zfs_aclscope_links $T 2>&1); rc=$?
	echo "$out" | sed 's/^/	| /'
	[ $rc -eq 1 ] || { why="rc $rc, not 1"; return 1; }
	echo "$out" | grep -q "^inode $ino: 2 links, 2 found in 2 directories" ||
	    { why="cross-directory link not listed"; return 1; }
	echo "$out" | grep -q "$d/h" && { why="same-directory link listed"; return 1; }
	echo "$out" | grep -q "decided by the directory of $e/g" ||
	    { why="deciding directory not $e"; return 1; }
	rm $e/g
	must "rc 0 with no cross link" zfs_aclscope_links $T
}

c7() {	# chflags as AFS stores status: who has w on the directory, and root
	d=$T/d f=$T/d/f
	mkdir $d && diracl $d $U1 $DIRRW $FILERW $U2 x s || { why=setup; return 1; }
	must "u1 create" as $U1 "echo hello > $f" || return 1
	must "u1 (owner, A) chflags nodump" as $U1 chflags nodump $f || return 1
	must "u1 (owner, A) chflags dump" as $U1 chflags dump $f || return 1
	diracl $d $U1 $DIRRW s $U2 x aAs
	mustnot "u1 (owner, no A) chflags nodump" as $U1 chflags nodump $f || return 1
	ls -lo $f | grep -q nodump && { why="nodump set by owner without A"; return 1; }
	must "u2 (not owner, A) chflags nodump" as $U2 chflags nodump $f || return 1
	ls -lo $f | grep -q nodump || { why="nodump not set by u2"; return 1; }
	diracl $d $U1 $DIRRW s $U2 x s
	mustnot "u2 (no A) chflags dump" as $U2 chflags dump $f || return 1
	must "root chflags dump" chflags dump $f
}

c8() {	# a directory's status, as AFS stores it: delete or insert on its own ACL
	d=$T/d2
	dset() { chmod 0700 $d && setfacl -b $d && setfacl -a 0 user:$U1:$1::allow $d; }
	mkdir $d && dset aAs || { why=setup; return 1; }
	mustnot "u1 (A only) chmod dir" as $U1 chmod 0750 $d || return 1
	mustnot "u1 (A only) chflags dir" as $U1 chflags nodump $d || return 1
	dset aDs
	must "u1 (delete_child) chmod dir" as $U1 chmod 0750 $d || return 1
	must "u1 (delete_child) chflags dir" as $U1 chflags nodump $d || return 1
	chflags dump $d
	dset aws
	must "u1 (add_file) chmod dir" as $U1 chmod 0755 $d || return 1
	must "u1 (add_file) chflags dir" as $U1 chflags nodump $d || return 1
	dset as
	mustnot "u1 (none) chmod dir" as $U1 chmod 0700 $d || return 1
	must "root chmod dir" chmod 0700 $d
}

npass=0 nfail=0
for scope in file directory; do
	for c in ${CASES:-c1 c2 c3 c4 c5 c6 c7 c8}; do
		zfs destroy -r $FS 2>/dev/null
		zfs create -o aclinherit=passthrough -o aclscope=$scope $FS ||
		    { echo "FAIL $scope $c: zfs create"; nfail=$((nfail + 1)); continue; }
		chmod 0777 $T
		sysctl -w vfs.zfs.aclscope_cache=1 >/dev/null 2>&1
		why=
		if $c; then
			echo "PASS $scope $c"; npass=$((npass + 1))
		else
			echo "FAIL $scope $c: $why"; nfail=$((nfail + 1))
		fi
	done
done
zfs destroy -r $FS
sysctl -w vfs.zfs.aclscope_cache=1 >/dev/null 2>&1
echo "pass $npass fail $nfail"
