#!/bin/sh
# Load the modules for the running kernel, export a file system and
# leave the server listening.
set -eu
D=/var/tmp/nfsv4
R=$(uname -r)
for k in "$D"/modules/*.kmod; do
	m=$(basename "$k" .kmod)
	mkdir -p "/stand/amd64/$R/modules/$m"
	cp "$k" "/stand/amd64/$R/modules/$m/"
done
sysctl -w kern.module.verbose=1
modload nfsv4
modstat | grep -E '^(xdr|oncrpc|nfsv4)[[:space:]]'
sysctl vfs.nfsv4

# FFS, on its own mount, as an export is of a whole mount.
mkdir -p /export/pynfs
mount_mfs -s 1g swap /export/pynfs
chmod 1777 /export/pynfs
mkdir -p /export/sec
mount_tmpfs -s 8m tmpfs /export/sec
chmod 1777 /export/sec
mkdir -p /export/tmpfs
mount_tmpfs -s 256m tmpfs /export/tmpfs
chmod 1777 /export/tmpfs
# FFS with NFSv4 ACLs: they live in extended attributes, so 2ea.
# A referral, RFC 7530 s8.4.3, on a file system of its own.
mkdir -p /export/ref
mount_tmpfs -s 8m tmpfs /export/ref
mkdir /export/ref/there
# To be migrated, s9.14.
mkdir -p /export/mig
mount_tmpfs -s 8m tmpfs /export/mig
chmod 1777 /export/mig
# The data files of the flexible file layout, RFC 8435, to be served by
# nfsd(8) as its storage device; owned by root, s2.2.
mkdir -p /export/ffds
mount_tmpfs -s 256m -m 0755 tmpfs /export/ffds
mkdir -p /export/acl
dd if=/dev/zero of=/var/tmp/acl.img bs=1m count=256
newfs -O 2ea -F -s 256m /var/tmp/acl.img | tail -1
vnconfig vnd1 /var/tmp/acl.img
# What fsck says of UFS2ea fresh from newfs, the control for after.
fsck_ffs -fn /dev/rvnd1d >/var/tmp/nfsv4/fsck-control-ea.txt 2>&1 || :
mount -o nfs4acls /dev/vnd1d /export/acl
chmod 1777 /export/acl
# FFS with quotas.
mkdir -p /export/quota
dd if=/dev/zero of=/var/tmp/quota.img bs=1m count=64
newfs -O 2 -q user -F -s 64m /var/tmp/quota.img | tail -1
vnconfig vnd2 /var/tmp/quota.img
mount /dev/vnd2d /export/quota
chmod 1777 /export/quota
edquota -u -h 2000/0 -s 1000/0 -f /export/quota root
repquota -u /export/quota || :
# The second to be migrated, for the end of the waiting.
mkdir -p /export/mig2
mount_tmpfs -s 8m tmpfs /export/mig2
chmod 1777 /export/mig2
# FFSv1, for the hole punch: fsck of it fresh is the control for what
# fsck says after, the alternate superblocks in particular.  vnd3 is
# the block layout's (pnfs-blk.sh), and /dev has no vnd4 of its own.
mkdir -p /export/ffs1
dd if=/dev/zero of=/var/tmp/ffs1.img bs=1m count=128
newfs -O 1 -F -s 128m /var/tmp/ffs1.img | tail -1
[ -e /dev/vnd4d ] || (cd /dev && sh MAKEDEV vnd4)
vnconfig vnd4 /var/tmp/ffs1.img
fsck_ffs -fn /dev/rvnd4d >/var/tmp/nfsv4/fsck-control.txt 2>&1 || :
mount /dev/vnd4d /export/ffs1
chmod 1777 /export/ffs1
# ZFS: the pool on a file, an ACL set by the port's own tools at the top.
# Without the module or its tools the other exports are still served.
if [ -f "$D/modules/zfs.kmod" ] && [ -f /var/tmp/zu/installed ]; then
	modload zfs
	# The port installs its libraries in /lib, outside the default search.
	export LD_LIBRARY_PATH=/lib
fi
# The base system has a zpool of its own, which fails against this module
# ("sysctl vfs.zfs.version.ioctl failed") and stopped this script whenever
# the port could not be built, as on a cdn.netbsd.org outage.
if [ -f "$D/modules/zfs.kmod" ] && zpool version >/dev/null 2>&1; then
	dd if=/dev/zero of=/var/tmp/tank.img bs=1m count=512
	zpool create -f tank /var/tmp/tank.img
	zfs create -o aclmode=passthrough -o aclinherit=passthrough tank/x
	chmod 1777 /tank/x
	# The defaults: aclmode=discard, aclinherit=restricted.
	zfs create tank/d
	chmod 1777 /tank/d
	zfs create -o utf8only=on tank/u
	chmod 1777 /tank/u
	# The default aclinherit, as passthrough takes no notice of a mode.
	zfs create tank/r
	chmod 1777 /tank/r
	zfs list
fi
mount | grep /export/
# pynfs comes from a high port through the tunnel.
cat >/etc/exports <<EOF
/export/pynfs -maproot=root -noresvport
/export/sec -maproot=root -noresvport
/export/tmpfs -maproot=root -noresvport
/export/acl -maproot=root -noresvport
/export/ref -maproot=root -noresvport
/export/mig -maproot=root -noresvport
/export/ffds -maproot=root -noresvport
/export/mig2 -maproot=root -noresvport
/tank/u -maproot=root -noresvport
/tank/r -maproot=root -noresvport
/export/quota -maproot=root -noresvport
/export/ffs1 -maproot=root -noresvport
/tank/x -maproot=root -noresvport
/tank/d -maproot=root -noresvport
EOF
grep -q '^rpcbind=YES' /etc/rc.conf || echo rpcbind=YES >>/etc/rc.conf
/etc/rc.d/rpcbind onestart || :
# The tree's mountd, for what the tree adds to exports(5) (-extwho), built
# here against the release's headers with the export flags they lack
# taken from the tree's <sys/fstypes.h>.  The release's where it fails.
MOUNTD=/usr/sbin/mountd
if [ -f "$D/mountd/mountd.c" ]; then
	F=$(awk '$1 == "#define" && $2 ~ /^MNT_EXEXTWHO/ { printf " -D%s=%s", $2, $3 }' "$D/mountd/fstypes.h")
	echo "mountd of the tree, with$F"
	(cd "$D/mountd" && cc -O2 $F -o mountd mountd.c get_net.c -lutil) &&
	    MOUNTD=$D/mountd/mountd
fi
$MOUNTD
sleep 2

cd "$D"
cc -g -Wall -o nfsv4d nfsv4d.c
cc -g -Wall -o lockhold lockhold.c
cc -g -Wall -o nfs3tcp nfs3tcp.c
cc -g -Wall -o udp41 udp41.c
cc -g -Wall -o fib fib.c
./nfsv4d "$D/stable" </dev/null >nfsv4d.log 2>&1 &
echo $! >nfsv4d.pid
sleep 1
# What COPY_NOTIFY names as the source, RFC 7862 s15.3.3: this server.
sysctl -w vfs.nfsv4.copy_addr=127.0.0.1.8.1
sysctl -w 'vfs.nfsv4.referral=/export/ref/there srv1,srv2:/x/y;srv3:/z'
netstat -an -f inet | grep '\.2049 '
