#!/bin/sh
# Cross build a trunk kernel if the cache has none (kernel), or the
# modules under test (modules).  build.sh kernel|modules WORK OUT
#
# The workflow keeps the kernel under a key made of this file and a list
# of sources.  sys/kern/subr_acl_nfs4.c, sys/sys/acl.h, sys/sys/unistd.h
# and sys/conf/files are not in that list, and the kernel must have them
# as they are here (ACL_TYPE_NFS4X): when one of them changes, so must
# the line below.
# kernel sources of: 2026-12-08, 1
set -eu
WHAT=$1; W=$2; OUT=$3
T=$W/tools; O=$W/obj; J=$(nproc)
mkdir -p "$W" "$OUT/modules"
log() { "$@" >"$OUT/step.log" 2>&1 || { tail -60 "$OUT/step.log"; exit 1; }; }
if [ "$WHAT" = kernel ]; then
	[ -f "$W/netbsd" ] && exit 0
	# A KeyUpdate every 1000 records, for ci/rpctls/probe3.c to see.
	# No ONCRPC_DTLS_NOCID: DTLS associations need connection IDs, as
	# RFC 9289 s5.1.2 says, and dtlsclient checks that one without is
	# refused.
	printf 'include "arch/amd64/conf/GENERIC"\noptions NFSSERVER_ONCRPC\noptions ONCRPC_GSS_HEIMDAL_DES3\noptions ONCRPC_TLS_REKEY=1000\n' \
	    >sys/arch/amd64/conf/NFSV4T
	[ -x "$T/bin/nbmake-amd64" ] ||
	    log ./build.sh -U -m amd64 -j "$J" -O "$O" -T "$T" tools
	log ./build.sh -U -m amd64 -j "$J" -O "$O" -T "$T" -u kernel=NFSV4T
	cp "$O/sys/arch/amd64/compile/NFSV4T/netbsd" "$W/netbsd"
	exit 0
fi
cp "$W/netbsd" "$OUT/netbsd"
for d in sys/modules/xdr sys/modules/oncrpc sys/modules/nfsxattr sys/modules/nfsv4; do
	m=${d##*/}
	(cd "$d" && "$T/bin/nbmake-amd64" MKDEBUG=no obj &&
	    "$T/bin/nbmake-amd64" -j "$J" MKDEBUG=no dependall) \
	    >"$OUT/$m.log" 2>&1 || { tail -40 "$OUT/$m.log"; exit 1; }
	cp "$O/$d/$m.kmod" "$OUT/modules/"
done
ls -l "$OUT" "$OUT/modules"
