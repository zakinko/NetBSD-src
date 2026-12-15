#!/bin/sh
# Build the running release's GENERIC kernel and mountd with the change.
set -e
export USETOOLS=no
diff=$(pwd)/$1
rel=$(uname -r)
m=$(uname -m)
for s in syssrc src; do
  ftp -V -o /var/tmp/$s.tgz https://cdn.netbsd.org/pub/NetBSD/NetBSD-$rel/source/sets/$s.tgz
  tar -C / -xzf /var/tmp/$s.tgz
done
cd /usr/src
patch -f -p1 -F0 -E -i "$diff" </dev/null
cp sys/sys/fstypes.h /usr/include/sys/fstypes.h
make -C usr.sbin/mountd MKMAN=no all install >/var/tmp/md.log 2>&1 || { tail -50 /var/tmp/md.log; exit 1; }
cd sys/arch/$m/conf && config GENERIC
cd ../compile/GENERIC && make -j$(sysctl -n hw.ncpu) depend >/var/tmp/bk.log 2>&1 && make -j$(sysctl -n hw.ncpu) >>/var/tmp/bk.log 2>&1 || { tail -60 /var/tmp/bk.log; exit 1; }
cp /netbsd /netbsd.orig
install -m 755 netbsd /netbsd
