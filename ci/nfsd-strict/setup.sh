#!/bin/sh
set -e
cc -O -Wall -o /var/tmp/probe "$(dirname "$0")/probe.c"
mkdir -p /export/e; chmod 1777 /export/e
groupadd -g 1100 g2; useradd -u 1001 -m u1; useradd -u 1002 -G g2 -m u2
printf '/export -alldirs -maproot=root\n' > /etc/exports
cat >> /etc/rc.conf <<EOX
rpcbind=YES
mountd=YES
nfs_server=YES
nfs_client=YES
EOX
/etc/rc.d/rpcbind start; /etc/rc.d/mountd start; /etc/rc.d/nfsd start
