#	$NetBSD$

.include "../Makefile.inc"

KMOD=	nfsv4

.PATH:	${S}/fs/nfsv4

SRCS+=	nfsv4_acl.c nfsv4_attr.c nfsv4_compound.c nfsv4_fh.c nfsv4_lock.c nfsv4_ops.c
SRCS+=	nfsv4_cb.c nfsv4_change.c nfsv4_deleg.c nfsv4_drc.c nfsv4_idmap.c nfsv4_referral.c nfsv4_open.c nfsv4_session.c nfsv4_stable.c nfsv4_state.c nfsv4_ulb.c nfsv4_xattr.c nfsv4_xdr.c
SRCS+=	nfsv4_layout.c
SRCS+=	nfsv4_copy.c nfsv4_label.c nfsv4_v42.c nfsv4_xattrop.c

# Behaviour that departs from the RFCs on purpose, each also a sysctl so
# that both ways can be measured.  As with -DNFSSERVER in ../nfsserver,
# a module has no config file to take "options" from, so they are here;
# the defaults in the sources are the RFCs' when one is left out.
#
# NFSV4_GDD_UNAVAIL_OK: refuse GET_DIR_DELEGATION with GDD4_UNAVAIL, not
# RFC 8881 s18.39.3's NFS4ERR_DIRDELEG_UNAVAIL, which the client of Linux
# turns into EIO.  See nfsv4_deleg.c.
CPPFLAGS+=	-DNFSV4_GDD_UNAVAIL_OK
#
# NFSV4_REMOVE_PAST_DENY: under version 4.0, REMOVE and RENAME take away a
# name that an open denying writes is on, against RFC 7530 s16.26.5's
# SHOULD NOT, for pynfs's RM1r and RLOWN2.  See nfsv4_deleg.c.
CPPFLAGS+=	-DNFSV4_REMOVE_PAST_DENY
#
# NFSV4_NUMERIC_OWNER_SYS: under AUTH_SYS, take a numeric owner or group
# even when the id has a name@domain, against RFC 8881 s5.9's SHOULD.
# The credential under AUTH_SYS is that number already, and the client
# of Linux sends numbers by default.  Under RPCSEC_GSS the RFC's
# NFS4ERR_BADOWNER stands either way.  See nfsv4_attr.c.
CPPFLAGS+=	-DNFSV4_NUMERIC_OWNER_SYS
#
# Callbacks of version 4.1 are sent as RPC version 1, as the errata 2291
# of RFC 5661 corrects s18.36.3 and the other servers do, against the
# text of RFC 8881 s18.36.3, which says 4.  See nfsv4_cb.c.
#
# NFSV4_CB_VERS4: send 4 instead, the text of RFC 8881.  Not set:
# vfs.nfsv4.cb_vers4 turns it on.
#CPPFLAGS+=	-DNFSV4_CB_VERS4
#
# NFSV4_CB_VERS1: under NFSV4_CB_VERS4, when a client refuses version
# 4, use 1 from then on.  Without it that client has no callbacks.
CPPFLAGS+=	-DNFSV4_CB_VERS1
#
# NFSV4_EXCL_INHERIT: let the file system inherit ACEs, masked by mode 0,
# into a file made by OPEN with EXCLUSIVE4, against RFC 8881 s6.4.3's
# SHOULD NOT.  Not set: nothing is known to need it.  See nfsv4_acl.c.
#CPPFLAGS+=	-DNFSV4_EXCL_INHERIT
#
# NFSV4_DS_OWNER: give a connection to the file layout's data server
# (vfs.nfsv4.pnfs_ds) a so_major_id of its own, against RFC 8881
# s2.10.5's MUST of one per server, so that the client of Linux sends
# the I/O of layouts there rather than trunking it onto the metadata
# server's connection.  Not set: vfs.nfsv4.ds_owner turns it on.  See
# nfsv4_layout.c.
#CPPFLAGS+=	-DNFSV4_DS_OWNER
#
# NFSV4_BLK_NOHINT: give block layouts (RFC 5663) to a client that has
# set no layout_hint, taking its maximum I/O time to be 60 seconds,
# against RFC 5663 s2.3.8's SHOULD that it be refused them with
# NFS4ERR_LAYOUTUNAVAILABLE.  The client of Linux never sets the hint,
# so it has no block layouts without this.  Not set: vfs.nfsv4.blk_nohint
# turns it on, and 0 there, or this left out, is the RFC's way.  See
# nfsv4_layout.c.
#CPPFLAGS+=	-DNFSV4_BLK_NOHINT
#
# NFSV4_NO_RECLAIM_COMPLETE_OK: once the grace period is over, let a
# client of version 4.1 that has sent no RECLAIM_COMPLETE take locks,
# against RFC 8881 s18.51.3's NFS4ERR_GRACE.  The client of Linux sends
# none for the client ID it makes after its lease ran out, and could
# open nothing again.  Not set: vfs.nfsv4.no_reclaim_complete_ok turns
# it on.  See nfsv4_session.c.
#CPPFLAGS+=	-DNFSV4_NO_RECLAIM_COMPLETE_OK
#
# LAYOUTCOMMIT's loca_offset and loca_length are ignored, as the errata
# 3065-3068 of RFC 5661 have it, against the text of RFC 8881 s18.42.3.
# NFSV4_LAYOUTCOMMIT_RANGE: check them as that text does.  Not set:
# vfs.nfsv4.layoutcommit_range turns it on.  See nfsv4_layout.c.
#CPPFLAGS+=	-DNFSV4_LAYOUTCOMMIT_RANGE
#
# GETDEVICELIST is NFS4ERR_NOTSUPP in version 4.2, as RFC 7862 s14.2.4
# has it.  The errata 9244 of RFC 7862 makes it OPTIONAL again.
# NFSV4_GETDEVICELIST_42: answer it in 4.2 as in 4.1, the errata's way.
# Not set: vfs.nfsv4.getdevicelist_42 turns it on.  See nfsv4_layout.c.
#CPPFLAGS+=	-DNFSV4_GETDEVICELIST_42
#
# NFSV4_CREATE_MODE_MASK: for a create with neither mode nor ACL, let the
# file system mask the inherited ACEs by the server's default mode,
# against RFC 8881 s6.4.3's SHOULD that they be inherited unchanged.  Not
# set: nothing is known to need it.  See nfsv4_acl.c.
#CPPFLAGS+=	-DNFSV4_CREATE_MODE_MASK
#
# A CREATE or OPEN that gives an ACL in a directory that hands
# OWNER_RIGHTS@ down is refused, and the SETATTR after an EXCLUSIVE4
# create is let past the file's ACL for the mode only, against RFC 8881
# s6.4.3's SHOULD NOT of inheritance when an ACL is given and its SHOULD
# of letting that SETATTR succeed.  NFSV4_CREATE_ACL_ASGIVEN: set the ACL
# as that text has it.  Not set: vfs.nfsv4.create_acl_asgiven turns it
# on.  See nfsv4_acl.c.
#CPPFLAGS+=	-DNFSV4_CREATE_ACL_ASGIVEN
#
# NFSV4_XDACL: serve the xdacl attribute, which carries the ACEs that
# the acl and the dacl leave out, under a number that nothing has
# assigned (FATTR4_XDACL, vfs.nfsv4.xdacl_attr).  Not set, so that the
# number is not on the wire unasked: vfs.nfsv4.xdacl turns it on.  See
# nfsv4_acl.c and nfsv4_proto.h.
#CPPFLAGS+=	-DNFSV4_XDACL
#
# NFSV4_ACL_CHOICE: serve the ACL_Choice attribute of
# draft-ietf-nfsv4-acls-update-06 5.9, and the errors of its 5.3, under
# a number that nothing has assigned (FATTR4_ACL_CHOICE,
# vfs.nfsv4.acl_choice_attr).  Not set: vfs.nfsv4.acl_choice turns it on.
# See nfsv4_acl.c and nfsv4_proto.h.
#CPPFLAGS+=	-DNFSV4_ACL_CHOICE
#
# NFSV4_READ_PLUS_ZERO_DATA: READ_PLUS sends zeros that are stored as
# data, against RFC 7862 s15.10.3's SHOULD to send them as a hole, to
# save looking at every byte read.  Not set: vfs.nfsv4.read_plus_zero_data
# turns it on.  See nfsv4_v42.c.
#CPPFLAGS+=	-DNFSV4_READ_PLUS_ZERO_DATA

WARNS=	3

.include <bsd.kmodule.mk>
