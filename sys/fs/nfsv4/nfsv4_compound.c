/*	$NetBSD$	*/

/*-
 * Copyright (c) 2026 Showta Ishizaki
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * The two procedures of NFS version 4, RFC 7530 s15 and RFC 8881 s16, and
 * the module.
 *
 * Arguments are decoded one operation at a time, as each is reached,
 * which RFC 7530 s15.2.4 allows and which means a COMPOUND can do work
 * and then turn out to be malformed: the operation at which that
 * happens gets NFS4ERR_BADXDR.
 *
 * A socket is given to the server through a sysctl.  That is for
 * development: the server does not yet share port 2049 with the nfsd of
 * versions 2 and 3, and is not meant to run beside it.
 */

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD$");

#include <sys/param.h>
#include <sys/acl.h>
#include <sys/atomic.h>
#include <sys/errno.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/hash.h>
#include <sys/kmem.h>
#include <sys/mbuf.h>
#include <sys/module.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>

#include <nfs/rpcv2.h>
#include <nfs/nfsproto.h>
#include <nfs/nfs.h>
#include <nfs/nfs_var.h>

#include <oncrpc/oncrpc_xdr.h>

#include <fs/nfsv4/nfsv4_var.h>
#include <fs/nfsv4/nfsv4_state.h>

/*
 * Not from the RFC.  NFSV4_NTHREADS is how many operations can sleep at
 * once.  NFSV4_RES_ROOM is what must be free in the reply to start
 * another operation, enough for the largest result of one, so that
 * running out is NFS4ERR_RESOURCE (RFC 7530 s15.2.4) and not a failure
 * in the middle of a result.
 */
#define	NFSV4_NTHREADS		8
#define	NFSV4_RES_LIMIT		(1024 * 1024)
#define	NFSV4_RES_ROOM		(256 * 1024)

/*
 * Not from the RFC: below this much room under ca_maxresponsesize no
 * operation is started, as the results of one that changes something
 * cannot then be refused.  More than any of those has for results.
 */
#define	NFSV4_REP_ROOM		256

/*
 * Not from the RFC: RFC 8881 s2.10.6.4 would rather OPEN and CREATE fail
 * than leave no room for the next operation, which is GETFH or the like:
 * its status, and the handle with its length.  s2.10.6.4 goes on to
 * NFS4ERR_UNSAFE_COMPOUND where that cannot be known; here it is, and the
 * GETFH need not come next: the client of Linux has ACCESS there.
 */
#define	NFSV4_REP_NEXT		(16 + NFS4_FHSIZE)
#define	NFSV4_ARGSUM_WORDS	64

/* flags of an operation */
#define	NFSV4_OPF_FH		0x01	/* needs the current filehandle */
#define	NFSV4_OPF_DRC		0x02	/* its reply is for the DRC */
#define	NFSV4_OPF_V40		0x04	/* RFC 8881 s17: not in version 4.1 */
#define	NFSV4_OPF_NOSEQ		0x08	/* RFC 8881 s18.46.3: can be first */
#define	NFSV4_OPF_DS		0x10	/* RFC 8881 s13.6: of a data server */

struct nfsv4_opdesc {
	nfsv4_op_t	od_func;	/* NULL for NFS4ERR_NOTSUPP */
	u_int		od_flags;
};

static const struct nfsv4_opdesc nfsv4_ops[NFSV4_OP_REMOVEXATTR + 1] = {
	/* Operations 0, 1 and 2 are not defined, RFC 7530 s15.2.4. */
	[NFSV4_OP_ACCESS]	= { nfsv4_op_access,	NFSV4_OPF_FH },
	[NFSV4_OP_CLOSE]	= { nfsv4_op_close,	NFSV4_OPF_FH },
	[NFSV4_OP_COMMIT]	= { nfsv4_op_commit,	NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_CREATE]	= { nfsv4_op_create,	NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_DELEGPURGE]	= { nfsv4_op_delegpurge, 0 },
	[NFSV4_OP_DELEGRETURN]	= { nfsv4_op_delegreturn, NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_GETATTR]	= { nfsv4_op_getattr,	NFSV4_OPF_FH },
	[NFSV4_OP_GETFH]	= { nfsv4_op_getfh,	NFSV4_OPF_FH },
	[NFSV4_OP_LINK]		= { nfsv4_op_link,	NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_LOCK]		= { nfsv4_op_lock,	NFSV4_OPF_FH },
	[NFSV4_OP_LOCKT]	= { nfsv4_op_lockt,	NFSV4_OPF_FH },
	[NFSV4_OP_LOCKU]	= { nfsv4_op_locku,	NFSV4_OPF_FH },
	[NFSV4_OP_LOOKUP]	= { nfsv4_op_lookup,	NFSV4_OPF_FH },
	[NFSV4_OP_LOOKUPP]	= { nfsv4_op_lookupp,	NFSV4_OPF_FH },
	[NFSV4_OP_NVERIFY]	= { nfsv4_op_nverify,	NFSV4_OPF_FH },
	[NFSV4_OP_OPEN]		= { nfsv4_op_open,	NFSV4_OPF_FH },
	[NFSV4_OP_OPENATTR]	= { nfsv4_op_openattr,	NFSV4_OPF_FH },
	[NFSV4_OP_OPEN_CONFIRM]	= { nfsv4_op_open_confirm,
				    NFSV4_OPF_FH | NFSV4_OPF_V40 },
	[NFSV4_OP_OPEN_DOWNGRADE] =
				  { nfsv4_op_open_downgrade, NFSV4_OPF_FH },
	[NFSV4_OP_PUTFH]	= { nfsv4_op_putfh,	NFSV4_OPF_DS },
	[NFSV4_OP_PUTPUBFH]	= { nfsv4_op_putpubfh,	0 },
	[NFSV4_OP_PUTROOTFH]	= { nfsv4_op_putrootfh,	0 },
	[NFSV4_OP_READ]		= { nfsv4_op_read,	NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_READDIR]	= { nfsv4_op_readdir,	NFSV4_OPF_FH },
	[NFSV4_OP_READLINK]	= { nfsv4_op_readlink,	NFSV4_OPF_FH },
	[NFSV4_OP_RELEASE_LOCKOWNER] =
				  { nfsv4_op_release_lockowner, NFSV4_OPF_V40 },
	[NFSV4_OP_REMOVE]	= { nfsv4_op_remove,	NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_RENAME]	= { nfsv4_op_rename,	NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_RENEW]	= { nfsv4_op_renew,	NFSV4_OPF_V40 },
	[NFSV4_OP_RESTOREFH]	= { nfsv4_op_restorefh,	0 },
	[NFSV4_OP_SAVEFH]	= { nfsv4_op_savefh,	NFSV4_OPF_FH },
	[NFSV4_OP_SECINFO]	= { nfsv4_op_secinfo,	NFSV4_OPF_FH },
	[NFSV4_OP_SETATTR]	= { nfsv4_op_setattr,	NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_SETCLIENTID]	= { nfsv4_op_setclientid,
				    NFSV4_OPF_DRC | NFSV4_OPF_V40 },
	[NFSV4_OP_SETCLIENTID_CONFIRM] =
				  { nfsv4_op_setclientid_confirm,
				    NFSV4_OPF_DRC | NFSV4_OPF_V40 },
	[NFSV4_OP_VERIFY]	= { nfsv4_op_verify,	NFSV4_OPF_FH },
	[NFSV4_OP_WRITE]	= { nfsv4_op_write,
				    NFSV4_OPF_FH | NFSV4_OPF_DRC | NFSV4_OPF_DS },
	[NFSV4_OP_BACKCHANNEL_CTL] =
				  { nfsv4_op_backchannel_ctl, NFSV4_OPF_DS },
	[NFSV4_OP_BIND_CONN_TO_SESSION] =
				  { nfsv4_op_bind_conn,
				    NFSV4_OPF_NOSEQ | NFSV4_OPF_DS },
	[NFSV4_OP_EXCHANGE_ID]	= { nfsv4_op_exchange_id,
				    NFSV4_OPF_NOSEQ | NFSV4_OPF_DS },
	[NFSV4_OP_CREATE_SESSION] =
				  { nfsv4_op_create_session,
				    NFSV4_OPF_NOSEQ | NFSV4_OPF_DS },
	[NFSV4_OP_DESTROY_SESSION] =
				  { nfsv4_op_destroy_session,
				    NFSV4_OPF_NOSEQ | NFSV4_OPF_DS },
	[NFSV4_OP_FREE_STATEID]	= { nfsv4_op_free_stateid, 0 },
	[NFSV4_OP_GETDEVICEINFO] = { nfsv4_op_getdeviceinfo, 0 },
	[NFSV4_OP_GETDEVICELIST] = { nfsv4_op_getdevicelist, NFSV4_OPF_FH },
	[NFSV4_OP_LAYOUTCOMMIT]	= { nfsv4_op_layoutcommit,
				    NFSV4_OPF_FH | NFSV4_OPF_DRC },
	[NFSV4_OP_LAYOUTGET]	= { nfsv4_op_layoutget,	NFSV4_OPF_FH },
	/* LAYOUTRETURN4_ALL has no use for one, s18.44.3. */
	[NFSV4_OP_LAYOUTRETURN]	= { nfsv4_op_layoutreturn, 0 },
	[NFSV4_OP_GET_DIR_DELEGATION] =
				  { nfsv4_op_get_dir_delegation, NFSV4_OPF_FH },
	[NFSV4_OP_SECINFO_NO_NAME] =
				  { nfsv4_op_secinfo_no_name,
				    NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_SEQUENCE]	= { nfsv4_op_sequence,
				    NFSV4_OPF_NOSEQ | NFSV4_OPF_DS },
	[NFSV4_OP_SET_SSV]	= { nfsv4_op_set_ssv,	NFSV4_OPF_DS },
	[NFSV4_OP_TEST_STATEID]	= { nfsv4_op_test_stateid, 0 },
	[NFSV4_OP_WANT_DELEGATION] = { nfsv4_op_want_delegation, NFSV4_OPF_FH },
	[NFSV4_OP_DESTROY_CLIENTID] =
				  { nfsv4_op_destroy_clientid,
				    NFSV4_OPF_NOSEQ | NFSV4_OPF_DS },
	[NFSV4_OP_RECLAIM_COMPLETE] = { nfsv4_op_reclaim_complete, 0 },
	/*
	 * LAYOUTERROR and LAYOUTSTATS are OPTIONAL with pNFS in RFC 7862
	 * s13 and are not here, so NFS4ERR_NOTSUPP.  GETDEVICELIST of
	 * version 4.2 is refused in nfsv4_op_getdevicelist(), s14.2.4.
	 */
	[NFSV4_OP_ALLOCATE]	= { nfsv4_op_allocate,	NFSV4_OPF_FH },
	[NFSV4_OP_COPY]		= { nfsv4_op_copy,	NFSV4_OPF_FH },
	[NFSV4_OP_COPY_NOTIFY]	= { nfsv4_op_copy_notify, NFSV4_OPF_FH },
	[NFSV4_OP_DEALLOCATE]	= { nfsv4_op_deallocate, NFSV4_OPF_FH },
	/*
	 * RFC 7862 s3.3.1: a data server of version 4.2 MAY take IO_ADVISE,
	 * READ_PLUS, SEEK and WRITE_SAME as it takes the I/O of RFC 8881
	 * s13.6; nfsv4_io_check() holds them to its layouts and stateids.
	 * The layout is of one stripe (nfsv4_layout.c), so s15.10.4.1's
	 * range of another data server does not arise, and it leaves
	 * NFL42_UFLG_IO_ADVISE_THRU_MDS off, as s15.5.6 allows.
	 */
	[NFSV4_OP_IO_ADVISE]	= { nfsv4_op_io_advise,
				    NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_OFFLOAD_CANCEL] = { nfsv4_op_offload_cancel, NFSV4_OPF_FH },
	[NFSV4_OP_OFFLOAD_STATUS] = { nfsv4_op_offload_status, NFSV4_OPF_FH },
	[NFSV4_OP_READ_PLUS]	= { nfsv4_op_read_plus,
				    NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_SEEK]		= { nfsv4_op_seek,	NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_WRITE_SAME]	= { nfsv4_op_write_same,
				    NFSV4_OPF_FH | NFSV4_OPF_DS },
	[NFSV4_OP_CLONE]	= { nfsv4_op_clone,	NFSV4_OPF_FH },
	[NFSV4_OP_GETXATTR]	= { nfsv4_op_getxattr,	NFSV4_OPF_FH },
	[NFSV4_OP_SETXATTR]	= { nfsv4_op_setxattr,	NFSV4_OPF_FH },
	[NFSV4_OP_LISTXATTRS]	= { nfsv4_op_listxattrs, NFSV4_OPF_FH },
	[NFSV4_OP_REMOVEXATTR]	= { nfsv4_op_removexattr, NFSV4_OPF_FH },
};

static struct oncrpc_svc *nfsv4_svc;
static int nfsv4_rdma_num = -1;
static struct sysctllog *nfsv4_sysctllog;

static bool
nfsv4_put32(XDR *x, uint32_t v)
{

	return xdr_u_int32_t(x, &v) != 0;
}

/* Overwrite the word at pos, leaving the stream where it was. */
static bool
nfsv4_patch32(XDR *x, u_int pos, uint32_t v)
{
	u_int end;

	end = XDR_GETPOS(x);
	return XDR_SETPOS(x, pos) && nfsv4_put32(x, v) && XDR_SETPOS(x, end);
}

/*
 * Copy the opaque of len bytes at pos in the arguments to the results,
 * with its length.  RFC 7530 s15.2.4 asks for the reply's tag to be the
 * request's, and the RFC puts no bound on it, so it stays in the
 * message rather than be held anywhere.
 */
static bool
nfsv4_copy_tag(XDR *ax, u_int pos, uint32_t len, XDR *rx)
{
	char buf[128];
	u_int end, n, left;

	if (!nfsv4_put32(rx, len))
		return false;
	end = XDR_GETPOS(ax);
	if (!XDR_SETPOS(ax, pos))
		return false;
	for (left = len; left > 0; left -= n) {
		n = MIN(left, sizeof(buf));
		if (!XDR_GETBYTES(ax, buf, n) || !XDR_PUTBYTES(rx, buf, n))
			return false;
	}
	return nfsv4_xdr_pad(rx, len) && XDR_SETPOS(ax, end);
}

/* RFC 8881 s8.2.3: (1, 0) in an argument means the current stateid. */
static uint32_t
stateid_current(struct nfsv4_compound *c, struct nfsv4_stateid *si, bool seqid)
{
	static const uint8_t zero[NFS4_OTHER_SIZE];

	if (si->si_seqid != 1 || memcmp(si->si_other, zero, sizeof(zero)) != 0)
		return NFS4_OK;
	if (memcmp(c->c_curst.si_other, zero, sizeof(zero)) == 0 ||
	    nfsv4_stateid_special(&c->c_curst))
		return NFS4ERR_BAD_STATEID;
	*si = c->c_curst;
	if (!seqid)
		si->si_seqid = 0;
	return NFS4_OK;
}

/* RFC 8881 s8.2.3: CLOSE and OPEN_DOWNGRADE keep the seqid of it. */
static uint32_t
stateid_args(struct nfsv4_compound *c, uint32_t op, union nfsv4_args *a)
{
	uint32_t st;

	switch (op) {
	case NFSV4_OP_CLOSE:
		return stateid_current(c, &a->close.stateid, true);
	case NFSV4_OP_OPEN_DOWNGRADE:
		return stateid_current(c, &a->open_downgrade.stateid, true);
	case NFSV4_OP_LOCK:
		return stateid_current(c, a->lock.newowner ?
		    &a->lock.open_stateid : &a->lock.lock_stateid, false);
	case NFSV4_OP_LOCKU:
		return stateid_current(c, &a->locku.stateid, false);
	case NFSV4_OP_READ:
		return stateid_current(c, &a->read.stateid, false);
	case NFSV4_OP_WRITE:
		return stateid_current(c, &a->write.stateid, false);
	case NFSV4_OP_SETATTR:
		return stateid_current(c, &a->setattr.stateid, false);
	/* s12.5.3: a layout stateid's seqid is never 0. */
	case NFSV4_OP_LAYOUTGET:
		return stateid_current(c, &a->layoutget.stateid, true);
	case NFSV4_OP_LAYOUTCOMMIT:
		return stateid_current(c, &a->layoutcommit.stateid, true);
	case NFSV4_OP_LAYOUTRETURN:
		if (a->layoutreturn.rtype != LAYOUT4_RET_REC_FILE)
			return NFS4_OK;
		return stateid_current(c, &a->layoutreturn.stateid, true);
	case NFSV4_OP_DELEGRETURN:
	case NFSV4_OP_FREE_STATEID:
	case NFSV4_OP_OFFLOAD_CANCEL:
	case NFSV4_OP_OFFLOAD_STATUS:
		return stateid_current(c, &a->stateid.stateid, false);
	case NFSV4_OP_READ_PLUS:
		return stateid_current(c, &a->read.stateid, false);
	case NFSV4_OP_SEEK:
		return stateid_current(c, &a->seek.stateid, false);
	case NFSV4_OP_ALLOCATE:
	case NFSV4_OP_DEALLOCATE:
		return stateid_current(c, &a->range.stateid, false);
	case NFSV4_OP_IO_ADVISE:
		return stateid_current(c, &a->io_advise.stateid, false);
	case NFSV4_OP_WRITE_SAME:
		return stateid_current(c, &a->write_same.stateid, false);
	case NFSV4_OP_COPY_NOTIFY:
		return stateid_current(c, &a->copy.src_stateid, false);
	case NFSV4_OP_COPY:
	case NFSV4_OP_CLONE:
		st = stateid_current(c, &a->copy.src_stateid, false);
		return st != NFS4_OK ? st :
		    stateid_current(c, &a->copy.dst_stateid, false);
	default:
		return NFS4_OK;
	}
}

/* What a retry with no reply kept answers, RFC 8881 s2.10.6.1.3. */
static uint32_t
retry_status(const struct nfsv4_opdesc *od)
{

	if (od->od_func == NULL || (od->od_flags & NFSV4_OPF_V40) != 0)
		return NFS4ERR_NOTSUPP;
	return NFS4ERR_RETRY_UNCACHED_REP;
}

/* The rules of RFC 8881 s18.46.3 on where an operation can be. */
static uint32_t
op_position(const struct nfsv4_compound *c, uint32_t op,
    const struct nfsv4_opdesc *od)
{

	if ((od->od_flags & NFSV4_OPF_V40) != 0)
		return NFS4ERR_NOTSUPP;
	/*
	 * s13.6: a client of the data server's own server owner
	 * (vfs.nfsv4.ds_owner) sends only its housekeeping and I/O.
	 */
	if (c->c_client != NULL && c->c_client->cl_ds &&
	    (od->od_flags & NFSV4_OPF_DS) == 0)
		return NFS4ERR_NOTSUPP;
	if (op == NFSV4_OP_SEQUENCE && c->c_opi != 0)
		return NFS4ERR_SEQUENCE_POS;
	if (c->c_opi == 0 && op != NFSV4_OP_SEQUENCE) {
		if ((od->od_flags & NFSV4_OPF_NOSEQ) == 0)
			return NFS4ERR_OP_NOT_IN_SESSION;
		if (c->c_numops > 1)
			return NFS4ERR_NOT_ONLY_OP;
	}
	return NFS4_OK;
}

/*
 * An OPEN follows a put filehandle operation: does it leave the answer
 * to that operation?  By name and of what exists it does, s2.6.3.1.1.3.
 * By handle it is "anything else", s2.6.3.1.1.7, and to create is under
 * the policy of the directory, which was the put's to apply, s18.29.4.
 */
static bool
wrongsec_open(struct nfsv4_compound *c, union nfsv4_args *a)
{
	struct nfsv4_cfh *cf = &c->c_cur;
	struct vnode *vp;

	if (!nfsv4_xdr_args(c->c_ax, NFSV4_OP_OPEN, c->c_minor, a))
		return false;			/* the OPEN will say */
	if (cf->cf_attr != 0 || cf->cf_vp == NULL ||
	    (a->open.claim != CLAIM_NULL &&
	    a->open.claim != CLAIM_DELEGATE_CUR &&
	    a->open.claim != CLAIM_DELEGATE_PREV))
		return true;
	if (a->open.opentype != OPEN4_CREATE || a->open.file.nm_len == 0)
		return false;
	if (nfsv4_lookup_vp(cf->cf_vp, a->open.file.nm_str, cf->cf_cred,
	    &vp) != 0)
		return true;
	vrele(vp);
	return false;
}

/*
 * RFC 8881 s2.6.3.1.1: does a put filehandle operation say
 * NFS4ERR_WRONGSEC, seeing what comes after it?  a is free to use, the
 * operation having ended, and the arguments are left where they were.
 */
static bool
wrongsec_next(struct nfsv4_compound *c, union nfsv4_args *a)
{
	XDR *ax = c->c_ax;
	uint32_t i, op;
	u_int pos;
	bool r = false;

	pos = XDR_GETPOS(ax);
	for (i = c->c_opi + 1; i < c->c_numops; i++) {
		if (!xdr_u_int32_t(ax, &op))
			break;
		switch (op) {
		case NFSV4_OP_SAVEFH:		/* s2.6.3.1.1.1 */
			continue;
		case NFSV4_OP_PUTFH:		/* s2.6.3.1.1.2 */
		case NFSV4_OP_PUTPUBFH:
		case NFSV4_OP_PUTROOTFH:
		case NFSV4_OP_RESTOREFH:
		case NFSV4_OP_LOOKUP:		/* s2.6.3.1.1.3 */
		case NFSV4_OP_LOOKUPP:		/* s2.6.3.1.1.4 */
		case NFSV4_OP_SECINFO:		/* s2.6.3.1.1.5 */
		case NFSV4_OP_SECINFO_NO_NAME:
			break;
		case NFSV4_OP_OPEN:
			r = wrongsec_open(c, a);
			break;
		default:			/* s2.6.3.1.1.7 */
			r = op >= NFSV4_OP_ACCESS &&
			    op < __arraycount(nfsv4_ops);
			break;
		}
		break;
	}
	(void)XDR_SETPOS(ax, pos);
	return r;
}

/*
 * Evaluate one operation.  Whatever goes wrong before it starts is its
 * status, in the order: is it an operation, does it decode, is it
 * implemented, is there a filehandle.
 */
static uint32_t
nfsv4_one_op(struct nfsv4_compound *c, uint32_t op, union nfsv4_args *a)
{
	const struct nfsv4_opdesc *od = &nfsv4_ops[op];
	uint32_t st;

	st = NFS4_OK;
	if (c->c_minor != 0) {
		if (c->c_uncached && c->c_opi == 1)
			st = retry_status(od);
		else
			st = op_position(c, op, od);
	}
	if (st != NFS4_OK)
		/* below */;
	else if (!nfsv4_xdr_args(c->c_ax, op, c->c_minor, a))
		st = NFS4ERR_BADXDR;
	else if (od->od_func == NULL)
		st = NFS4ERR_NOTSUPP;
	else if ((od->od_flags & NFSV4_OPF_FH) != 0 && !c->c_cur.cf_set)
		st = NFS4ERR_NOFILEHANDLE;
	else if (c->c_cur.cf_set && c->c_cur.cf_ref != NULL &&
	    !nfsv4_referral_allowed(op, a))
		st = NFS4ERR_MOVED;		/* s8.2 */
	else if (c->c_minor != 0 &&
	    (st = stateid_args(c, op, a)) != NFS4_OK)
		/* below */;
	else if (c->c_minor != 0 &&
	    (st = nfsv4_mach_check(c, c->c_client, op)) != NFS4_OK)
		/* below */;
	else {
		if ((od->od_flags & NFSV4_OPF_DRC) != 0)
			c->c_drc = true;
		if (c->c_cur.cf_set && c->c_cur.cf_attr != 0)
			st = nfsv4_xattr_op(c, op, a, od->od_func);
		else
			st = (*od->od_func)(c, a);
		if (st != NFS4_OK || !c->c_cur.cf_wrongsec)
			return st;
		switch (op) {
		case NFSV4_OP_PUTFH:
		case NFSV4_OP_PUTPUBFH:
		case NFSV4_OP_PUTROOTFH:
		case NFSV4_OP_RESTOREFH:
			if (c->c_minor == 0 || wrongsec_next(c, a))
				return NFS4ERR_WRONGSEC;
			break;
		default:
			break;
		}
		return NFS4_OK;
	}

	/* SETATTR4res has its bitmap whatever the status, s16.32.3. */
	if (op == NFSV4_OP_SETATTR && !nfsv4_attr_put_mask(c->c_rx, 0, 0))
		return NFS4ERR_RESOURCE;
	return st;
}

/*
 * RFC 8881 s16.2.3.1.2: what the current stateid does when an operation
 * has changed the filehandle.  Those returning a stateid have set it.
 */
static void
stateid_track(struct nfsv4_compound *c, uint32_t op)
{

	switch (op) {
	case NFSV4_OP_CREATE:
	case NFSV4_OP_LOOKUP:
	case NFSV4_OP_LOOKUPP:
	case NFSV4_OP_OPENATTR:
	case NFSV4_OP_PUTFH:
	case NFSV4_OP_PUTPUBFH:
	case NFSV4_OP_PUTROOTFH:
		memset(&c->c_curst, 0, sizeof(c->c_curst));
		break;
	case NFSV4_OP_SAVEFH:
		c->c_savest = c->c_curst;
		break;
	case NFSV4_OP_RESTOREFH:
		c->c_curst = c->c_savest;
		break;
	default:
		break;
	}
}

/* The error for a reply over its bounds, RFC 8881 s2.10.6.4, or NFS4_OK. */
static uint32_t
reply_toobig(const struct nfsv4_compound *c, u_int len)
{

	if (c->c_resmax == 0)
		return NFS4_OK;
	if (len > c->c_resmax)
		return NFS4ERR_REP_TOO_BIG;
	if (c->c_cachethis && len > c->c_cachemax)
		return NFS4ERR_REP_TOO_BIG_TO_CACHE;
	return NFS4_OK;
}

/*
 * A sum of what follows SEQUENCE, for RFC 8881 s18.46.3 to tell a retry
 * from another request on the slot.  How much of it, a choice as for the
 * DRC: the first words are where two requests differ.
 */
static uint32_t
compound_sum(XDR *ax)
{
	uint32_t words[NFSV4_ARGSUM_WORDS];
	u_int n, pos;

	pos = XDR_GETPOS(ax);
	for (n = 0; n < NFSV4_ARGSUM_WORDS; n++) {
		if (!xdr_u_int32_t(ax, &words[n]))
			break;
	}
	(void)XDR_SETPOS(ax, pos);
	return hash32_buf(words, n * sizeof(words[0]), HASH32_BUF_INIT);
}

/*
 * RFC 8881 s18.46: SEQUENCE is looked at before anything is written, as
 * a retry answers with nothing but the cached reply.  Afterwards the
 * operation itself only reports what was found here.  True if rx now has
 * the whole of the reply.
 */
static bool
compound_sequence(struct nfsv4_compound *c, union nfsv4_args *a, bool *ok)
{
	XDR *ax = c->c_ax;
	char *reply = NULL;
	uint32_t op;
	u_int pos, len = 0;

	*ok = true;
	pos = XDR_GETPOS(ax);
	if (c->c_numops > 0 && xdr_u_int32_t(ax, &op) &&
	    op == NFSV4_OP_SEQUENCE && nfsv4_xdr_args(ax, op, c->c_minor, a)) {
		c->c_argsum = compound_sum(ax);
		c->c_seqstatus = nfsv4_seq_begin(c, &a->sequence, &reply, &len);
		c->c_seqdone = true;
		if (reply != NULL) {
			*ok = XDR_PUTBYTES(c->c_rx, reply, len) != 0;
			kmem_free(reply, len);
			return true;
		}
	}
	*ok = XDR_SETPOS(ax, pos) != 0;
	return !*ok;
}

/* The minor version of a COMPOUND, leaving its arguments unread. */
static uint32_t
compound_minor(XDR *ax)
{
	uint32_t taglen, minor;
	u_int pos;

	minor = 0;
	pos = XDR_GETPOS(ax);
	if (!xdr_u_int32_t(ax, &taglen) || !nfsv4_xdr_skip(ax, taglen) ||
	    !xdr_u_int32_t(ax, &minor))
		minor = 0;
	(void)XDR_SETPOS(ax, pos);
	return minor;
}

static enum oncrpc_dispatch
nfsv4_compound(struct oncrpc_req *rq, bool *drc)
{
	struct nfsv4_compound c;
	union nfsv4_args *a;
	XDR *ax = rq->rq_args, *rx = rq->rq_res;
	uint32_t taglen, minor, numops, op, resop, status, i, n;
	uint32_t maxop;
	u_int tagpos, numpos, statpos;
	enum oncrpc_dispatch disp;
	bool ok, nominor;

	if (!xdr_u_int32_t(ax, &taglen))
		return ONCRPC_ERR_ARGS;
	tagpos = XDR_GETPOS(ax);
	if (!nfsv4_xdr_skip(ax, taglen) ||
	    !xdr_u_int32_t(ax, &minor) ||
	    !xdr_u_int32_t(ax, &numops))
		return ONCRPC_ERR_ARGS;

	memset(&c, 0, sizeof(c));
	c.c_rq = rq;
	c.c_ax = ax;
	c.c_rx = rx;
	c.c_minor = minor;
	c.c_numops = numops;
	a = kmem_alloc(sizeof(*a), KM_SLEEP);

	/*
	 * RFC 8881 s2.9.1: UDP by itself MUST NOT be used as an NFSv4.1
	 * transport.  Version 4.0 is still taken there.  A datagram
	 * socket is then a listener without the minor version, and
	 * s15.1.3.2 has that NFS4ERR_MINOR_VERS_MISMATCH with no results.
	 */
	nominor = minor > NFSV4_MINORMAX || (minor >= 1 &&
	    rq->rq_so != NULL && rq->rq_so->so_type == SOCK_DGRAM);

	if (minor >= 1 && !nominor && compound_sequence(&c, a, &ok)) {
		kmem_free(a, sizeof(*a));
		return ok ? ONCRPC_DONE : ONCRPC_ERR_SYSTEM;
	}

	/* COMPOUND4res: status, tag, then the count of resarray. */
	numpos = 0;
	if (!nfsv4_put32(rx, NFS4_OK) ||
	    !nfsv4_copy_tag(ax, tagpos, taglen, rx) ||
	    (numpos = XDR_GETPOS(rx), !nfsv4_put32(rx, 0))) {
		nfsv4_seq_end(&c, false);
		kmem_free(a, sizeof(*a));
		return ONCRPC_ERR_SYSTEM;
	}

	/* RFC 7530 s15.2.4: no results at all for a minor version. */
	if (nominor) {
		kmem_free(a, sizeof(*a));
		return nfsv4_patch32(rx, 0, NFS4ERR_MINOR_VERS_MISMATCH) ?
		    ONCRPC_DONE : ONCRPC_ERR_SYSTEM;
	}
	/* RFC 8178 s8.2: what a later minor version adds is illegal before. */
	maxop = minor == 0 ? NFSV4_OP_RELEASE_LOCKOWNER :
	    minor == 1 ? NFSV4_OP_RECLAIM_COMPLETE : NFSV4_OP_REMOVEXATTR;
	c.c_rbuf = kmem_alloc(NFSV4_REPLAY_MAX, KM_SLEEP);

	/* As versions 2 and 3: the exports hold still for the whole call. */
	netexport_rdlock();

	disp = ONCRPC_ERR_SYSTEM;
	status = NFS4_OK;
	n = 0;
	for (i = 0; i < numops && status == NFS4_OK; i++) {
		/*
		 * The stream ending early is a count that lied; the
		 * illegal result is the only one with no results of its
		 * own to fill in.
		 */
		if (!xdr_u_int32_t(ax, &op)) {
			op = NFSV4_OP_ILLEGAL;
			status = NFS4ERR_BADXDR;
		}

		/* RFC 7530 s15.2.4: outside the range, ILLEGAL is echoed. */
		resop = op;
		if (op < NFSV4_OP_ACCESS || op > maxop) {
			resop = NFSV4_OP_ILLEGAL;
			if (status == NFS4_OK)
				status = NFS4ERR_OP_ILLEGAL;
		}

		if (!nfsv4_put32(rx, resop))
			goto out;
		statpos = XDR_GETPOS(rx);
		if (!nfsv4_put32(rx, status))
			goto out;
		n++;

		if (status == NFS4_OK) {
			c.c_opi = i;
			if (statpos > NFSV4_RES_LIMIT - NFSV4_RES_ROOM)
				status = NFS4ERR_RESOURCE;
			else if (i > 0 && (status = reply_toobig(&c,
			    statpos + NFSV4_REP_ROOM + ((op == NFSV4_OP_OPEN ||
			    op == NFSV4_OP_CREATE) ? NFSV4_REP_NEXT : 0))) !=
			    NFS4_OK)
				/* not started */;
			else {
				status = nfsv4_one_op(&c, op, a);
				/*
				 * What is large only reads; the room above
				 * was for the rest, RFC 8881 s2.10.6.4.
				 */
				if (status == NFS4_OK && i > 0 &&
				    (status = reply_toobig(&c,
				    XDR_GETPOS(rx))) != NFS4_OK)
					oncrpc_xdrmbuf_truncate(rx, statpos + 4);
			}
			if (minor != 0 && status == NFS4_OK)
				stateid_track(&c, op);
			/* RFC 8881 s15.1.16.4; RESOURCE is not in 4.1. */
			if (minor != 0 && status == NFS4ERR_RESTOREFH)
				status = NFS4ERR_NOFILEHANDLE;
			if (minor != 0 && status == NFS4ERR_RESOURCE)
				status = NFS4ERR_REP_TOO_BIG;
			/*
			 * s15.1.16.3: not applicable; the I/O error it is.
			 * RFC 7862 s15.11.3 has SEEK past the end MUST
			 * return it, though.
			 */
			if (minor != 0 && status == NFS4ERR_NXIO &&
			    op != NFSV4_OP_SEEK)
				status = NFS4ERR_IO;
			if (status != NFS4_OK &&
			    !nfsv4_patch32(rx, statpos, status))
				goto out;
		}
	}

	/* RFC 7530 s15.2.4: the status of the last one evaluated. */
	if (nfsv4_patch32(rx, numpos, n) && nfsv4_patch32(rx, 0, status))
		disp = ONCRPC_DONE;
out:
	nfsv4_seq_end(&c, disp == ONCRPC_DONE);
	*drc = c.c_drc;
	nfsv4_cfh_clear(&c.c_cur);
	nfsv4_cfh_clear(&c.c_saved);
	nfsv4_cfh_clear(&c.c_scratch);
	netexport_rdunlock();
	if (c.c_setacl != NULL)
		acl_free(c.c_setacl);
	nfsv4_label_free(&c);
	kmem_free(c.c_rbuf, NFSV4_REPLAY_MAX);
	kmem_free(a, sizeof(*a));
	return disp;
}

static enum oncrpc_dispatch
nfsv4_dispatch(struct oncrpc_req *rq)
{
	struct nfsv4_drc d;
	enum oncrpc_dispatch disp;
	bool drc = false;

	switch (rq->rq_proc) {
	case NFSV4_PROC_NULL:
		return ONCRPC_DONE;
	case NFSV4_PROC_COMPOUND:
		/* RFC 8881 s2.10.6: the slots take the place of a cache. */
		if (compound_minor(rq->rq_args) != NFSV4_MINORVERSION)
			return nfsv4_compound(rq, &drc);
		if (nfsv4_drc_start(rq, &d))
			return nfsv4_drc_replay(rq, &d) ? ONCRPC_DONE :
			    ONCRPC_ERR_SYSTEM;
		disp = nfsv4_compound(rq, &drc);
		nfsv4_drc_end(&d, disp == ONCRPC_DONE && drc ? rq : NULL);
		return disp;
	default:
		return ONCRPC_ERR_PROC;
	}
}

/*
 * Write the path of the file of clients that can reclaim, once, before
 * giving the server any socket.  See nfsv4_stable.c.
 */
static int
nfsv4_sysctl_stable(SYSCTLFN_ARGS)
{
	struct sysctlnode node = *rnode;
	char path[MAXPATHLEN];
	int error;

	path[0] = '\0';
	node.sysctl_data = path;
	node.sysctl_size = sizeof(path);
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error != 0 || newp == NULL)
		return error;
	return nfsv4_stable_open(path);
}

/* What is written goes to fn, a line at a time being a write. */
static int
nfsv4_sysctl_line(SYSCTLFN_ARGS, int (*fn)(const char *))
{
	struct sysctlnode node = *rnode;
	char *buf;
	int error;

	buf = kmem_zalloc(MAXPATHLEN, KM_SLEEP);
	node.sysctl_data = buf;
	node.sysctl_size = MAXPATHLEN;
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error == 0 && newp != NULL)
		error = (*fn)(buf);
	kmem_free(buf, MAXPATHLEN);
	return error;
}

static int
nfsv4_sysctl_idmap(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_idmap_line);
}

static int
nfsv4_sysctl_domain(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_idmap_setdomain);
}

static int
nfsv4_sysctl_referral(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_referral_line);
}

static int
nfsv4_sysctl_arrived(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_arrived_line);
}

static int
nfsv4_sysctl_pnfs_ds(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_layout_setds);
}

static int
nfsv4_sysctl_ff_ds(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_layout_setff);
}

static int
nfsv4_sysctl_pnfs_blk(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_layout_setblk);
}

/* Writing anything fences every data file, RFC 8435 s2.2. */
static int
nfsv4_sysctl_ff_fence(SYSCTLFN_ARGS)
{
	struct sysctlnode node = *rnode;
	int error, v = 0;

	node.sysctl_data = &v;
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error != 0 || newp == NULL)
		return error;
	nfsv4_ff_fence_all();
	return 0;
}

/* One bit that no RFC gives eia_flags, or 0; see nfsv4_proto.h. */
static int
nfsv4_sysctl_exchid_extwho(SYSCTLFN_ARGS)
{
	struct sysctlnode node = *rnode;
	int error;
	u_int v = nfsv4_exchid_extwho;

	node.sysctl_data = &v;
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error != 0 || newp == NULL)
		return error;
	if ((v & (v - 1)) != 0 || (v & EXCHGID4_FLAGS_ASSIGNED) != 0)
		return EINVAL;
	nfsv4_exchid_extwho = v;
	return 0;
}

/* Of the numbers this server has no attribute for; see nfsv4_proto.h. */
static int
nfsv4_sysctl_acl_choice_attr(SYSCTLFN_ARGS)
{
	struct sysctlnode node = *rnode;
	int error, v = nfsv4_acl_choice_attr;

	node.sysctl_data = &v;
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error != 0 || newp == NULL)
		return error;
	if (v < FATTR4_TENTATIVE_MIN || v > FATTR4_TENTATIVE_MAX)
		return EINVAL;
	nfsv4_acl_choice_attr = v;
	return 0;
}

/* Writing anything recalls every layout, RFC 8881 s12.5.5. */
static int
nfsv4_sysctl_layout_recall(SYSCTLFN_ARGS)
{
	struct sysctlnode node = *rnode;
	int error, v = 0;

	node.sysctl_data = &v;
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error != 0 || newp == NULL)
		return error;
	nfsv4_layout_recall_all();
	return 0;
}

static int
nfsv4_sysctl_moved(SYSCTLFN_ARGS)
{

	return nfsv4_sysctl_line(SYSCTLFN_CALL(rnode), nfsv4_moved_line);
}

bool
nfsv4_conn_alive(uint64_t id)
{

	return oncrpc_svc_alive(nfsv4_svc, id);
}

int
nfsv4_conn_call(uint64_t id, const struct oncrpc_clnt_call *cc, int timeo)
{

	return oncrpc_svc_call(nfsv4_svc, id, cc, timeo);
}

static const struct oncrpc_program nfsv4_program = {
	.op_prog = NFSV4_PROGRAM,
	.op_vers_low = NFSV4_VERSION,
	.op_vers_high = NFSV4_VERSION,
	.op_nprocs = NFSV4_NPROCS,
	.op_dispatch = nfsv4_dispatch,
	.op_ulb = &nfsv4_ulb,
};

/*
 * Write a descriptor to vfs.nfsv4.addsock to have it served.  The peer's
 * address goes with it, as the exports are looked up by address.
 */
static int
nfsv4_sysctl_addsock(SYSCTLFN_ARGS)
{
	struct sysctlnode node = *rnode;
	struct sockaddr_big sb;
	struct mbuf *nam;
	file_t *fp;
	int error, fd;

	fd = -1;
	node.sysctl_data = &fd;
	error = sysctl_lookup(SYSCTLFN_CALL(&node));
	if (error != 0 || newp == NULL)
		return error;

	if ((fp = fd_getfile(fd)) == NULL)
		return EBADF;
	nam = NULL;
	if (fp->f_type == DTYPE_SOCKET &&
	    fp->f_socket->so_type == SOCK_STREAM) {
		error = do_sys_getpeername(fd, (struct sockaddr *)&sb);
		if (error != 0) {
			fd_putfile(fd);
			return error;
		}
		nam = m_get(M_WAIT, MT_SONAME);
		m_copyback(nam, 0, sb.sb_len, &sb);
	}
	error = rnode->sysctl_num == nfsv4_rdma_num ?
	    oncrpc_svc_addrdma(nfsv4_svc, fp, nam) :
	    oncrpc_svc_addsock(nfsv4_svc, fp, nam);
	fd_putfile(fd);
	return error;
}

/*
 * Errors made on purpose, in the manner of fault(4)'s NTH_ONESHOT: a
 * counter set to n fires on the nth call and is then 0, which is off.
 * Not fault_inject() itself: that is global to the kernel, and pool_get
 * calls it too, so the nth would not be ours.
 */
int nfsv4_fault_getattr = 0;
int nfsv4_fault_renew = 0;

/* An int for CTLTYPE_INT; counted as unsigned, so negative is off. */
bool
nfsv4_fault(volatile int *n)
{
	volatile u_int *u = (volatile u_int *)n;
	u_int v;

	do {
		v = *u;
		if (v == 0 || v > INT_MAX)
			return false;
	} while (atomic_cas_uint(u, v, v - 1) != v);
	return v == 1;
}

static void
nfsv4_sysctl_init(void)
{
	const struct sysctlnode *node = NULL, *rdma = NULL;

	sysctl_createv(&nfsv4_sysctllog, 0, NULL, &node,
	    CTLFLAG_PERMANENT, CTLTYPE_NODE, "nfsv4", SYSCTL_DESCR("NFS version 4 server"),
	    NULL, 0, NULL, 0, CTL_VFS, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "addsock", SYSCTL_DESCR("Serve this descriptor"),
	    nfsv4_sysctl_addsock, 0, NULL, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "idmap", SYSCTL_DESCR("Add a line to the owner table"),
	    nfsv4_sysctl_idmap, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "copy_addr", SYSCTL_DESCR("Universal address COPY_NOTIFY names"),
	    NULL, 0, nfsv4_copy_addr, NFSV4_NETADDR_MAX,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "domain", SYSCTL_DESCR("dns_domain of owners"),
	    nfsv4_sysctl_domain, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "referral", SYSCTL_DESCR("Add a referral"),
	    nfsv4_sysctl_referral, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "moved", SYSCTL_DESCR("Say a file system has migrated"),
	    nfsv4_sysctl_moved, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "delegations", SYSCTL_DESCR("0 none, 1 read, 2 read and write"),
	    NULL, 0, &nfsv4_deleg_mode, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "dirdeleg", SYSCTL_DESCR("Give directory delegations"),
	    NULL, 0, &nfsv4_dirdeleg, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "remove_past_deny", SYSCTL_DESCR("Version 4.0 removes names under DENY_WRITE"),
	    NULL, 0, &nfsv4_remove_past_deny, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "gdd_unavail_ok", SYSCTL_DESCR("Refuse GET_DIR_DELEGATION with GDD4_UNAVAIL"),
	    NULL, 0, &nfsv4_gdd_unavail_ok, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "numeric_owner_sys", SYSCTL_DESCR("Take numeric owners under AUTH_SYS"),
	    NULL, 0, &nfsv4_numeric_owner_sys, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "ds_owner", SYSCTL_DESCR("Give the data server a server owner of its own"),
	    NULL, 0, &nfsv4_ds_owner, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "layoutcommit_range", SYSCTL_DESCR("Check LAYOUTCOMMIT's offset and length, which errata 3065-3068 ignore"),
	    NULL, 0, &nfsv4_layoutcommit_range, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "getdevicelist_42", SYSCTL_DESCR("Answer GETDEVICELIST in version 4.2, as errata 9244 has it"),
	    NULL, 0, &nfsv4_getdevicelist_42, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "no_reclaim_complete_ok", SYSCTL_DESCR("Let a client that sent no RECLAIM_COMPLETE take locks after the grace period"),
	    NULL, 0, &nfsv4_no_reclaim_complete_ok, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "cb_vers4", SYSCTL_DESCR("Send callbacks of 4.1 as RPC version 4, the text of RFC 8881"),
	    NULL, 0, &nfsv4_cb_vers4, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "cb_vers1", SYSCTL_DESCR("Under cb_vers4, fall back to callback version 1"),
	    NULL, 0, &nfsv4_cb_vers1, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "cb_trace", SYSCTL_DESCR("Log GETATTR under write delegations"),
	    NULL, 0, &nfsv4_cb_trace, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "arrived", SYSCTL_DESCR("Honor an old server's handles of a file system migrated here"),
	    nfsv4_sysctl_arrived, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "pnfs_ds", SYSCTL_DESCR("netid and uaddr of the pNFS data server; empty for no pNFS"),
	    nfsv4_sysctl_pnfs_ds, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READONLY, CTLTYPE_INT, "layouts_given", SYSCTL_DESCR("LAYOUTGETs answered with a layout"),
	    NULL, 0, &nfsv4_layouts_given, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "layout_max", SYSCTL_DESCR("Layouts held at once; 0 for no bound"),
	    NULL, 0, &nfsv4_layout_max, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "layout_recall", SYSCTL_DESCR("Recall every layout"),
	    nfsv4_sysctl_layout_recall, 0, NULL, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "ff_ds", SYSCTL_DESCR("netid, uaddr and directory of the flexible file layout's NFSv3 storage device; empty for none"),
	    nfsv4_sysctl_ff_ds, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "pnfs_blk", SYSCTL_DESCR("Path of the FFS file system of the block layout; empty for none"),
	    nfsv4_sysctl_pnfs_blk, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "blk_nohint", SYSCTL_DESCR("Give block layouts to a client that set no layout_hint"),
	    NULL, 0, &nfsv4_blk_nohint, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READONLY, CTLTYPE_INT, "blk_fences", SYSCTL_DESCR("Files of block layouts held fenced"),
	    NULL, 0, &nfsv4_blk_fences, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "ff_fence", SYSCTL_DESCR("Fence every flexible file layout data file"),
	    nfsv4_sysctl_ff_fence, 0, NULL, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READONLY, CTLTYPE_INT, "ff_fences", SYSCTL_DESCR("Data files given new synthetic ids"),
	    NULL, 0, &nfsv4_ff_fences, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "fault_getattr", SYSCTL_DESCR("Fail the nth GETATTR as if a value could not be had"),
	    NULL, 0, &nfsv4_fault_getattr, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "fault_cookie_bits", SYSCTL_DESCR("Bits of the name hash in READDIR cookies, for tests; 0 all"),
	    NULL, 0, &nfsv4_fault_cookie_bits, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "fault_renew", SYSCTL_DESCR("Fail the nth RENEW as if the lease could not be renewed"),
	    NULL, 0, &nfsv4_fault_renew, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "excl_inherit", SYSCTL_DESCR("Inherit ACEs on EXCLUSIVE4 create"),
	    NULL, 0, &nfsv4_excl_inherit, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "create_mode_mask", SYSCTL_DESCR("Mask inherited ACEs by a default mode on create"),
	    NULL, 0, &nfsv4_create_mode_mask, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "create_acl_asgiven", SYSCTL_DESCR("Set the ACL of a create where OWNER_RIGHTS@ is inherited, as RFC 8881 has it"),
	    NULL, 0, &nfsv4_create_acl_asgiven, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "exchid_extwho", SYSCTL_DESCR("EXCHANGE_ID flag of clients that know the extended who of ACEs, a placeholder; 0 for none"),
	    nfsv4_sysctl_exchid_extwho, 0, NULL, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "acl_choice", SYSCTL_DESCR("Serve the ACL_Choice attribute of a draft, and its errors"),
	    NULL, 0, &nfsv4_acl_choice, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "acl_choice_attr", SYSCTL_DESCR("Number of the ACL_Choice attribute, a placeholder; not to be changed while serving"),
	    nfsv4_sysctl_acl_choice_attr, 0, NULL, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "utf8only", SYSCTL_DESCR("Version 4.1 takes only UTF-8 names"),
	    NULL, 0, &nfsv4_utf8_only, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "read_plus_zero_data", SYSCTL_DESCR("READ_PLUS sends stored zeros as data"),
	    NULL, 0, &nfsv4_read_plus_zero_data, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "stable", SYSCTL_DESCR("File of clients that can reclaim"),
	    nfsv4_sysctl_stable, 0, NULL, MAXPATHLEN,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "impl_domain", SYSCTL_DESCR("nii_domain of nfs_impl_id4"),
	    NULL, 0, nfsv4_impl_domain, NFSV4_IMPL_MAX,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, NULL,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_STRING, "impl_name", SYSCTL_DESCR("nii_name of nfs_impl_id4"),
	    NULL, 0, nfsv4_impl_name, NFSV4_IMPL_MAX,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	/* RFC 8267 s6.3: the port is 20049, and who listens is the daemon. */
	sysctl_createv(&nfsv4_sysctllog, 0, NULL, &rdma,
	    CTLFLAG_PERMANENT | CTLFLAG_READWRITE, CTLTYPE_INT, "addrdma",
	    SYSCTL_DESCR("Serve this descriptor by iWARP, RFC 8166"),
	    nfsv4_sysctl_addsock, 0, NULL, 0,
	    CTL_VFS, node->sysctl_num, CTL_CREATE, CTL_EOL);
	if (rdma != NULL)
		nfsv4_rdma_num = rdma->sysctl_num;
}

MODULE(MODULE_CLASS_MISC, nfsv4, "oncrpc,nfsserver,nfsxattr");

static int
nfsv4_modcmd(modcmd_t cmd, void *arg)
{
	int error;

	switch (cmd) {
	case MODULE_CMD_INIT:
		nfsv4_state_init();
		nfsv4_drc_init();
		nfsv4_cb_init();
		nfsv4_stable_init();
		nfsv4_idmap_init();
		nfsv4_referral_init();
		error = oncrpc_svc_hold("nfs", NFSV4_NTHREADS, &nfsv4_svc);
		if (error != 0) {
			nfsv4_referral_fini();
			nfsv4_idmap_fini();
			nfsv4_stable_fini();
			nfsv4_deleg_fini();
			nfsv4_cb_fini();
			nfsv4_drc_fini();
			nfsv4_state_fini();
			return error;
		}
		error = oncrpc_svc_register(nfsv4_svc, &nfsv4_program);
		if (error != 0) {
			oncrpc_svc_rele(nfsv4_svc);
			nfsv4_referral_fini();
			nfsv4_idmap_fini();
			nfsv4_deleg_fini();
			nfsv4_stable_fini();
			nfsv4_cb_fini();
			nfsv4_drc_fini();
			nfsv4_state_fini();
			return error;
		}
		nfsv4_sysctl_init();
		return 0;
	case MODULE_CMD_FINI:
		nfsv4_offload_drain();
		nfsv4_cnr_drain();
		nfsv4_deleg_fini();
		sysctl_teardown(&nfsv4_sysctllog);
		oncrpc_svc_unregister(nfsv4_svc, &nfsv4_program);
		/* The server may go on, for versions 2 and 3. */
		oncrpc_svc_closesocks(nfsv4_svc, NULL);
		oncrpc_svc_rele(nfsv4_svc);
		nfsv4_cb_fini();
		nfsv4_drc_fini();
		nfsv4_state_fini();
		nfsv4_stable_fini();
		nfsv4_idmap_fini();
		nfsv4_referral_fini();
		return 0;
	default:
		return ENOTTY;
	}
}
