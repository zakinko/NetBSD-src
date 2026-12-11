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
 * The acl attribute, RFC 7530 s6.2.1, and struct acl.  ALLOW and DENY are
 * what the file systems here keep; aclsupport says so.  An ACE that cannot
 * be stored is NFS4ERR_ATTRNOTSUPP, s6.2.1.2.  A who that cannot be turned
 * into something local is NFS4ERR_BADOWNER, s5.9 and s13.1.11.2, and that
 * includes the special identifiers other than the ones in acl_special[]:
 * draft-ietf-nfsv4-acls-update-06 8.4.3.2 counts on that error for the
 * ones a server does not know.
 *
 * A client that reads an ACL, drops the ACEs whose who it does not know
 * and writes the rest back removes them unasked.  The acl and the dacl
 * have been read by clients that know the special identifiers of RFC
 * 8881 s6.2.1.5 and no others, so the ACEs of any other are not sent in
 * those two, are NFS4ERR_BADOWNER when they come in them, and stay where
 * they were when one of the two is set: the file system does that for
 * ACL_TYPE_NFS4, see acl_nfs4_extwho in sys/kern/subr_acl_nfs4.c, which
 * also has the switch back to the RFC's reading.  A client that knows
 * them says so by EXCHGID4_FLAG_SUPP_EXT_WHO at EXCHANGE_ID (nfsv4_proto.h),
 * and for its client ID the two are ACL_TYPE_NFS4X, every ACE as given;
 * see nfsv4_extwho().
 */

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD$");

#include <sys/param.h>
#include <sys/acl.h>
#include <sys/kauth.h>
#include <sys/kmem.h>
#include <sys/mount.h>
#include <sys/systm.h>
#include <sys/unistd.h>
#include <sys/vnode.h>

#include <fs/nfsv4/nfsv4_var.h>
#include <fs/nfsv4/nfsv4_state.h>

/* s6.2.1.3 and <sys/acl.h>.  The two number the same rights differently. */
static const struct {
	uint32_t	am_ace4;
	acl_perm_t	am_perm;
} acl_masks[] = {
	{ ACE4_READ_DATA,		ACL_READ_DATA },
	{ ACE4_WRITE_DATA,		ACL_WRITE_DATA },
	{ ACE4_APPEND_DATA,		ACL_APPEND_DATA },
	{ ACE4_READ_NAMED_ATTRS,	ACL_READ_NAMED_ATTRS },
	{ ACE4_WRITE_NAMED_ATTRS,	ACL_WRITE_NAMED_ATTRS },
	{ ACE4_EXECUTE,			ACL_EXECUTE },
	{ ACE4_DELETE_CHILD,		ACL_DELETE_CHILD },
	{ ACE4_READ_ATTRIBUTES,		ACL_READ_ATTRIBUTES },
	{ ACE4_WRITE_ATTRIBUTES,	ACL_WRITE_ATTRIBUTES },
	{ ACE4_DELETE,			ACL_DELETE },
	{ ACE4_READ_ACL,		ACL_READ_ACL },
	{ ACE4_WRITE_ACL,		ACL_WRITE_ACL },
	{ ACE4_WRITE_OWNER,		ACL_WRITE_OWNER },
	{ ACE4_SYNCHRONIZE,		ACL_SYNCHRONIZE },
	/*
	 * draft-ietf-nfsv4-acls-update-06 8.3.1 (L4730-4732).  The file
	 * system stores them (ZFS: under the pool feature of OWNER_RIGHTS@)
	 * and uses them for extended attributes and the sacl.
	 * ACE4_WRITE_RETENTION and _HOLD are not here, so an ACE naming
	 * them is NFS4ERR_ATTRNOTSUPP, as one naming any unknown bit.
	 */
	{ ACE4_READ_EXT_ATTRS,		ACL_READ_EXT_ATTRS },
	{ ACE4_WRITE_EXT_ATTRS,		ACL_WRITE_EXT_ATTRS },
	{ ACE4_SACL_ACCESS,		ACL_SACL_ACCESS },
};

/* s6.2.1.4.  ACE4_IDENTIFIER_GROUP is in ae_tag, ACL_ENTRY_INHERITED is v4.1. */
static const struct {
	uint32_t	af_ace4;
	acl_flag_t	af_flag;
} acl_flags[] = {
	{ ACE4_FILE_INHERIT_ACE,	ACL_ENTRY_FILE_INHERIT },
	{ ACE4_DIRECTORY_INHERIT_ACE,	ACL_ENTRY_DIRECTORY_INHERIT },
	{ ACE4_NO_PROPAGATE_INHERIT_ACE, ACL_ENTRY_NO_PROPAGATE_INHERIT },
	{ ACE4_INHERIT_ONLY_ACE,	ACL_ENTRY_INHERIT_ONLY },
	{ ACE4_SUCCESSFUL_ACCESS_ACE_FLAG, ACL_ENTRY_SUCCESSFUL_ACCESS },
	{ ACE4_FAILED_ACCESS_ACE_FLAG,	ACL_ENTRY_FAILED_ACCESS },
};

/*
 * s6.2.1.5, and OWNER_RIGHTS@ of draft-ietf-nfsv4-acls-update-06 8.4.3.  A
 * file system that does not know that one refuses the ACL in
 * acl_nfs4_check().
 */
static const struct {
	const char	*as_who;
	acl_tag_t	as_tag;
} acl_special[] = {
	{ "OWNER@",	ACL_USER_OBJ },
	{ "GROUP@",	ACL_GROUP_OBJ },
	{ "EVERYONE@",	ACL_EVERYONE },
	{ "OWNER_RIGHTS@", ACL_OWNER_RIGHTS },
	/* 8.4.3 (L8018-8056); in inherit-only ACEs only. */
	{ "CREATOR_OWNER@", ACL_CREATOR_OWNER },
	{ "CREATOR_GROUP@", ACL_CREATOR_GROUP },
};

/*
 * The longest who that can mean anything: the special identifiers of
 * s6.2.1.5 and a number, s5.9.
 */

/* Is there an ACL to be had here?  A pseudo node has none. */
bool
nfsv4_acl_supported(struct vnode *vp)
{

	return vp != NULL && (vp->v_mount->mnt_flag & MNT_NFS4ACLS) != 0;
}

/*
 * The type for what the server itself reads and sets, which is every
 * ACE: ACL_TYPE_NFS4X where the file system has it, and elsewhere
 * ACL_TYPE_NFS4, which there is all there is.
 */
static acl_type_t
nfsv4_acl_type_all(struct vnode *vp)
{
	register_t v;
	int error;

	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_PATHCONF(vp, _PC_ACL_NFS4X, &v);
	VOP_UNLOCK(vp);
	return error == 0 && v > 0 ? ACL_TYPE_NFS4X : ACL_TYPE_NFS4;
}

/*
 * vfs.nfsv4.exchid_extwho, from the option NFSV4_EXCHID_EXTWHO: the bit
 * of EXCHGID4_FLAG_SUPP_EXT_WHO (nfsv4_proto.h), which no RFC assigns, or
 * 0 for none.  0 unless asked for: the bit is then not defined here, and
 * an EXCHANGE_ID with it is NFS4ERR_INVAL (RFC 8881 s18.35.3).  A client
 * ID made while it was set keeps what it said.
 */
#ifndef NFSV4_EXCHID_EXTWHO
#define	NFSV4_EXCHID_EXTWHO	0
#endif
CTASSERT((NFSV4_EXCHID_EXTWHO & EXCHGID4_FLAGS_ASSIGNED) == 0);
CTASSERT((NFSV4_EXCHID_EXTWHO & (NFSV4_EXCHID_EXTWHO - 1)) == 0);
uint32_t nfsv4_exchid_extwho = NFSV4_EXCHID_EXTWHO;

/*
 * Whether the acl and the dacl carry, for this request, the ACEs of the
 * special identifiers that RFC 8881 s6.2.1.5 does not list.  The export
 * says so first (-extwho=new or -extwho=old in exports(5), for the hosts
 * of that line), so that an administrator can tell a client apart that
 * says the wrong thing, or nothing; otherwise the client ID does, by
 * EXCHGID4_FLAG_SUPP_EXT_WHO.  4.0 has no EXCHANGE_ID, and is old.
 */
bool
nfsv4_extwho(const struct nfsv4_compound *c, int exflags)
{

	if ((exflags & MNT_EXEXTWHONEW) != 0)
		return true;
	if ((exflags & MNT_EXEXTWHOOLD) != 0)
		return false;
	return c->c_minor != 0 && c->c_client != NULL &&
	    (c->c_client->cl_extwho ||
	    (c->c_client->cl_caps & CC4_EXTWHO) == CC4_EXTWHO);
}

/*
 * The r, w and x bits of *modep from the ACL of vp, as
 * draft-ietf-nfsv4-acls-update-06 10.5 computes them, for a client that
 * said CC4_MODE_FROM_ACL.  Where vp has no NFSv4 ACL *modep stays.
 *
 * 10.5 counts "OWNER@, @GROUP, and EVERYONE@" for the owner's bits.  Read
 * as written, GROUP@ would give the owner the group's rights, the case
 * 10.5 is there to get right; OWNER@ and EVERYONE@ are counted.  ALLOW of
 * named users and groups is not (10.5 leaves it to the server).  What r,
 * w and x stand for is nfsv4_choice_put()'s needed.
 */
struct mode105 {
	uint32_t	m_allowed, m_denied;
};

static void
mode105_add(struct mode105 *m, uint32_t mask, bool allow)
{
	uint32_t ov;

	if (allow) {
		mask &= ~(m->m_denied & mask);
		m->m_allowed |= mask;
	} else {
		ov = m->m_allowed & mask;
		m->m_allowed &= ~ov;
		m->m_denied |= mask & ~ov;
	}
}

void
nfsv4_mode_from_acl(struct vnode *vp, mode_t *modep)
{
	/* positive and negative, by ACL tag, for owner, group, other */
	static const struct {
		acl_tag_t pos[2], neg[2];
	} set[3] = {
		{ { ACL_USER_OBJ, ACL_EVERYONE }, { 0, 0 } },
		{ { ACL_GROUP_OBJ, ACL_EVERYONE }, { ACL_USER_OBJ, 0 } },
		{ { ACL_EVERYONE, 0 }, { ACL_USER_OBJ, ACL_GROUP_OBJ } },
	};
	static const uint32_t need[3] = {
		ACL_READ_DATA, ACL_WRITE_DATA, ACL_EXECUTE,
	};
	struct acl *acl;
	struct mode105 m;
	const struct acl_entry *ae;
	mode_t mode;
	u_int s, i, k;
	int error;
	bool allow, pos;

	acl = acl_alloc(KM_SLEEP);
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETACL(vp, ACL_TYPE_NFS4, acl, NOCRED);
	VOP_UNLOCK(vp);
	if (error != 0) {
		acl_free(acl);
		return;
	}
	mode = *modep & ~(mode_t)0777;
	for (s = 0; s < 3; s++) {
		m.m_allowed = m.m_denied = 0;
		for (i = 0; i < acl->acl_cnt; i++) {
			ae = &acl->acl_entry[i];
			if ((ae->ae_flags & ACL_ENTRY_INHERIT_ONLY) != 0)
				continue;
			if (ae->ae_entry_type == ACL_ENTRY_TYPE_ALLOW)
				allow = true;
			else if (ae->ae_entry_type == ACL_ENTRY_TYPE_DENY)
				allow = false;
			else
				continue;
			if (ae->ae_tag == set[s].pos[0] ||
			    ae->ae_tag == set[s].pos[1])
				pos = true;
			else if (ae->ae_tag == set[s].neg[0] ||
			    ae->ae_tag == set[s].neg[1])
				pos = false;
			else
				continue;
			if (pos || !allow)
				mode105_add(&m, ae->ae_perm, allow);
		}
		for (k = 0; k < 3; k++)
			if ((m.m_allowed & ~m.m_denied & need[k]) == need[k])
				mode |= (0400 >> k) >> (3 * s);
	}
	acl_free(acl);
	*modep = mode;
}

/*
 * The type the acl and the dacl are read as for this request: every ACE
 * (nfsv4_acl_type_all()) where nfsv4_extwho(), and otherwise
 * ACL_TYPE_NFS4, which leaves those ACEs out.  vp is not locked.
 */
acl_type_t
nfsv4_acl_type(const struct nfsv4_compound *c, int exflags,
    struct vnode *vp)
{

	return nfsv4_extwho(c, exflags) ? nfsv4_acl_type_all(vp) :
	    ACL_TYPE_NFS4;
}

/*
 * vfs.nfsv4.acl_choice, from the option NFSV4_ACL_CHOICE (see the
 * module's Makefile), and vfs.nfsv4.acl_choice_attr: the ACL_Choice
 * attribute of draft-ietf-nfsv4-acls-update-06 5.9, which is a draft's,
 * and whose number nothing has assigned (see nfsv4_proto.h).  Off unless
 * asked for, and the number then means nothing here.  On, it is had of
 * 4.1 on (L3884) where there are ACLs, and with it the errors of 5.3
 * (L1648: not otherwise).
 */
#ifdef NFSV4_ACL_CHOICE
int nfsv4_acl_choice = 1;
#else
int nfsv4_acl_choice = 0;
#endif
int nfsv4_acl_choice_attr = FATTR4_ACL_CHOICE;

/* Its bit in the third word of a bitmap4, or none. */
uint32_t
nfsv4_choice_w2(void)
{
	int n = nfsv4_acl_choice_attr;

	if (nfsv4_acl_choice == 0 || n < FATTR4_TENTATIVE_MIN ||
	    n > FATTR4_TENTATIVE_MAX)
		return 0;
	return 1U << (n - 64);
}

bool
nfsv4_choice_supported(struct vnode *vp)
{

	return nfsv4_choice_w2() != 0 && nfsv4_acl_supported(vp);
}

/* What the file system says, by pathconf; dflt where it says nothing. */
static register_t
acl_pathconf(struct vnode *vp, int name, register_t dflt)
{
	register_t v;
	int error;

	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_PATHCONF(vp, name, &v);
	VOP_UNLOCK(vp);
	return error == 0 ? v : dflt;
}

/*
 * The ACEs that a set of the acl or the dacl is sure to be able to
 * store, 12.4's limit guarantee, which is also its routine limit here:
 * nothing past it is tried in the hope that it fits.
 */
static uint32_t
acl_limit(struct vnode *vp)
{
	register_t v;

	v = acl_pathconf(vp, _PC_ACL_NFS4_LIMIT, ACL_MAX_ENTRIES);
	return v > 0 && v <= ACL_MAX_ENTRIES ? (uint32_t)v : ACL_MAX_ENTRIES;
}

/* The mask bits taken (acl_masks[]), for a directory or not, 8.3.15. */
#define	CHOICE_VALID	(ACE4_READ_DATA | ACE4_WRITE_DATA | \
    ACE4_APPEND_DATA | ACE4_READ_NAMED_ATTRS | ACE4_WRITE_NAMED_ATTRS | \
    ACE4_EXECUTE | ACE4_READ_ATTRIBUTES | ACE4_WRITE_ATTRIBUTES | \
    ACE4_DELETE | ACE4_READ_ACL | ACE4_WRITE_ACL | ACE4_WRITE_OWNER | \
    ACE4_SYNCHRONIZE | ACE4_READ_EXT_ATTRS | ACE4_WRITE_EXT_ATTRS | \
    ACE4_SACL_ACCESS)

/*
 * fattr4_ACL_Choice, 5.9.1 (L2360-2371): aca_bits, aca_ditems indexed by
 * acc4dinums (5.9.3), aca_dpool that they point into.  acd_offset and
 * acd_length count bytes from the start of aca_dpool, which the draft
 * does not say; every item is a run of XDR words, so they are multiples
 * of 4.  An item that is not returned is {0, 0} (L2395-2396).
 *
 * aca_bits: the file system's own choices (_PC_ACL_NFS4_CHOICE: how a
 * mode change treats the ACL, deletion, inheritance and the special
 * identifiers it keeps), and this server's: ACC4BN_SEPFWX, as WRITE asks
 * for ACE4_APPEND_DATA past the end of the file (nfsv4_op_write()).
 * ACC4BN_AUTHWHO and ACC4BN_OTHWHO are clear (8.4.3: such a who is
 * NFS4ERR_BADOWNER here), and so are ACC4BN_MBCA and ACC4BN_RVINV: an ACE
 * that cannot be kept is refused, not changed.
 */
bool
nfsv4_choice_put(XDR *x, struct vnode *vp)
{
	uint32_t pool[22], items[ACC4IN_COUNT][2], bits, lim, fetch, n, i;
	uint32_t fsbits;

	memset(items, 0, sizeof(items));
	fsbits = (uint32_t)acl_pathconf(vp, _PC_ACL_NFS4_CHOICE, 0);
	bits = (fsbits & (1U << ACC4BN_SMJUST3 | 1U << ACC4BN_SMOLD |
	    1U << ACC4BN_SMFULL | 1U << ACC4BN_INHFULL | 1U << ACC4BN_SVTX |
	    1U << ACC4BN_SVTXOLD | 1U << ACC4BN_CRWHO |
	    1U << ACC4BN_ORIGHTSWHO)) | 1U << ACC4BN_SEPFWX;
	n = 0;
	/*
	 * ACC4IN_INFMB, ace4maskinfo of 8.3.15 (L6353-6363).  needed is
	 * what mode's r, w and x stand for (10.5); defall what is had
	 * without an ACE (8.3.18), which the file system says
	 * (_PC_ACL_NFS4_DEFALL): ZFS lets DELETE pass where deletion goes by
	 * 8.3.20 (L7379-7385: an object whose ACL does not name DELETE may
	 * be deleted, and the default is then to be reported).  Where it
	 * says nothing, as ffs, READ_ATTRIBUTES: VOP_GETATTR asks nothing,
	 * VOP_GETACL asks VREAD_ACL, a time set by the client asks
	 * VWRITE_ATTRIBUTES, and genfs_can_access_acl_nfs4() leaves
	 * SYNCHRONIZE to privilege.  draft06.py measures it.  defown, what
	 * the owner holds without one and OWNER_RIGHTS@ takes away (8.4.3),
	 * is READ_ACL and WRITE_ACL.  The other rights the file system lets
	 * the owner have that way (READ_ATTRIBUTES, WRITE_ATTRIBUTES,
	 * WRITE_OWNER) are not listed.
	 */
	items[ACC4IN_INFMB][0] = n * 4;
	pool[n++] = CHOICE_VALID | ACE4_DELETE_CHILD;		/* acmi_dir */
	pool[n++] = CHOICE_VALID | ACE4_DELETE_CHILD;
	pool[n++] = ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_EXECUTE;
	pool[n++] = CHOICE_VALID;				/* acmi_ofo */
	pool[n++] = CHOICE_VALID;
	pool[n++] = ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_EXECUTE;
	pool[n++] = (uint32_t)acl_pathconf(vp, _PC_ACL_NFS4_DEFALL,
	    ACE4_READ_ATTRIBUTES);
	pool[n++] = ACE4_READ_ACL | ACE4_WRITE_ACL;
	items[ACC4IN_INFMB][1] = n * 4 - items[ACC4IN_INFMB][0];
	/*
	 * ACC4IN_ODDMB is not returned: the ombr4word fields of 8.3.14
	 * (L6236-6242) disagree with each other.  ACC4IN_STOREUA neither:
	 * nothing is kept that is not enforced (12.2).
	 */
	/* ACC4IN_TSUPP, 8.1.2: a bit for each acetype4 taken. */
	items[ACC4IN_TSUPP][0] = n * 4;
	pool[n++] = 1U << ACE4_ACCESS_ALLOWED_ACE_TYPE |
	    1U << ACE4_ACCESS_DENIED_ACE_TYPE;
	items[ACC4IN_TSUPP][1] = 4;
	/* ACC4IN_WINSA, acc4_winsa of 12.3 (L9667-9673), as WRITE does. */
	items[ACC4IN_WINSA][0] = n * 4;
	pool[n++] = A4A_WINPOB;
	pool[n++] = A4PT_ATEND;
	items[ACC4IN_WINSA][1] = 8;
	/*
	 * ACC4IN_ASLIM, acc4_aslim of 12.4 (L9820-9834): ACEs to store, and
	 * to fetch in 32-bit words (L9860) the most a reply of the acl or
	 * the dacl can hold: a count, an aclflag4 and as many ACEs as
	 * struct acl has, each of four words and a who.  The sacl holds
	 * none.  No type has limits of its own.
	 */
	lim = acl_limit(vp);
	fetch = 2 + ACL_MAX_ENTRIES * (4 + (NFSV4_IDSTR_MAX + 3) / 4);
	items[ACC4IN_ASLIM][0] = n * 4;
	pool[n++] = lim;					/* a4as_acl */
	pool[n++] = lim;
	pool[n++] = fetch;
	pool[n++] = 0;						/* a4as_sacl */
	pool[n++] = 0;
	pool[n++] = 0;
	pool[n++] = lim;					/* a4as_dacl */
	pool[n++] = lim;
	pool[n++] = fetch;
	pool[n++] = 0;						/* a4as_types */
	items[ACC4IN_ASLIM][1] = n * 4 - items[ACC4IN_ASLIM][0];
	KASSERT(n <= __arraycount(pool));

	if (!xdr_u_int32_t(x, &(uint32_t){ 1 }) || !xdr_u_int32_t(x, &bits))
		return false;
	if (!xdr_u_int32_t(x, &(uint32_t){ ACC4IN_COUNT }))
		return false;
	for (i = 0; i < ACC4IN_COUNT; i++) {
		if (!xdr_u_int32_t(x, &items[i][0]) ||
		    !xdr_u_int32_t(x, &items[i][1]))
			return false;
	}
	if (!xdr_u_int32_t(x, &(uint32_t){ n * 4 }))
		return false;
	for (i = 0; i < n; i++) {
		if (!xdr_u_int32_t(x, &pool[i]))
			return false;
	}
	return true;
}

/*
 * The ACL of vp, to be given to acl_free(), or an NFS4ERR_.  type is
 * what nfsv4_acl_type() says for the acl and the dacl.
 */
uint32_t
nfsv4_acl_get(struct vnode *vp, acl_type_t type, kauth_cred_t cred,
    struct acl **aclp)
{
	struct acl *acl;
	int error;

	acl = acl_alloc(KM_SLEEP);
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETACL(vp, type, acl, cred);
	VOP_UNLOCK(vp);
	if (error != 0) {
		acl_free(acl);
		return nfsv4_errno(error);
	}
	*aclp = acl;
	return NFS4_OK;
}

static bool
acl_put_who(XDR *x, const struct acl_entry *ae)
{
	char buf[NFSV4_IDSTR_MAX];
	const char *who = NULL;
	uint32_t len;
	u_int i;

	for (i = 0; i < __arraycount(acl_special); i++) {
		if (ae->ae_tag == acl_special[i].as_tag)
			who = acl_special[i].as_who;
	}
	if (who == NULL) {
		len = nfsv4_idmap_out(ae->ae_tag == ACL_GROUP, ae->ae_id, buf);
		who = buf;
	} else
		len = strlen(who);
	return xdr_u_int32_t(x, &len) && xdr_opaque(x, __UNCONST(who), len);
}

/*
 * The nfsace4 array of an fattr4_acl, or of the dacl, which has only the
 * ALLOW and DENY ACEs and keeps ACE4_INHERITED_ACE; the acl has it
 * cleared (RFC 8881 s6.4.3.2).  False if it does not fit.
 */
static bool
acl_put_aces(XDR *x, const struct acl *acl, bool dacl)
{
	const struct acl_entry *ae;
	uint32_t cnt, type, flag, mask;
	u_int i, j;

	cnt = 0;
	for (i = 0; i < acl->acl_cnt; i++) {
		if (!dacl ||
		    acl->acl_entry[i].ae_entry_type == ACL_ENTRY_TYPE_ALLOW ||
		    acl->acl_entry[i].ae_entry_type == ACL_ENTRY_TYPE_DENY)
			cnt++;
	}
	if (!xdr_u_int32_t(x, &cnt))
		return false;
	for (i = 0; i < acl->acl_cnt; i++) {
		ae = &acl->acl_entry[i];
		if (dacl && ae->ae_entry_type != ACL_ENTRY_TYPE_ALLOW &&
		    ae->ae_entry_type != ACL_ENTRY_TYPE_DENY)
			continue;
		switch (ae->ae_entry_type) {
		case ACL_ENTRY_TYPE_ALLOW:
			type = ACE4_ACCESS_ALLOWED_ACE_TYPE;
			break;
		case ACL_ENTRY_TYPE_DENY:
			type = ACE4_ACCESS_DENIED_ACE_TYPE;
			break;
		case ACL_ENTRY_TYPE_AUDIT:
			type = ACE4_SYSTEM_AUDIT_ACE_TYPE;
			break;
		default:
			type = ACE4_SYSTEM_ALARM_ACE_TYPE;
			break;
		}
		/* s6.2.1.5: zero on the special identifiers. */
		flag = ae->ae_tag == ACL_GROUP ? ACE4_IDENTIFIER_GROUP : 0;
		for (j = 0; j < __arraycount(acl_flags); j++) {
			if ((ae->ae_flags & acl_flags[j].af_flag) != 0)
				flag |= acl_flags[j].af_ace4;
		}
		if (dacl && (ae->ae_flags & ACL_ENTRY_INHERITED) != 0)
			flag |= ACE4_INHERITED_ACE;
		mask = 0;
		for (j = 0; j < __arraycount(acl_masks); j++) {
			if ((ae->ae_perm & acl_masks[j].am_perm) != 0)
				mask |= acl_masks[j].am_ace4;
		}
		if (!xdr_u_int32_t(x, &type) || !xdr_u_int32_t(x, &flag) ||
		    !xdr_u_int32_t(x, &mask) || !acl_put_who(x, ae))
			return false;
	}
	return true;
}

/* An fattr4_acl.  False if it does not fit. */
bool
nfsv4_acl_put(XDR *x, const struct acl *acl)
{

	return acl_put_aces(x, acl, false);
}

/* An fattr4_dacl, nfsacl41 of RFC 8881 s6.4.3.2. */
bool
nfsv4_dacl_put(XDR *x, const struct acl *acl, uint32_t flags)
{

	return xdr_u_int32_t(x, &flags) && acl_put_aces(x, acl, true);
}

static uint32_t
acl_parse_who(XDR *x, struct acl_entry *ae, bool group, uint32_t flavor,
    bool ext)
{
	char buf[NFSV4_IDSTR_MAX];
	uint32_t len, id, st;
	u_int i;

	if (!xdr_u_int32_t(x, &len))
		return NFS4ERR_BADXDR;
	if (len == 0)
		return NFS4ERR_INVAL;
	if (len >= sizeof(buf)) {
		return nfsv4_xdr_skip(x, len) ? NFS4ERR_BADOWNER :
		    NFS4ERR_BADXDR;
	}
	if (!xdr_opaque(x, buf, len))
		return NFS4ERR_BADXDR;
	buf[len] = '\0';

	for (i = 0; i < __arraycount(acl_special); i++) {
		if (strcmp(buf, acl_special[i].as_who) == 0) {
			ae->ae_tag = acl_special[i].as_tag;
			ae->ae_id = ACL_UNDEFINED_ID;
			/*
			 * Not of RFC 8881 s6.2.1.5, in an attribute that
			 * has only those: as one this server does not
			 * know, below.
			 */
			if (!ext && acl_nfs4_is_extwho(ae))
				return NFS4ERR_BADOWNER;
			return NFS4_OK;
		}
	}
	/*
	 * A special identifier that is none of the above, s5.9.  That
	 * includes the seven of authentication in
	 * draft-ietf-nfsv4-acls-update-06 8.4.3 (INTERACTIVE@ to SERVICE@),
	 * which are OPTIONAL and neither kept nor evaluated here; ACL_Choice
	 * says so with ACC4BN_AUTHWHO clear.
	 */
	if (buf[len - 1] == '@')
		return NFS4ERR_BADOWNER;

	st = nfsv4_attr_strid(group, buf, len, flavor, &id);
	/*
	 * draft-ietf-nfsv4-acls-update-06 8.4.1 (L7733-7737): a user with
	 * ACE4_IDENTIFIER_GROUP is a group whose only member is that user,
	 * which matches as that user does, and is kept as one.
	 */
	if (st == NFS4ERR_BADOWNER && group &&
	    nfsv4_attr_strid(false, buf, len, flavor, &id) == NFS4_OK) {
		group = false;
		st = NFS4_OK;
	}
	if (st != NFS4_OK)
		return st;
	ae->ae_tag = group ? ACL_GROUP : ACL_USER;
	ae->ae_id = id;
	return NFS4_OK;
}

/*
 * The nfsace4 array of an fattr4_acl, or of a dacl, to *aclp, which the
 * compound frees if nothing else does.  ext for the special identifiers
 * that RFC 8881 s6.2.1.5 does not list.
 */
static uint32_t
acl_parse_aces(XDR *x, uint32_t flavor, struct acl **aclp, bool dacl,
    bool ext, bool choice)
{
	struct acl *acl;
	struct acl_entry *ae;
	uint32_t cnt, type, flag, mask, st;
	u_int i, j;

	if (!xdr_u_int32_t(x, &cnt))
		return NFS4ERR_BADXDR;
	/*
	 * s6.2.1.2; or, where ACL_Choice is returned, the error of
	 * draft-ietf-nfsv4-acls-update-06 5.3 (L1683-1688) for a count
	 * that could never be stored.
	 */
	if (cnt > ACL_MAX_ENTRIES)
		return choice ? NFS4ERR_ACLST_TOOBIG : NFS4ERR_ATTRNOTSUPP;

	acl = acl_alloc(KM_SLEEP);
	*aclp = acl;
	acl->acl_maxcnt = ACL_MAX_ENTRIES;
	acl->acl_cnt = cnt;
	for (i = 0; i < cnt; i++) {
		ae = &acl->acl_entry[i];
		if (!xdr_u_int32_t(x, &type) || !xdr_u_int32_t(x, &flag) ||
		    !xdr_u_int32_t(x, &mask))
			return NFS4ERR_BADXDR;
		switch (type) {
		case ACE4_ACCESS_ALLOWED_ACE_TYPE:
			ae->ae_entry_type = ACL_ENTRY_TYPE_ALLOW;
			break;
		case ACE4_ACCESS_DENIED_ACE_TYPE:
			ae->ae_entry_type = ACL_ENTRY_TYPE_DENY;
			break;
		default:
			return NFS4ERR_ATTRNOTSUPP;
		}
		st = acl_parse_who(x, ae,
		    (flag & ACE4_IDENTIFIER_GROUP) != 0, flavor, ext);
		if (st != NFS4_OK)
			return st;
		/* RFC 8881 s6.2.1.4.1: it would apply to nothing, ever. */
		if ((flag & ACE4_INHERIT_ONLY_ACE) != 0 && (flag &
		    (ACE4_FILE_INHERIT_ACE | ACE4_DIRECTORY_INHERIT_ACE)) == 0)
			return NFS4ERR_ATTRNOTSUPP;
		/* draft-ietf-nfsv4-acls-update-06 8.4.3 (L8018-8021, L8038) */
		if ((ae->ae_tag == ACL_CREATOR_OWNER ||
		    ae->ae_tag == ACL_CREATOR_GROUP) &&
		    (flag & ACE4_INHERIT_ONLY_ACE) == 0)
			return NFS4ERR_INVAL;
		flag &= ~ACE4_IDENTIFIER_GROUP;
		ae->ae_flags = 0;
		/*
		 * s6.4.3.2: in a dacl, not in the acl, where
		 * draft-ietf-nfsv4-acls-update-06 8.4.1 (L7777-7779) has
		 * servers clear it: it is dropped rather than refused.
		 */
		if ((flag & ACE4_INHERITED_ACE) != 0) {
			if (dacl)
				ae->ae_flags |= ACL_ENTRY_INHERITED;
			flag &= ~ACE4_INHERITED_ACE;
		}
		for (j = 0; j < __arraycount(acl_flags); j++) {
			if ((flag & acl_flags[j].af_ace4) != 0) {
				ae->ae_flags |= acl_flags[j].af_flag;
				flag &= ~acl_flags[j].af_ace4;
			}
		}
		ae->ae_perm = 0;
		for (j = 0; j < __arraycount(acl_masks); j++) {
			if ((mask & acl_masks[j].am_ace4) != 0) {
				ae->ae_perm |= acl_masks[j].am_perm;
				mask &= ~acl_masks[j].am_ace4;
			}
		}
		if (flag != 0 || mask != 0)
			return NFS4ERR_ATTRNOTSUPP;
	}
	return NFS4_OK;
}

uint32_t
nfsv4_acl_parse(XDR *x, uint32_t flavor, struct acl **aclp, bool ext,
    bool choice)
{

	return acl_parse_aces(x, flavor, aclp, false,
	    ext || acl_nfs4_extwho != 0, choice);
}

/*
 * An fattr4_dacl, RFC 8881 s6.2.2: ALLOW and DENY only, which is all
 * acl_parse_aces() takes; aclflag4 bits that s6.4.3.2 does not define
 * "must be cleared", so are NFS4ERR_INVAL.  ext as nfsv4_acl_parse().
 */
uint32_t
nfsv4_dacl_parse(XDR *x, uint32_t flavor, struct acl **aclp,
    uint32_t *flagsp, bool ext, bool choice)
{

	if (!xdr_u_int32_t(x, flagsp))
		return NFS4ERR_BADXDR;
	if ((*flagsp & ~ACL4_FLAGS) != 0)
		return NFS4ERR_INVAL;
	return acl_parse_aces(x, flavor, aclp, true,
	    ext || acl_nfs4_extwho != 0, choice);
}

/*
 * The sacl, RFC 8881 s6.2.3, of ALARM and AUDIT ACEs, neither of which a
 * file system here supports (aclsupport): it is always empty, and one
 * that is not is an ACE that cannot be stored, NFS4ERR_ATTRNOTSUPP
 * (s6.2.1.2, draft-ietf-nfsv4-acls-update-06 5.11).  Its aclflag4 is
 * taken and not kept.
 */
uint32_t
nfsv4_sacl_parse(XDR *x, bool choice)
{
	uint32_t flags, cnt;

	if (!xdr_u_int32_t(x, &flags) || !xdr_u_int32_t(x, &cnt))
		return NFS4ERR_BADXDR;
	if ((flags & ~ACL4_FLAGS) != 0)
		return NFS4ERR_INVAL;
	if (cnt > ACL_MAX_ENTRIES && choice)
		return NFS4ERR_ACLST_TOOBIG;
	return cnt == 0 ? NFS4_OK : NFS4ERR_ATTRNOTSUPP;
}

bool
nfsv4_sacl_put(XDR *x)
{
	uint32_t zero = 0;

	return xdr_u_int32_t(x, &zero) && xdr_u_int32_t(x, &zero);
}

/*
 * What the first ALLOW or DENY ACE of acl that applies to cred and names
 * perm says, s6.2.1: 1 allowed, 0 denied, -1 no such ACE.  Whether one
 * of OWNER_RIGHTS@ applies goes to *orp.  An inherit-only ACE decides
 * nothing.
 */
static int
acl_decide(const struct acl *acl, const struct vattr *va, kauth_cred_t cred,
    acl_perm_t perm, bool *orp)
{
	const struct acl_entry *ae;
	uid_t uid = kauth_cred_geteuid(cred);
	int ismember;
	bool match;
	u_int i;

	for (i = 0; i < acl->acl_cnt; i++) {
		ae = &acl->acl_entry[i];
		if ((ae->ae_flags & ACL_ENTRY_INHERIT_ONLY) != 0 ||
		    (ae->ae_entry_type != ACL_ENTRY_TYPE_ALLOW &&
		    ae->ae_entry_type != ACL_ENTRY_TYPE_DENY))
			continue;
		ismember = 0;
		switch (ae->ae_tag) {
		case ACL_USER_OBJ:
		case ACL_OWNER_RIGHTS:
			match = uid == va->va_uid;
			break;
		case ACL_USER:
			match = uid == ae->ae_id;
			break;
		case ACL_GROUP_OBJ:
			match = kauth_cred_ismember_gid(cred, va->va_gid,
			    &ismember) == 0 && ismember;
			break;
		case ACL_GROUP:
			match = kauth_cred_ismember_gid(cred, ae->ae_id,
			    &ismember) == 0 && ismember;
			break;
		case ACL_EVERYONE:
			match = true;
			break;
		default:
			match = false;
			break;
		}
		if (match && ae->ae_tag == ACL_OWNER_RIGHTS && orp != NULL)
			*orp = true;
		if (match && (ae->ae_perm & perm) != 0)
			return ae->ae_entry_type == ACL_ENTRY_TYPE_ALLOW;
	}
	return -1;
}

/*
 * May cred read (or, write, set) the sacl of vp?  By ACE4_SACL_ACCESS
 * (draft-ietf-nfsv4-acls-update-06 8.3.1, L5701) where an ACE that
 * applies to cred names it; where none does, as before that bit: anyone
 * may read the (empty) sacl, and setting it takes what setting an ACL
 * takes, WRITE_ACL, which the owner has without an ACE unless
 * OWNER_RIGHTS@ takes it away (8.4.3).  This server evaluates the bits
 * itself: VOP_ACCESS takes no mode for them.
 */
uint32_t
nfsv4_sacl_access(struct vnode *vp, kauth_cred_t cred, bool write)
{
	struct acl *acl;
	struct vattr va;
	bool orights = false;
	int d, error;

	if (kauth_cred_geteuid(cred) == 0)
		return NFS4_OK;
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, lwp0.l_cred);
	VOP_UNLOCK(vp);
	if (error != 0)
		return nfsv4_errno(error);
	if (nfsv4_acl_get(vp, nfsv4_acl_type_all(vp), lwp0.l_cred,
	    &acl) != NFS4_OK)
		return write ? NFS4ERR_ACCESS : NFS4_OK;
	d = acl_decide(acl, &va, cred, ACL_SACL_ACCESS, NULL);
	if (d < 0 && write) {
		d = acl_decide(acl, &va, cred, ACL_WRITE_ACL, NULL);
		/* A perm of none goes through all, for OWNER_RIGHTS@. */
		(void)acl_decide(acl, &va, cred, 0, &orights);
		if (d < 0)
			d = kauth_cred_geteuid(cred) == va.va_uid && !orights;
	}
	acl_free(acl);
	return d != 0 ? NFS4_OK : NFS4ERR_ACCESS;
}

/*
 * The dacl, RFC 8881 s6.2.2: its ACEs are the ACL's, and its aclflag4 is
 * kept in the extended attributes as archive is, so it is had only where
 * both are.  No sacl (s6.2.3): no AUDIT or ALARM ACE is supported (see
 * aclsupport), and s6.4.3.2 lets a server have the one without the other.
 */
#define	DACL_FLAGS	"nfsv4.daclflags"

bool
nfsv4_dacl_supported(struct vnode *vp)
{

	return nfsv4_acl_supported(vp) && nfsv4_xstore_ok(vp);
}

uint32_t
nfsv4_dacl_flags(struct vnode *vp)
{

	return nfsv4_xstore_u32(vp, DACL_FLAGS) & ACL4_FLAGS;
}

/*
 * s6.4.3.2, for vp made in dvp with no ACL given: ACL4_PROTECTED clear,
 * ACL4_AUTO_INHERIT as the parent's, and ACL4_DEFAULTED where the ACL
 * was the server's choice (nothing to inherit, or EXCLUSIVE4's).  Case 4
 * of s6.4.3, and by nfsv4_acl_create() a file made with a mode but no
 * ACL, whose ACL is what was inherited under that mode, not a default.
 */
static void
dacl_created(struct vnode *dvp, struct vnode *vp, bool defaulted)
{
	uint32_t f;

	if (!nfsv4_dacl_supported(dvp) || !nfsv4_dacl_supported(vp))
		return;
	f = (nfsv4_dacl_flags(dvp) & ACL4_AUTO_INHERIT) |
	    (defaulted ? ACL4_DEFAULTED : 0);
	if (f != 0)
		(void)nfsv4_xstore_set_u32(vp, DACL_FLAGS, f);
}

/*
 * After an ACL is set: a dacl's flags as given; for the acl attribute,
 * ACL4_PROTECTED, which s6.4.3.2 SHOULD, as such a client "may not
 * understand automatic inheritance".
 */
static void
dacl_after_set(struct nfsv4_compound *c, struct vnode *vp)
{
	uint32_t f;

	if (!nfsv4_dacl_supported(vp))
		return;
	f = c->c_xs.xs_dacl ? c->c_xs.xs_daclflags :
	    nfsv4_dacl_flags(vp) | ACL4_PROTECTED;
	(void)nfsv4_xstore_set_u32(vp, DACL_FLAGS, f);
}

/*
 * vfs.nfsv4.excl_inherit, from the option NFSV4_EXCL_INHERIT (see the
 * module's Makefile).  Off, an OPEN with EXCLUSIVE4, which carries no
 * attributes, makes a file that inherits nothing and that denies all
 * access, as RFC 8881 s6.4.3 SHOULD, case 4: the trivial ACL of mode 0,
 * which still lets the owner SETATTR the attributes meant.  On, it is
 * deliberately left to the file system, which inherits the parent's ACEs
 * with their rights masked by mode 0, as for a local open(2) with that
 * mode.  The file system's way is kept as the option for whoever wants
 * NFS and local creation to agree; nothing is known to need it.
 */
#ifdef NFSV4_EXCL_INHERIT
int nfsv4_excl_inherit = 1;
#else
int nfsv4_excl_inherit = 0;
#endif

/*
 * vfs.nfsv4.create_mode_mask, from the option NFSV4_CREATE_MODE_MASK (see
 * the module's Makefile).  Off, a file or directory made with neither mode
 * nor ACL in the call, other than by EXCLUSIVE4, gets the parent's
 * inheritable ACEs as they are, s6.4.3, case 4: "inheritance SHOULD take
 * place, and no modifications to the ACL will happen".  On, it is
 * deliberately left to the file system, which is given the server's
 * default mode (0644, 0755 for a directory) and masks the inherited rights
 * by its group bits and takes WRITE_ACL, WRITE_OWNER and the attribute
 * writes away, as for a local creat(2).  Where the parent has nothing
 * inheritable the RFC leaves the result to the implementation, and the
 * default mode stands either way.
 */
#ifdef NFSV4_CREATE_MODE_MASK
int nfsv4_create_mode_mask = 1;
#else
int nfsv4_create_mode_mask = 0;
#endif

/*
 * s6.4.3, case 4, for vp just made in dvp with neither mode nor ACL given;
 * excl for EXCLUSIVE4.  Whatever the file system inherited is replaced,
 * and by the server's own credentials: the ACL is the one the RFC has the
 * server give the file, not one its creator asks for, and what the file
 * system inherited may not let the creator write an ACL at all, as when
 * it has OWNER_RIGHTS@ (draft-ietf-nfsv4-acls-update-06 8.4.3).
 */
uint32_t
nfsv4_acl_noattr(struct vnode *dvp, struct vnode *vp, bool excl,
    kauth_cred_t cred)
{
	struct acl *pacl, *acl;
	struct acl_entry *ae;
	struct vattr va;
	bool isdir = vp->v_type == VDIR;
	acl_flag_t flags;
	acl_type_t type;
	uint32_t st;
	u_int i;
	int error;

	if (excl ? nfsv4_excl_inherit : nfsv4_create_mode_mask)
		return NFS4_OK;
	if (!nfsv4_acl_supported(dvp) || !nfsv4_acl_supported(vp))
		return NFS4_OK;
	acl = acl_alloc(KM_SLEEP);
	acl->acl_maxcnt = ACL_MAX_ENTRIES;
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, cred);
	VOP_UNLOCK(vp);
	if (error != 0) {
		acl_free(acl);
		return nfsv4_errno(error);
	}
	if (excl) {
		acl_nfs4_sync_acl_from_mode(acl, 0, va.va_uid);
	} else {
		/* All of it, as all of it is to be inherited. */
		st = nfsv4_acl_get(dvp, nfsv4_acl_type_all(dvp), cred, &pacl);
		if (st != NFS4_OK) {
			acl_free(acl);
			return st;
		}
		/*
		 * RFC 8881 s6.2.1.4.1.  FILE_INHERIT reaches files in
		 * subdirectories too, so a new directory carries it as
		 * INHERIT_ONLY unless NO_PROPAGATE stops it there; the
		 * flags are the same as subr_acl_nfs4.c gives them.
		 */
		for (i = 0; i < pacl->acl_cnt; i++) {
			ae = &pacl->acl_entry[i];
			flags = ae->ae_flags;
			if (isdir ? (flags & ACL_ENTRY_DIRECTORY_INHERIT) == 0 &&
			    ((flags & ACL_ENTRY_FILE_INHERIT) == 0 ||
			    (flags & ACL_ENTRY_NO_PROPAGATE_INHERIT) != 0) :
			    (flags & ACL_ENTRY_FILE_INHERIT) == 0)
				continue;
			/*
			 * CREATOR_OWNER@ and CREATOR_GROUP@,
			 * draft-ietf-nfsv4-acls-update-06 8.4.1 (L7621) and
			 * 8.4.3 (L8026-8036): an ACE for the creator and its
			 * group where it applies, with no inheritance of its
			 * own, and the original as well where it is handed
			 * on, below.  As the file system does it.
			 */
			if (ae->ae_tag == ACL_CREATOR_OWNER ||
			    ae->ae_tag == ACL_CREATOR_GROUP) {
				if (acl->acl_cnt >= ACL_MAX_ENTRIES)
					break;
				if (!isdir ||
				    (flags & ACL_ENTRY_DIRECTORY_INHERIT) != 0) {
					struct acl_entry *ne;

					ne = &acl->acl_entry[acl->acl_cnt++];
					*ne = *ae;
					if (ae->ae_tag == ACL_CREATOR_OWNER) {
						ne->ae_tag = ACL_USER;
						ne->ae_id = va.va_uid;
					} else {
						ne->ae_tag = ACL_GROUP;
						ne->ae_id = va.va_gid;
					}
					ne->ae_flags = (flags &
					    (ACL_ENTRY_SUCCESSFUL_ACCESS |
					    ACL_ENTRY_FAILED_ACCESS)) |
					    ACL_ENTRY_INHERITED;
				}
				if (!isdir ||
				    (flags & ACL_ENTRY_NO_PROPAGATE_INHERIT) != 0)
					continue;
				if (acl->acl_cnt >= ACL_MAX_ENTRIES)
					break;
				acl->acl_entry[acl->acl_cnt] = *ae;
				acl->acl_entry[acl->acl_cnt++].ae_flags |=
				    ACL_ENTRY_INHERITED;
				continue;
			}
			if (acl->acl_cnt >= ACL_MAX_ENTRIES)
				break;
			acl->acl_entry[acl->acl_cnt] = *ae;
			ae = &acl->acl_entry[acl->acl_cnt++];
			ae->ae_flags &= ~ACL_ENTRY_INHERIT_ONLY;
			ae->ae_flags |= ACL_ENTRY_INHERITED;
			if (!isdir || (flags & ACL_ENTRY_NO_PROPAGATE_INHERIT) != 0)
				ae->ae_flags &= ~(ACL_ENTRY_FILE_INHERIT |
				    ACL_ENTRY_DIRECTORY_INHERIT |
				    ACL_ENTRY_NO_PROPAGATE_INHERIT);
			else if ((flags & ACL_ENTRY_DIRECTORY_INHERIT) == 0)
				ae->ae_flags |= ACL_ENTRY_INHERIT_ONLY;
		}
		acl_free(pacl);
		/* Nothing inheritable: the implementation's choice. */
		if (acl->acl_cnt == 0) {
			acl_free(acl);
			dacl_created(dvp, vp, true);
			return NFS4_OK;
		}
	}
	/*
	 * And as given: nothing the file system inherited is to stay.  The
	 * type is asked first: nfsv4_acl_type_all() locks vp itself.
	 */
	type = nfsv4_acl_type_all(vp);
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	error = VOP_SETACL(vp, type, acl, lwp0.l_cred);
	VOP_UNLOCK(vp);
	acl_free(acl);
	if (error == 0)
		dacl_created(dvp, vp, excl);
	return nfsv4_errno(error);
}

/*
 * Would an object made in dvp inherit an ACE that the acl and the dacl do
 * not show, which is one of OWNER_RIGHTS@?  By RFC 8881 s6.2.1.4.1: a
 * file takes those with FILE_INHERIT, a directory those with
 * DIRECTORY_INHERIT and, to hand on, those with FILE_INHERIT unless
 * NO_PROPAGATE stops them.  What the file system then makes of them
 * (the aclinherit of ZFS) is not asked.  The ACL is read as the server.
 */
static bool
acl_hands_down(struct vnode *dvp, bool isdir, bool locked)
{
	const struct acl_entry *ae;
	struct acl *acl;
	acl_flag_t flags;
	bool found = false;
	u_int i;
	int error;

	if (!nfsv4_acl_supported(dvp))
		return false;
	acl = acl_alloc(KM_SLEEP);
	if (!locked)
		vn_lock(dvp, LK_SHARED | LK_RETRY);
	/* EINVAL where there is no such type, and then no such ACE. */
	error = VOP_GETACL(dvp, ACL_TYPE_NFS4X, acl, lwp0.l_cred);
	if (!locked)
		VOP_UNLOCK(dvp);
	for (i = 0; error == 0 && i < acl->acl_cnt; i++) {
		ae = &acl->acl_entry[i];
		flags = ae->ae_flags;
		if (!acl_nfs4_is_extwho(ae))
			continue;
		if (isdir ? (flags & ACL_ENTRY_DIRECTORY_INHERIT) != 0 ||
		    ((flags & ACL_ENTRY_FILE_INHERIT) != 0 &&
		    (flags & ACL_ENTRY_NO_PROPAGATE_INHERIT) == 0) :
		    (flags & ACL_ENTRY_FILE_INHERIT) != 0)
			found = true;
	}
	acl_free(acl);
	return found;
}

/*
 * vfs.nfsv4.create_acl_asgiven, from the option NFSV4_CREATE_ACL_ASGIVEN
 * (see the module's Makefile).
 *
 * RFC 8881 s6.4.3, cases 2 and 3: when a CREATE or OPEN gives an ACL,
 * "inheritance SHOULD NOT take place" and the ACL is "set without
 * modification"; and case 4 has the SETATTR after an EXCLUSIVE4 create
 * succeed "even though WRITE_ACL is implicitly denied", which is the
 * right both the mode and the ACL are set under (s6.2.1.3.1).  So whoever
 * may create a file in a directory may give it any ACL, whatever the
 * directory hands down.
 *
 * A directory hands OWNER_RIGHTS@ down
 * (draft-ietf-nfsv4-acls-update-06 8.4.3) so that those who make files in
 * it cannot change the ACLs of the files, and the RFC's way would let
 * them out of that by choosing how to create.  So, off, which is
 * deliberately not the RFC's SHOULD NOT:
 *
 * - a CREATE or OPEN that gives an ACL (acl or dacl) is refused,
 *   and what it made removed, when the creator may not set an ACL on what
 *   was made: with OWNER_RIGHTS@ inherited, unless an ACE gives it
 *   WRITE_ACL or it is root.  The error is NFS4ERR_PERM, which RFC
 *   8881 s18.4.3 gives for an ACL in createattrs "that the principal ...
 *   does not have permissions to create files for", and s18.16.3 for
 *   OPEN.  Windows refuses likewise a creator who passes a security
 *   descriptor where OWNER RIGHTS is inherited and nothing else gives it
 *   WRITE_DAC;
 * - the SETATTR after an EXCLUSIVE4 create is let past the file's ACL
 *   for the mode only, which stands for the mode of a create that could
 *   carry none; an ACL in it is checked as in any SETATTR.
 *
 * On, both are as the RFC has them: the ACL of the call is set by the
 * server whatever was inherited, and that SETATTR may set the ACL too.
 * An ACL given as the acl or the dacl still leaves the inherited
 * OWNER_RIGHTS@ in place, as setting those always does, but where
 * nfsv4_extwho() it is the whole ACL.  Elsewhere nothing differs.
 */
#ifdef NFSV4_CREATE_ACL_ASGIVEN
int nfsv4_create_acl_asgiven = 1;
#else
int nfsv4_create_acl_asgiven = 0;
#endif

/*
 * VOP_SETACL of an ACL that came in the acl or the dacl, vp locked
 * exclusively.  For a client of nfsv4_extwho() it is the whole ACL.  For
 * one that was not shown the entries of the special identifiers RFC 8881
 * s6.2.1.5 does not list, they are put back here, where the file system
 * has them (ACL_TYPE_NFS4X), by acl_nfs4_keep_extwho_ends(): one that
 * came first stays first and one that came last stays last, and an ACL
 * with one between two others may only be set again as it was shown,
 * EACCES otherwise, the ACL as it was.  The file system's own
 * ACL_TYPE_NFS4 keeps them by counting, which moves such an entry when an
 * entry is added in front or taken out; that stays for the callers on the
 * server itself, and for a create (ends false), where nothing was shown
 * to the client and the ACL it gives goes in with what was inherited, as
 * it did.  The ACL is read as the server, under the lock it is set under.
 */
static int
nfsv4_setacl_given(struct nfsv4_compound *c, struct vnode *vp,
    struct acl *acl, kauth_cred_t cred, bool ends)
{
	struct acl *old;
	register_t v;
	int error;

	if (c->c_xs.xs_extwho)
		return VOP_SETACL(vp, ACL_TYPE_NFS4X, acl, cred);
	if (!ends || acl_nfs4_extwho != 0 ||
	    VOP_PATHCONF(vp, _PC_ACL_NFS4X, &v) != 0 || v <= 0)
		return VOP_SETACL(vp, ACL_TYPE_NFS4, acl, cred);
	old = acl_alloc(KM_SLEEP);
	error = VOP_GETACL(vp, ACL_TYPE_NFS4X, old, lwp0.l_cred);
	if (error == 0)
		error = acl_nfs4_keep_extwho_ends(old, acl);
	acl_free(old);
	if (error == 0)
		error = VOP_SETACL(vp, ACL_TYPE_NFS4X, acl, cred);
	return error;
}

/*
 * vp has just been made in dvp, which is locked, by the name in cnp; vp
 * is referenced and unlocked, and holds what it inherited.  If the CREATE
 * or OPEN gives an ACL and the creator may not set one on vp (no
 * WRITE_ACL: where OWNER_RIGHTS@ is inherited the owner holds none unless
 * an ACE names it), remove vp again, which releases it, and refuse.  Root,
 * and whoever an ACE gives WRITE_ACL, could set the ACL just after the
 * create anyway, and pass.  The ACL is set here, with the creator's
 * credentials, rather than VOP_ACCESS(VWRITE_ACL) asked, which a file
 * system may answer from the mode; nfsv4_acl_create() sets it again.
 */
uint32_t
nfsv4_acl_create_ok(struct nfsv4_compound *c, struct vnode *dvp,
    struct vnode *vp, struct componentname *cnp, kauth_cred_t cred)
{
	int error;

	if (c->c_setacl == NULL || nfsv4_create_acl_asgiven != 0)
		return NFS4_OK;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	error = nfsv4_setacl_given(c, vp, c->c_setacl, cred, false);
	if (error != EPERM && error != EACCES) {
		VOP_UNLOCK(vp);
		return NFS4_OK;
	}
	if (vp->v_type == VDIR)
		error = VOP_RMDIR(dvp, vp, cnp);
	else
		error = VOP_REMOVE(dvp, vp, cnp);
	if (error != 0)
		printf("nfsv4: cannot remove what a refused create made: %d\n",
		    error);
	return NFS4ERR_PERM;
}

/*
 * Set the ACL that nfsv4_attr_parse() found, if it found one.  After the
 * mode, s6.4.1.3.  The file system derives the mode from it, s6.4.1.2,
 * and decides who may do this, by aclcred: the caller's, but for the
 * SETATTR after an EXCLUSIVE4 create (see nfsv4_op_setattr()).  create
 * when it is the ACL of a create (nfsv4_acl_create()).
 */
uint32_t
nfsv4_acl_set(struct nfsv4_compound *c, struct vnode *vp, kauth_cred_t cred,
    kauth_cred_t aclcred, bool create)
{
	uint32_t st0;

	st0 = nfsv4_xstore_apply(c, vp, cred);
	if (st0 != NFS4_OK)
		return st0;
	struct acl *acl = c->c_setacl;
	struct vattr va;
	uint32_t cnt;
	int error;

	/* The sacl, which is empty and stays so; who may set it. */
	if (c->c_xs.xs_sacl) {
		c->c_xs.xs_sacl = false;
		st0 = nfsv4_sacl_access(vp, aclcred, true);
		if (st0 != NFS4_OK)
			return st0;
	}
	if (acl == NULL)
		return NFS4_OK;
	c->c_setacl = NULL;
	/*
	 * draft-ietf-nfsv4-acls-update-06 5.2 (L1606-1633): an array of no
	 * ACEs is no ACL, and setting it takes the ACL away, which leaves
	 * the access the mode gives: the ACL that the mode makes, as the
	 * mode is now (it is set before this, s6.4.1.3).  Through the acl
	 * or the dacl the entries those do not show stay, as they do for
	 * any ACL set through them.
	 */
	cnt = acl->acl_cnt;
	if (cnt == 0) {
		vn_lock(vp, LK_SHARED | LK_RETRY);
		error = VOP_GETATTR(vp, &va, lwp0.l_cred);
		VOP_UNLOCK(vp);
		if (error != 0) {
			acl_free(acl);
			return nfsv4_errno(error);
		}
		acl_nfs4_sync_acl_from_mode(acl, va.va_mode, va.va_uid);
	}
	/* The ACEs the acl and the dacl do not show: nfsv4_setacl_given(). */
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	error = nfsv4_setacl_given(c, vp, acl, aclcred, !create);
	VOP_UNLOCK(vp);
	acl_free(acl);
	if (error == 0)
		dacl_after_set(c, vp);
	/* An ACL that cannot be stored, s6.2.1.2. */
	if (error == EINVAL || error == EOPNOTSUPP)
		return NFS4ERR_ATTRNOTSUPP;
	/*
	 * One with too many ACEs, where ACL_Choice says how many there may
	 * be: draft-ietf-nfsv4-acls-update-06 5.3 (L1668-1681).  Past the
	 * routine limit it was a gamble that lost; within it, the file
	 * system could not fit it after all (the ACEs that the acl and the
	 * dacl do not show are kept as well).
	 */
	if (error == ENOSPC && c->c_xs.xs_choice)
		return cnt > acl_limit(vp) ? NFS4ERR_ACLST_NOFIT :
		    NFS4ERR_ACLST_POORFIT;
	return nfsv4_errno(error);
}

/*
 * The ACL of vp just made in dvp: as given, or by s6.4.3, case 4, with
 * noattr.  s6.4.3.2 has every new object take ACL4_AUTO_INHERIT from its
 * parent, so one made with only a mode gets that too; one with an ACL
 * has the flags of dacl_after_set().
 */
uint32_t
nfsv4_acl_create(struct nfsv4_compound *c, struct vnode *dvp,
    struct vnode *vp, bool noattr, bool excl, kauth_cred_t cred)
{
	bool given = c->c_setacl != NULL;
	kauth_cred_t aclcred = cred;
	uint32_t st;

	/*
	 * With vfs.nfsv4.create_acl_asgiven, s6.4.3, cases 2 and 3: the
	 * ACL of the call is set whatever the file system inherited, which
	 * has taken the right to from the creator where it has
	 * OWNER_RIGHTS@.  Without, nfsv4_acl_create_ok() has refused a creator
	 * who could not.
	 */
	if (given && nfsv4_create_acl_asgiven != 0 &&
	    acl_hands_down(dvp, vp->v_type == VDIR, false))
		aclcred = lwp0.l_cred;
	st = nfsv4_acl_set(c, vp, cred, aclcred, true);
	if (st != NFS4_OK)
		return st;
	if (noattr)
		return nfsv4_acl_noattr(dvp, vp, excl, cred);
	if (!given)
		dacl_created(dvp, vp, false);
	return NFS4_OK;
}
