/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright 2009, 2010 Jeffrey W. Roberson <jeff@FreeBSD.org>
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHORS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHORS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Recovery from the journal of FreeBSD's journaled soft updates.
 *
 * Taken from sbin/fsck_ffs/suj.c of FreeBSD 15.0.  What is different:
 *
 * - Everything read is kept in a cache of its own, and nothing is written
 *   until the whole journal has been processed.  Whatever is wrong with
 *   the journal or the file system, err_suj() throws the cache away and the
 *   full check starts from the disk as it was.
 * - Everything taken from the disk is checked before it is used: the
 *   journal has no check-hash that FreeBSD would verify.
 * - A file system with snapshots, which FreeBSD's fsck keeps up to date
 *   as it frees blocks, and one in the other byte order, which FreeBSD does
 *   not have, are left to the full check.
 */

#include <sys/cdefs.h>
__RCSID("$NetBSD$");

#include <sys/param.h>
#include <sys/dkio.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include <ufs/ufs/dinode.h>
#include <ufs/ufs/dir.h>
#include <ufs/ufs/ufs_bswap.h>
#include <ufs/ffs/fs.h>
#include <ufs/ffs/ffs_extern.h>

#include <err.h>
#include <inttypes.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "fsck.h"
#include "extern.h"
#include "fsutil.h"

/*
 * The format of the journal, from sys/ufs/ffs/fs.h of FreeBSD 15.0.
 */
#define	SUJ_MIN		(4 * 1024 * 1024)	/* Minimum journal size */
#define	SUJ_FILE	".sujournal"		/* Journal file name */

#define	JOP_UNKNOWN	0	/* JOP operation is unknown */
#define	JOP_ADDREF	1	/* Add a reference to an inode. */
#define	JOP_REMREF	2	/* Remove a reference from an inode. */
#define	JOP_NEWBLK	3	/* Allocate a block. */
#define	JOP_FREEBLK	4	/* Free a block or a tree of blocks. */
#define	JOP_MVREF	5	/* Move a reference from one off to another. */
#define	JOP_TRUNC	6	/* Partial truncation record. */
#define	JOP_SYNC	7	/* fsync() complete record. */
#define	JOP_NUMJOPTYPES	8

#define	JREC_SIZE	32	/* Record and segment header size. */

/*
 * Segment header.  At the start of each device block of a segment.
 */
struct jsegrec {
	uint64_t	jsr_seq;	/* Our sequence number */
	uint64_t	jsr_oldest;	/* Oldest valid sequence number */
	uint16_t	jsr_cnt;	/* Count of valid records */
	uint16_t	jsr_blocks;	/* Count of device bsize blocks. */
	uint32_t	jsr_crc;	/* 32bit crc of the valid space */
	int64_t		jsr_time;	/* timestamp for mount instance */
};

/*
 * Reference record.  Records a single link count modification.
 */
struct jrefrec {
	uint32_t	jr_op;
	uint32_t	jr_ino;
	uint32_t	jr_parent;
	uint16_t	jr_nlink;
	uint16_t	jr_mode;
	int64_t		jr_diroff;
	uint64_t	jr_unused;
};

/*
 * Move record.  Records a reference moving within a directory block.  The
 * nlink is unchanged but we must search both locations.
 */
struct jmvrec {
	uint32_t	jm_op;
	uint32_t	jm_ino;
	uint32_t	jm_parent;
	uint16_t	jm_unused;
	int64_t		jm_oldoff;
	int64_t		jm_newoff;
};

/*
 * Block record.  A set of frags or tree of blocks starting at an indirect are
 * freed or a set of frags are allocated.
 */
struct jblkrec {
	uint32_t	jb_op;
	uint32_t	jb_ino;
	int64_t		jb_blkno;
	int64_t		jb_lbn;
	uint16_t	jb_frags;
	uint16_t	jb_oldfrags;
	uint32_t	jb_unused;
};

/*
 * Truncation record.  Records a partial truncation so that it may be
 * completed at check time.  Also used for sync records.
 */
struct jtrncrec {
	uint32_t	jt_op;
	uint32_t	jt_ino;
	int64_t		jt_size;
	uint32_t	jt_extsize;
	uint32_t	jt_pad[3];
};

union jrec {
	struct jsegrec	rec_jsegrec;
	struct jrefrec	rec_jrefrec;
	struct jmvrec	rec_jmvrec;
	struct jblkrec	rec_jblkrec;
	struct jtrncrec	rec_jtrncrec;
};

__CTASSERT(sizeof(struct jsegrec) == JREC_SIZE);
__CTASSERT(sizeof(struct jrefrec) == JREC_SIZE);
__CTASSERT(sizeof(struct jmvrec) == JREC_SIZE);
__CTASSERT(sizeof(struct jblkrec) == JREC_SIZE);
__CTASSERT(sizeof(struct jtrncrec) == JREC_SIZE);

/* FreeBSD's limit of di_nlink, UFS_LINK_MAX in its sys/ufs/ufs/dinode.h. */
#define	FBSD_LINK_MAX	65500

/* From its sys/sys/stat.h. */
#ifndef SF_NOUNLINK
#define	SF_NOUNLINK	0x00100000	/* file may not be removed or renamed */
#endif

#define	DOTDOT_OFFSET	UFS_DIRECTSIZ(1)

#define	HASHSIZE	2048
#define	HASH(x)		(((x) * UINT64_C(2654435761)) & (HASHSIZE - 1))

struct suj_seg {
	TAILQ_ENTRY(suj_seg) ss_next;
	struct jsegrec	ss_rec;
	uint8_t		*ss_blk;
};
TAILQ_HEAD(seghd, suj_seg);

struct suj_rec {
	TAILQ_ENTRY(suj_rec) sr_next;
	union jrec	*sr_rec;
};
TAILQ_HEAD(srechd, suj_rec);

struct suj_ino {
	LIST_ENTRY(suj_ino)	si_next;
	struct srechd		si_recs;
	struct srechd		si_newrecs;
	struct srechd		si_movs;
	struct jtrncrec		*si_trunc;
	ino_t			si_ino;
	char			si_skipparent;
	char			si_hasrecs;
	char			si_blkadj;
	char			si_linkadj;
	int			si_mode;
	nlink_t			si_nlinkadj;
	nlink_t			si_nlink;
	nlink_t			si_dotlinks;
};
LIST_HEAD(inohd, suj_ino);

struct suj_blk {
	LIST_ENTRY(suj_blk)	sb_next;
	struct srechd		sb_recs;
	daddr_t			sb_blk;
};
LIST_HEAD(blkhd, suj_blk);

struct suj_cg {
	LIST_ENTRY(suj_cg)	sc_next;
	struct blkhd		sc_blkhash[HASHSIZE];
	struct inohd		sc_inohash[HASHSIZE];
	struct suj_ino		*sc_lastino;
	struct suj_blk		*sc_lastblk;
	struct cg		*sc_cgp;
	int			sc_cgx;
	bool			sc_dirty;
};
LIST_HEAD(cghd, suj_cg);

/* An inode and the block that it is in. */
struct suj_dino {
	union dinode	*i_dp;
	struct bufarea	*i_bp;
};

static struct cghd cghash[HASHSIZE];
static struct suj_cg *lastcg;
static struct bufarea *bufhash[HASHSIZE];	/* by b_next */

static struct seghd allsegs;
static uint64_t oldseq;
static struct fs *fs = NULL;
static ino_t sujino;
static size_t jdevsize;		/* the unit of the journal */

/*
 * Summary statistics.
 */
static uint64_t freefrags;
static uint64_t freeblocks;
static uint64_t freeinos;
static uint64_t freedir;
static uint64_t jbytes;
static uint64_t jrecs;

static jmp_buf	jmpbuf;

typedef void (*ino_visitor)(ino_t, daddr_t, daddr_t, int);
static void err_suj(const char *, ...) __dead __printflike(1, 2);
static void ino_trunc(ino_t, off_t);
static void ino_decr(ino_t);
static void ino_adjust(struct suj_ino *);
static void ino_build(struct suj_ino *);
static int blk_isfree(daddr_t);
static void blk_free_lbn(daddr_t, ino_t, daddr_t, int, int);

/*
 * FreeBSD's di_freelink, the next in the list of unlinked inodes, which
 * UFS1 has in the place of di_oldids.
 */
static uint32_t *
freelink(union dinode *dp)
{

	if (is_ufs2)
		return &dp->dp2.di_dirdepth;
	return (uint32_t *)&dp->dp1.di_oldids;
}

static const char *
jopname(uint32_t op)
{
	static const char *joptype[JOP_NUMJOPTYPES] = {
		"unknown", "JOP_ADDREF", "JOP_REMREF", "JOP_NEWBLK",
		"JOP_FREEBLK", "JOP_MVREF", "JOP_TRUNC", "JOP_SYNC"
	};

	return joptype[op < JOP_NUMJOPTYPES ? op : JOP_UNKNOWN];
}
#define	JOP_OPTYPE(op)	jopname(op)

/*
 * The level of the indirect block with the negative lbn, by its low bits:
 * they are those of -UFS_NDADDR - level.  0 for data, -1 if there is none.
 */
static int
lbn_level(daddr_t lbn)
{

	if (lbn >= 0)
		return 0;
	switch (lbn & 0x3) {
	case 0:
		return 0;
	case 2:
		return 2;
	case 3:
		return 1;
	default:
		return -1;
	}
}

/*
 * When hit a fatal error in journalling check, print out
 * the error and then offer to fallback to normal fsck.
 */
static void
err_suj(const char *fmt, ...)
{
	va_list ap;

	if (preen)
		(void)printf("%s: ", cdevname());

	va_start(ap, fmt);
	(void)vprintf(fmt, ap);
	va_end(ap);
	(void)printf("\n");

	longjmp(jmpbuf, 1);
}

static void *
suj_alloc(size_t n)
{
	void *a;

	a = calloc(1, n);
	if (a == NULL)
		err_suj("Cannot allocate %zu bytes", n);
	return a;
}

static void
suj_pread(void *buf, size_t size, off_t off)
{

	if (pread(fsreadfd, buf, size, off) != (ssize_t)size)
		err_suj("Cannot read %zu bytes at %jd", size, (intmax_t)off);
}

/*
 * A block in the cache.  Blocks are only written, and freed, at the end.
 * A block of a file may be asked for with a larger size later; there is
 * room for a whole block, as others may be looking at what is there.
 */
static struct bufarea *
suj_bread(daddr_t blkno, long size)
{
	struct bufarea *bp;

	for (bp = bufhash[HASH(blkno)]; bp != NULL; bp = bp->b_next)
		if (bp->b_bno == blkno)
			break;
	if (bp == NULL) {
		bp = suj_alloc(sizeof(*bp));
		bp->b_un.b_buf = aligned_alloc(DEV_BSIZE, fs->fs_bsize);
		if (bp->b_un.b_buf == NULL)
			err_suj("Cannot allocate %d bytes", fs->fs_bsize);
		bp->b_bno = blkno;
		bp->b_next = bufhash[HASH(blkno)];
		bufhash[HASH(blkno)] = bp;
	}
	if (bp->b_size < size) {
		suj_pread(bp->b_un.b_buf + bp->b_size, size - bp->b_size,
		    ffs_lfragtosize(fs, blkno) + bp->b_size);
		bp->b_size = size;
	}
	return bp;
}

/*
 * A block of a file.
 */
static struct bufarea *
suj_getblk(daddr_t blkno, long size)
{

	if (size <= 0 || size > fs->fs_bsize ||
	    chkrange(blkno, howmany(size, fs->fs_fsize)))
		err_suj("Block %jd out of range", (intmax_t)blkno);
	return suj_bread(blkno, size);
}

static void
suj_ginode(ino_t ino, struct suj_dino *ip)
{
	struct bufarea *bp;

	if (ino < UFS_ROOTINO || ino >= maxino)
		err_suj("Bad inode number %ju", (uintmax_t)ino);
	bp = suj_bread(ino_to_fsba(fs, ino), fs->fs_bsize);
	ip->i_bp = bp;
	if (is_ufs2) {
		ip->i_dp = (union dinode *)
		    &bp->b_un.b_dinode2[ino_to_fsbo(fs, ino)];
		if (!ffs_dinode_ckhash_ok(fs, &ip->i_dp->dp2))
			err_suj("Bad check-hash of inode %ju", (uintmax_t)ino);
	} else
		ip->i_dp = (union dinode *)
		    &bp->b_un.b_dinode1[ino_to_fsbo(fs, ino)];
	if ((DIP(ip->i_dp, flags) & SF_SNAPSHOT) != 0)
		err_suj("Inode %ju is a snapshot", (uintmax_t)ino);
}

static void
suj_inodirty(struct suj_dino *ip)
{

	if (is_ufs2)
		ffs_dinode_setckhash(fs, &ip->i_dp->dp2);
	dirty(ip->i_bp);
}

/*
 * Check what is used below of a cylinder group; where the maps are is as
 * in check_cgmagic() of FreeBSD's fsck.
 */
static bool
cg_ok(struct cg *cgp, int cgx)
{
	const uint32_t ipg = fs->fs_ipg, fpg = fs->fs_fpg;
	uint32_t ndblk, freeoff, off;

	if (!cg_chkmagic(cgp, 0) || cgp->cg_cgx != (uint32_t)cgx ||
	    !ffs_cg_ckhash_ok(fs, cgp))
		return false;
	ndblk = MIN((daddr_t)fpg, fs->fs_size - cgbase(fs, cgx));
	if (cgp->cg_ndblk != ndblk ||
	    cgp->cg_iusedoff < offsetof(struct cg, cg_space) ||
	    cgp->cg_iusedoff > (uint32_t)fs->fs_cgsize)
		return false;
	freeoff = cgp->cg_iusedoff + howmany(ipg, NBBY);
	if (cgp->cg_freeoff != freeoff)
		return false;
	off = freeoff + howmany(fpg, NBBY);
	if (fs->fs_contigsumsize > 0) {
		if (cgp->cg_nclusterblks != ndblk / fs->fs_frag ||
		    cgp->cg_clustersumoff !=
		    roundup(off, sizeof(uint32_t)) - sizeof(uint32_t) ||
		    cgp->cg_clusteroff != cgp->cg_clustersumoff +
		    (fs->fs_contigsumsize + 1) * sizeof(uint32_t))
			return false;
		off = cgp->cg_clusteroff +
		    howmany(ffs_fragstoblks(fs, fpg), NBBY);
	}
	return cgp->cg_nextfreeoff == off && off <= (uint32_t)fs->fs_cgsize;
}

/*
 * Lookup a cg by number in the hash so we can keep track of which cgs
 * need stats rebuilt.
 */
static struct suj_cg *
cg_lookup(int64_t cgx)
{
	struct cghd *hd;
	struct suj_cg *sc;

	if (cgx < 0 || cgx >= fs->fs_ncg)
		err_suj("Bad cg number %jd", (intmax_t)cgx);
	if (lastcg && lastcg->sc_cgx == cgx)
		return lastcg;
	hd = &cghash[HASH(cgx)];
	LIST_FOREACH(sc, hd, sc_next)
		if (sc->sc_cgx == cgx) {
			lastcg = sc;
			return sc;
		}
	sc = suj_alloc(sizeof(*sc));
	sc->sc_cgx = (int)cgx;
	LIST_INSERT_HEAD(hd, sc, sc_next);
	sc->sc_cgp = aligned_alloc(DEV_BSIZE,
	    roundup(fs->fs_cgsize, DEV_BSIZE));
	if (sc->sc_cgp == NULL)
		err_suj("Cannot allocate %d bytes", fs->fs_cgsize);
	suj_pread(sc->sc_cgp, fs->fs_cgsize,
	    ffs_lfragtosize(fs, cgtod(fs, sc->sc_cgx)));
	if (!cg_ok(sc->sc_cgp, sc->sc_cgx))
		err_suj("Cylinder group %d is damaged", sc->sc_cgx);
	lastcg = sc;
	return sc;
}

/*
 * Lookup an inode number in the hash and allocate a suj_ino if it does
 * not exist.
 */
static struct suj_ino *
ino_lookup(ino_t ino, int creat)
{
	struct suj_ino *sino;
	struct inohd *hd;
	struct suj_cg *sc;

	sc = cg_lookup(ino_to_cg(fs, ino));
	if (sc->sc_lastino && sc->sc_lastino->si_ino == ino)
		return (sc->sc_lastino);
	hd = &sc->sc_inohash[HASH(ino)];
	LIST_FOREACH(sino, hd, si_next)
		if (sino->si_ino == ino)
			return (sino);
	if (creat == 0)
		return (NULL);
	sino = suj_alloc(sizeof(*sino));
	sino->si_ino = ino;
	TAILQ_INIT(&sino->si_recs);
	TAILQ_INIT(&sino->si_newrecs);
	TAILQ_INIT(&sino->si_movs);
	LIST_INSERT_HEAD(hd, sino, si_next);

	return (sino);
}

/*
 * Lookup a block number in the hash and allocate a suj_blk if it does
 * not exist.
 */
static struct suj_blk *
blk_lookup(daddr_t blk, int creat)
{
	struct suj_blk *jblk;
	struct suj_cg *sc;
	struct blkhd *hd;

	sc = cg_lookup(dtog(fs, blk));
	if (sc->sc_lastblk && sc->sc_lastblk->sb_blk == blk)
		return (sc->sc_lastblk);
	hd = &sc->sc_blkhash[HASH(ffs_fragstoblks(fs, blk))];
	LIST_FOREACH(jblk, hd, sb_next)
		if (jblk->sb_blk == blk)
			return (jblk);
	if (creat == 0)
		return (NULL);
	jblk = suj_alloc(sizeof(*jblk));
	jblk->sb_blk = blk;
	TAILQ_INIT(&jblk->sb_recs);
	LIST_INSERT_HEAD(hd, jblk, sb_next);

	return (jblk);
}

static int
blk_overlaps(struct jblkrec *brec, daddr_t start, int frags)
{
	daddr_t bstart;
	daddr_t bend;
	daddr_t end;

	end = start + frags;
	bstart = brec->jb_blkno + brec->jb_oldfrags;
	bend = bstart + brec->jb_frags;
	if (start < bend && end > bstart)
		return (1);
	return (0);
}

static int
blk_equals(struct jblkrec *brec, ino_t ino, daddr_t lbn, daddr_t start,
    int frags)
{

	if (brec->jb_ino != ino || brec->jb_lbn != lbn)
		return (0);
	if (brec->jb_blkno + brec->jb_oldfrags != start)
		return (0);
	if (brec->jb_frags < frags)
		return (0);
	return (1);
}

static void
blk_setmask(struct jblkrec *brec, int *mask)
{
	int i;

	for (i = brec->jb_oldfrags; i < brec->jb_oldfrags + brec->jb_frags; i++)
		*mask |= 1 << i;
}

/*
 * Determine whether a given block has been reallocated to a new location.
 * Returns a mask of overlapping bits if any frags have been reused or
 * zero if the block has not been re-used and the contents can be trusted.
 *
 * This is used to ensure that an orphaned pointer due to truncate is safe
 * to be freed.  The mask value can be used to free partial blocks.
 */
static int
blk_freemask(daddr_t blk, ino_t ino, daddr_t lbn, int frags)
{
	struct suj_blk *jblk;
	struct suj_rec *srec;
	struct jblkrec *brec;
	int mask;
	int off;

	/*
	 * To be certain we're not freeing a reallocated block we lookup
	 * this block in the blk hash and see if there is an allocation
	 * journal record that overlaps with any fragments in the block
	 * we're concerned with.  If any fragments have been reallocated
	 * the block has already been freed and re-used for another purpose.
	 */
	mask = 0;
	jblk = blk_lookup(ffs_blknum(fs, blk), 0);
	if (jblk == NULL)
		return (0);
	off = blk - jblk->sb_blk;
	TAILQ_FOREACH(srec, &jblk->sb_recs, sr_next) {
		brec = (struct jblkrec *)srec->sr_rec;
		/*
		 * If the block overlaps but does not match
		 * exactly this record refers to the current
		 * location.
		 */
		if (blk_overlaps(brec, blk, frags) == 0)
			continue;
		if (blk_equals(brec, ino, lbn, blk, frags) == 1)
			mask = 0;
		else
			blk_setmask(brec, &mask);
	}
	if (debug)
		printf("blk_freemask: blk %jd jblk %jd off %d mask 0x%X\n",
		    blk, jblk->sb_blk, off, mask);
	return (mask >> off);
}

/*
 * Determine whether it is safe to follow an indirect.  It is not safe
 * if any part of the indirect has been reallocated or the last journal
 * entry was an allocation.  Just allocated indirects may not have valid
 * pointers yet and all of their children will have their own records.
 * It is also not safe to follow an indirect if the cg bitmap has been
 * cleared as a new allocation may write to the block prior to the journal
 * being written.
 *
 * Returns 1 if it's safe to follow the indirect and 0 otherwise.
 */
static int
blk_isindir(daddr_t blk, ino_t ino, daddr_t lbn)
{
	struct suj_blk *jblk;
	struct jblkrec *brec;

	jblk = blk_lookup(blk, 0);
	if (jblk == NULL)
		return (1);
	if (TAILQ_EMPTY(&jblk->sb_recs))
		return (1);
	brec = (struct jblkrec *)TAILQ_LAST(&jblk->sb_recs, srechd)->sr_rec;
	if (blk_equals(brec, ino, lbn, blk, fs->fs_frag))
		if (brec->jb_op == JOP_FREEBLK)
			return (!blk_isfree(blk));
	return (0);
}

/*
 * Clear an inode from the cg bitmap.  If the inode was already clear return
 * 0 so the caller knows it does not have to check the inode contents.
 */
static int
ino_free(ino_t ino, int mode)
{
	struct suj_cg *sc;
	uint8_t *inosused;
	struct cg *cgp;
	int cg;

	cg = ino_to_cg(fs, ino);
	ino = ino % fs->fs_ipg;
	sc = cg_lookup(cg);
	cgp = sc->sc_cgp;
	inosused = cg_inosused(cgp, 0);
	/*
	 * The bitmap may never have made it to the disk so we have to
	 * conditionally clear.  We can avoid writing the cg in this case.
	 */
	if (isclr(inosused, ino))
		return (0);
	freeinos++;
	clrbit(inosused, ino);
	if (ino < cgp->cg_irotor)
		cgp->cg_irotor = ino;
	cgp->cg_cs.cs_nifree++;
	if ((mode & IFMT) == IFDIR) {
		freedir++;
		cgp->cg_cs.cs_ndir--;
	}
	sc->sc_dirty = 1;

	return (1);
}

/*
 * Free 'frags' frags starting at filesystem block 'bno' skipping any frags
 * set in the mask.
 */
static void
blk_free(ino_t ino, daddr_t bno, int mask, int frags)
{
	int32_t fragno, cgbno;
	struct suj_cg *sc;
	int i;
	uint8_t *blksfree;

	if (debug)
		printf("Freeing %d frags at blk %jd mask 0x%x\n",
		    frags, (intmax_t)bno, mask);
	if (frags <= 0)
		return;
	if (chkrange(bno, frags) || ffs_fragnum(fs, bno) + frags > fs->fs_frag)
		err_suj("Block %jd of inode %ju out of range", (intmax_t)bno,
		    (uintmax_t)ino);
	sc = cg_lookup(dtog(fs, bno));
	cgbno = dtogd(fs, bno);
	blksfree = cg_blksfree(sc->sc_cgp, 0);

	/*
	 * If it's not allocated we only wrote the journal entry
	 * and never the bitmaps.  Here we unconditionally clear and
	 * resolve the cg summary later.
	 */
	if (frags == fs->fs_frag && mask == 0) {
		fragno = ffs_fragstoblks(fs, cgbno);
		ffs_setblock(fs, blksfree, fragno);
		freeblocks++;
	} else {
		/*
		 * deallocate the fragment
		 */
		for (i = 0; i < frags; i++)
			if ((mask & (1 << i)) == 0 &&
			    isclr(blksfree, cgbno + i)) {
				freefrags++;
				setbit(blksfree, cgbno + i);
			}
	}
	sc->sc_dirty = 1;
}

/*
 * Find the block of an inode with the given lbn, which may be negative for
 * indirects or ext blocks.
 */
static daddr_t
indir_blkatoff(daddr_t blk, ino_t ino, daddr_t cur, daddr_t lbn)
{
	struct bufarea *bp;
	daddr_t lbnadd, base, i;
	int level;

	for (;;) {
		level = lbn_level(cur);
		if (level == -1 || (level == 0 && lbn < 0))
			err_suj("Invalid lbn %jd in inode %ju", (intmax_t)lbn,
			    (uintmax_t)ino);
		base = -(cur + level);
		for (lbnadd = 1, i = level; i > 0; i--)
			lbnadd *= FFS_NINDIR(fs);
		i = ((lbn > 0 ? lbn : -lbn) - base) / lbnadd;
		if (i < 0 || i >= FFS_NINDIR(fs))
			err_suj("Invalid lbn %jd in inode %ju", (intmax_t)lbn,
			    (uintmax_t)ino);
		if (level == 0)
			cur = base + i * lbnadd;
		else
			cur = -(base + i * lbnadd) - (level - 1);
		bp = suj_getblk(blk, fs->fs_bsize);
		blk = IBLK(bp, i);
		if (cur == lbn || blk == 0)
			return blk;
		if (level == 0)
			err_suj("Invalid lbn %jd in inode %ju", (intmax_t)lbn,
			    (uintmax_t)ino);
	}
}

static daddr_t
ino_blkatoff(union dinode *dp, ino_t ino, daddr_t lbn, int *frags)
{
	daddr_t tmpval, cur, next;
	int i;

	*frags = 0;
	/*
	 * Handle extattr blocks first.
	 */
	if (lbn < 0 && lbn >= -UFS_NXADDR) {
		lbn = -1 - lbn;
		if (!is_ufs2 || dp->dp2.di_extsize == 0 ||
		    lbn > ffs_lblkno(fs, dp->dp2.di_extsize - 1))
			return 0;
		*frags = ffs_numfrags(fs,
		    ffs_sblksize(fs, dp->dp2.di_extsize, lbn));
		return dp->dp2.di_extb[lbn];
	}
	/*
	 * Now direct and indirect.
	 */
	if ((DIP(dp, mode) & IFMT) == IFLNK &&
	    DIP(dp, size) < (uint64_t)fs->fs_maxsymlinklen)
		return 0;
	if (lbn >= 0 && lbn < UFS_NDADDR) {
		*frags = ffs_numfrags(fs,
		    ffs_sblksize(fs, (int64_t)DIP(dp, size), lbn));
		return DIP(dp, db[lbn]);
	}
	*frags = fs->fs_frag;

	for (i = 0, tmpval = FFS_NINDIR(fs), cur = UFS_NDADDR; i < UFS_NIADDR;
	    i++, tmpval *= FFS_NINDIR(fs), cur = next) {
		next = cur + tmpval;
		if (lbn == -cur - i)
			return DIP(dp, ib[i]);
		/*
		 * Determine whether the lbn in question is within this tree.
		 */
		if ((lbn < 0 && -lbn >= next) || (lbn > 0 && lbn >= next))
			continue;
		if (DIP(dp, ib[i]) == 0)
			return 0;
		return indir_blkatoff(DIP(dp, ib[i]), ino, -cur - i, lbn);
	}
	err_suj("Invalid lbn %jd in inode %ju", (intmax_t)lbn, (uintmax_t)ino);
}

/*
 * Check a directory entry of a block of the size before it is used.
 */
static void
dir_check(ino_t ino, const struct direct *dp, int off, int size)
{

	if ((off & 3) != 0 || off + (int)UFS_DIRECTSIZ(1) > size ||
	    (dp->d_reclen & 3) != 0 || dp->d_reclen > size - off ||
	    (dp->d_reclen != 0 &&
	    dp->d_reclen < UFS_DIRECTSIZ(dp->d_namlen)))
		err_suj("Corrupt directory block in dir ino %ju",
		    (uintmax_t)ino);
}

/*
 * Returns 1 if the whole block starting at 'bno' is marked free and 0
 * otherwise.
 */
static int
blk_isfree(daddr_t bno)
{
	struct suj_cg *sc;

	sc = cg_lookup(dtog(fs, bno));
	return ffs_isblock(fs, cg_blksfree(sc->sc_cgp, 0), dtogd(fs, bno));
}

/*
 * Determine whether a block exists at a particular lbn in an inode.
 * Returns 1 if found, 0 if not.  lbn may be negative for indirects
 * or ext blocks.
 */
static int
blk_isat(ino_t ino, daddr_t lbn, daddr_t blk, int *frags)
{
	struct suj_dino ip;
	union dinode *dp;
	daddr_t nblk;

	suj_ginode(ino, &ip);
	dp = ip.i_dp;
	if (DIP(dp, nlink) == 0 || DIP(dp, mode) == 0)
		return (0);
	nblk = ino_blkatoff(dp, ino, lbn, frags);
	return (nblk == blk);
}

/*
 * Clear the directory entry at diroff that should point to child.  Minimal
 * checking is done and it is assumed that this path was verified with isat.
 */
static void
ino_clrat(ino_t parent, off_t diroff, ino_t child)
{
	union dinode *dip;
	struct direct *dp;
	struct suj_dino ip;
	daddr_t blk;
	struct bufarea *bp;
	daddr_t lbn;
	int blksize;
	int frags;
	int doff;

	if (debug)
		printf("Clearing inode %ju from parent %ju at offset %jd\n",
		    (uintmax_t)child, (uintmax_t)parent, diroff);

	lbn = ffs_lblkno(fs, diroff);
	doff = ffs_blkoff(fs, diroff);
	suj_ginode(parent, &ip);
	dip = ip.i_dp;
	blk = ino_blkatoff(dip, parent, lbn, &frags);
	blksize = ffs_sblksize(fs, (int64_t)DIP(dip, size), lbn);
	bp = suj_getblk(blk, blksize);
	dp = (struct direct *)(void *)&bp->b_un.b_buf[doff];
	if (dp->d_ino != child)
		err_suj("Inode %ju does not exist in %ju at %jd",
		    (uintmax_t)child, (uintmax_t)parent, diroff);
	dp->d_ino = 0;
	dirty(bp);
	/*
	 * The actual .. reference count will already have been removed
	 * from the parent by the .. remref record.
	 */
}

/*
 * Determines whether a pointer to an inode exists within a directory
 * at a specified offset.  Returns the mode of the found entry.
 */
static int
ino_isat(ino_t parent, off_t diroff, ino_t child, int *mode, int *isdot)
{
	struct suj_dino ip;
	union dinode *dip;
	struct bufarea *bp;
	struct direct *dp;
	daddr_t blk;
	daddr_t lbn;
	int blksize;
	int frags;
	int dpoff;
	int doff;

	*isdot = 0;
	suj_ginode(parent, &ip);
	dip = ip.i_dp;
	*mode = DIP(dip, mode);
	if ((*mode & IFMT) != IFDIR) {
		if (debug) {
			/*
			 * This can happen if the parent inode
			 * was reallocated.
			 */
			if (*mode != 0)
				printf("Directory %ju has bad mode %o\n",
				    (uintmax_t)parent, *mode);
			else
				printf("Directory %ju has zero mode\n",
				    (uintmax_t)parent);
		}
		return (0);
	}
	if (diroff < 0 || (diroff & 3) != 0)
		err_suj("Bad directory offset %jd", (intmax_t)diroff);
	lbn = ffs_lblkno(fs, diroff);
	doff = ffs_blkoff(fs, diroff);
	blksize = ffs_sblksize(fs, (int64_t)DIP(dip, size), lbn);
	if ((uint64_t)diroff + UFS_DIRECTSIZ(1) > DIP(dip, size) ||
	    doff >= blksize) {
		if (debug)
			printf("ino %ju absent from %ju due to offset %jd"
			    " exceeding size %jd\n",
			    (uintmax_t)child, (uintmax_t)parent, diroff,
			    DIP(dip, size));
		return (0);
	}
	blk = ino_blkatoff(dip, parent, lbn, &frags);
	if (blk <= 0) {
		if (debug)
			printf("Sparse directory %ju", (uintmax_t)parent);
		return (0);
	}
	bp = suj_getblk(blk, blksize);
	/*
	 * Walk through the records from the start of the block to be
	 * certain we hit a valid record and not some junk in the middle
	 * of a file name.  Stop when we reach or pass the expected offset.
	 */
	dpoff = rounddown(doff, UFS_DIRBLKSIZ);
	do {
		dp = (struct direct *)(void *)&bp->b_un.b_buf[dpoff];
		dir_check(parent, dp, dpoff, blksize);
		if (dpoff == doff)
			break;
		if (dp->d_reclen == 0)
			break;
		dpoff += dp->d_reclen;
	} while (dpoff <= doff);
	/* Not found. */
	if (dpoff != doff) {
		if (debug)
			printf("ino %ju not found in %ju, lbn %jd, dpoff %d\n",
			    (uintmax_t)child, (uintmax_t)parent, lbn, dpoff);
		return (0);
	}
	/*
	 * We found the item in question.  Record the mode and whether it's
	 * a . or .. link for the caller.
	 */
	if (dp->d_ino == child) {
		if (child == parent)
			*isdot = 1;
		else if (dp->d_namlen == 2 &&
		    dp->d_name[0] == '.' && dp->d_name[1] == '.')
			*isdot = 1;
		*mode = DTTOIF(dp->d_type);
		return (1);
	}
	if (debug)
		printf("ino %ju doesn't match dirent ino %ju in parent %ju\n",
		    (uintmax_t)child, (uintmax_t)dp->d_ino, (uintmax_t)parent);
	return (0);
}

#define	VISIT_INDIR	0x0001
#define	VISIT_EXT	0x0002
#define	VISIT_ROOT	0x0004	/* Operation came via root & valid pointers. */

/*
 * Read an indirect level which may or may not be linked into an inode.
 */
static uint64_t nindirs;

static void
indir_visit(ino_t ino, daddr_t lbn, daddr_t blk, uint64_t *frags,
    ino_visitor visitor, int flags)
{
	struct bufarea *bp;
	daddr_t lbnadd;
	daddr_t nblk;
	daddr_t nlbn;
	int level;
	int i;

	/*
	 * Don't visit indirect blocks with contents we can't trust.  This
	 * should only happen when indir_visit() is called to complete a
	 * truncate that never finished and not when a pointer is found via
	 * an inode.
	 */
	if (blk == 0)
		return;
	/* A damaged tree may point back at itself. */
	if (++nindirs > (uint64_t)ffs_fragstoblks(fs, fs->fs_size))
		err_suj("Too many indirect blocks in inode %ju",
		    (uintmax_t)ino);
	level = lbn_level(lbn);
	if (level == -1)
		err_suj("Invalid level for lbn %jd", lbn);
	if ((flags & VISIT_ROOT) == 0 && blk_isindir(blk, ino, lbn) == 0) {
		if (debug)
			printf("blk %jd ino %ju lbn %jd(%d) is not indir.\n",
			    blk, (uintmax_t)ino, lbn, level);
		goto out;
	}
	lbnadd = 1;
	for (i = level; i > 0; i--)
		lbnadd *= FFS_NINDIR(fs);
	bp = suj_getblk(blk, fs->fs_bsize);
	for (i = 0; i < FFS_NINDIR(fs); i++) {
		if ((nblk = IBLK(bp, i)) == 0)
			continue;
		if (level == 0) {
			nlbn = -lbn + i * lbnadd;
			(*frags) += fs->fs_frag;
			visitor(ino, nlbn, nblk, fs->fs_frag);
		} else {
			nlbn = (lbn + 1) - (i * lbnadd);
			indir_visit(ino, nlbn, nblk, frags, visitor, flags);
		}
	}
out:
	if (flags & VISIT_INDIR) {
		(*frags) += fs->fs_frag;
		visitor(ino, lbn, blk, fs->fs_frag);
	}
}

/*
 * Visit each block in an inode as specified by 'flags' and call a
 * callback function.  The callback may inspect or free blocks.  The
 * count of frags found according to the size in the file is returned.
 * This is not valid for sparse files but may be used to determine
 * the correct di_blocks for a file.
 */
static uint64_t
ino_visit(union dinode *dp, ino_t ino, ino_visitor visitor, int flags)
{
	daddr_t nextlbn;
	daddr_t tmpval;
	daddr_t lbn;
	const uint64_t onindirs = nindirs;
	int64_t size;
	uint64_t fragcnt;
	int mode;
	int frags;
	int i;

	size = DIP(dp, size);
	mode = DIP(dp, mode) & IFMT;
	fragcnt = 0;
	if ((flags & VISIT_EXT) &&
	    is_ufs2 && dp->dp2.di_extsize) {
		for (i = 0; i < UFS_NXADDR; i++) {
			if (dp->dp2.di_extb[i] == 0)
				continue;
			frags = ffs_sblksize(fs, dp->dp2.di_extsize, i);
			frags = ffs_numfrags(fs, frags);
			fragcnt += frags;
			visitor(ino, -1 - i, dp->dp2.di_extb[i], frags);
		}
	}
	/* Skip datablocks for short links and devices. */
	if (mode == IFBLK || mode == IFCHR ||
	    (mode == IFLNK && size < fs->fs_maxsymlinklen))
		return (fragcnt);
	for (i = 0; i < UFS_NDADDR; i++) {
		if (DIP(dp, db[i]) == 0)
			continue;
		frags = ffs_sblksize(fs, size, i);
		frags = ffs_numfrags(fs, frags);
		fragcnt += frags;
		visitor(ino, i, DIP(dp, db[i]), frags);
	}
	/*
	 * We know the following indirects are real as we're following
	 * real pointers to them.
	 */
	flags |= VISIT_ROOT;
	nindirs = 0;
	for (i = 0, tmpval = FFS_NINDIR(fs), lbn = UFS_NDADDR; i < UFS_NIADDR; i++,
	    lbn = nextlbn) {
		nextlbn = lbn + tmpval;
		tmpval *= FFS_NINDIR(fs);
		if (DIP(dp, ib[i]) == 0)
			continue;
		indir_visit(ino, -lbn - i, DIP(dp, ib[i]), &fragcnt, visitor,
		    flags);
	}
	nindirs = onindirs;
	return (fragcnt);
}

/*
 * Null visitor function used when we just want to count blocks and
 * record the lbn.
 */
static daddr_t visitlbn;
static void
null_visit(ino_t ino, daddr_t lbn, daddr_t blk, int frags)
{
	if (lbn > 0)
		visitlbn = lbn;
}

/*
 * Recalculate di_blocks when we discover that a block allocation or
 * free was not successfully completed.  The kernel does not roll this back
 * because it would be too expensive to compute which indirects were
 * reachable at the time the inode was written.
 */
static void
ino_adjblks(struct suj_ino *sino)
{
	struct suj_dino ip;
	union dinode *dp;
	uint64_t blocks;
	uint64_t frags;
	off_t isize;
	off_t size;
	ino_t ino;

	ino = sino->si_ino;
	suj_ginode(ino, &ip);
	dp = ip.i_dp;
	/* No need to adjust zero'd inodes. */
	if (DIP(dp, mode) == 0)
		return;
	/*
	 * Visit all blocks and count them as well as recording the last
	 * valid lbn in the file.  If the file size doesn't agree with the
	 * last lbn we need to truncate to fix it.  Otherwise just adjust
	 * the blocks count.
	 */
	visitlbn = 0;
	frags = ino_visit(dp, ino, null_visit, VISIT_INDIR | VISIT_EXT);
	blocks = btodb(ffs_lfragtosize(fs, frags));
	/*
	 * We assume the size and direct block list is kept coherent by
	 * softdep.  For files that have extended into indirects we truncate
	 * to the size in the inode or the maximum size permitted by
	 * populated indirects.
	 */
	if (visitlbn >= UFS_NDADDR) {
		isize = DIP(dp, size);
		size = ffs_lblktosize(fs, visitlbn + 1);
		if (isize > size)
			isize = size;
		/* Always truncate to free any unpopulated indirects. */
		ino_trunc(ino, isize);
		return;
	}
	if (blocks == DIP(dp, blocks))
		return;
	if (debug)
		printf("ino %ju adjusting block count from %jd to %jd\n",
		    (uintmax_t)ino, DIP(dp, blocks), blocks);
	DIP_SET(dp, blocks, blocks);
	suj_inodirty(&ip);
}

static void
blk_free_visit(ino_t ino, daddr_t lbn, daddr_t blk, int frags)
{

	blk_free(ino, blk, blk_freemask(blk, ino, lbn, frags), frags);
}

/*
 * Free a block or tree of blocks that was previously rooted in ino at
 * the given lbn.  If the lbn is an indirect all children are freed
 * recursively.
 */
static void
blk_free_lbn(daddr_t blk, ino_t ino, daddr_t lbn, int frags, int follow)
{
	uint64_t resid;
	int mask;

	mask = blk_freemask(blk, ino, lbn, frags);
	resid = 0;
	if (lbn <= -UFS_NDADDR && follow && mask == 0) {
		nindirs = 0;
		indir_visit(ino, lbn, blk, &resid, blk_free_visit, VISIT_INDIR);
	} else
		blk_free(ino, blk, mask, frags);
}

static void
ino_setskip(struct suj_ino *sino, ino_t parent)
{
	int isdot;
	int mode;

	if (ino_isat(sino->si_ino, DOTDOT_OFFSET, parent, &mode, &isdot))
		sino->si_skipparent = 1;
}

static void
ino_remref(ino_t parent, ino_t child, off_t diroff, int isdotdot)
{
	struct suj_ino *sino;
	struct suj_rec *srec;
	struct jrefrec *rrec;

	/*
	 * Lookup this inode to see if we have a record for it.
	 */
	sino = ino_lookup(child, 0);
	/*
	 * Tell any child directories we've already removed their
	 * parent link cnt.  Don't try to adjust our link down again.
	 */
	if (sino != NULL && isdotdot == 0)
		ino_setskip(sino, parent);
	/*
	 * No valid record for this inode.  Just drop the on-disk
	 * link by one.
	 */
	if (sino == NULL || sino->si_hasrecs == 0) {
		ino_decr(child);
		return;
	}
	/*
	 * Use ino_adjust() if ino_check() has already processed this
	 * child.  If we lose the last non-dot reference to a
	 * directory it will be discarded.
	 */
	if (sino->si_linkadj) {
		if (sino->si_nlink == 0)
			err_suj("ino_remref: ino %ju mode 0%o about to go "
			    "negative", (uintmax_t)sino->si_ino, sino->si_mode);
		sino->si_nlink--;
		if (isdotdot)
			sino->si_dotlinks--;
		ino_adjust(sino);
		return;
	}
	/*
	 * If we haven't yet processed this inode we need to make
	 * sure we will successfully discover the lost path.  If not
	 * use nlinkadj to remember.
	 */
	TAILQ_FOREACH(srec, &sino->si_recs, sr_next) {
		rrec = (struct jrefrec *)srec->sr_rec;
		if (rrec->jr_parent == parent &&
		    rrec->jr_diroff == diroff)
			return;
	}
	sino->si_nlinkadj++;
}

/*
 * Free the children of a directory when the directory is discarded.
 */
static void
ino_free_children(ino_t ino, daddr_t lbn, daddr_t blk, int frags)
{
	struct suj_ino *sino;
	struct bufarea *bp;
	struct direct *dp;
	off_t diroff;
	int skipparent;
	int isdotdot;
	int dpoff;
	int size;

	sino = ino_lookup(ino, 0);
	if (sino)
		skipparent = sino->si_skipparent;
	else
		skipparent = 0;
	size = ffs_lfragtosize(fs, frags);
	bp = suj_getblk(blk, size);
	for (dpoff = 0; dpoff < size; dpoff += dp->d_reclen) {
		dp = (struct direct *)(void *)&bp->b_un.b_buf[dpoff];
		dir_check(ino, dp, dpoff, size);
		if (dp->d_reclen == 0)
			break;
		if (dp->d_ino == 0 || dp->d_ino == UFS_WINO)
			continue;
		if (dp->d_namlen == 1 && dp->d_name[0] == '.')
			continue;
		isdotdot = dp->d_namlen == 2 && dp->d_name[0] == '.' &&
		    dp->d_name[1] == '.';
		if (isdotdot && skipparent == 1)
			continue;
		if (debug)
			printf("Directory %ju removing ino %ju name %.*s\n",
			    (uintmax_t)ino, (uintmax_t)dp->d_ino,
			    dp->d_namlen, dp->d_name);
		diroff = ffs_lblktosize(fs, lbn) + dpoff;
		ino_remref(ino, dp->d_ino, diroff, isdotdot);
	}
}

#define	MAXDIRDEPTH	1024

/*
 * Reclaim an inode, freeing all blocks and decrementing all children's
 * link counts.  Free the inode back to the cg.
 */
static void
ino_reclaim(struct suj_dino *ip, ino_t ino, int mode)
{
	union dinode *dp;
	static int depth;
	uint32_t gen;

	dp = ip->i_dp;
	if (ino == UFS_ROOTINO)
		err_suj("Attempting to free UFS_ROOTINO");
	if (debug)
		printf("Truncating and freeing ino %ju, nlink %d, mode %o\n",
		    (uintmax_t)ino, DIP(dp, nlink), DIP(dp, mode));

	/* We are freeing an inode or directory. */
	if ((DIP(dp, mode) & IFMT) == IFDIR) {
		/* A directory that is below itself would never end. */
		if (++depth > MAXDIRDEPTH)
			err_suj("Directories too deep at inode %ju",
			    (uintmax_t)ino);
		ino_visit(dp, ino, ino_free_children, 0);
		depth--;
	}
	DIP_SET(dp, nlink, 0);
	ino_visit(dp, ino, blk_free_visit, VISIT_EXT | VISIT_INDIR);
	/* Here we have to clear the inode and release any blocks it holds. */
	gen = DIP(dp, gen);
	if (is_ufs2)
		memset(dp, 0, sizeof(struct ufs2_dinode));
	else
		memset(dp, 0, sizeof(struct ufs1_dinode));
	DIP_SET(dp, gen, gen);
	suj_inodirty(ip);
	ino_free(ino, mode);
	return;
}

/*
 * Adjust an inode's link count down by one when a directory goes away.
 */
static void
ino_decr(ino_t ino)
{
	struct suj_dino ip;
	union dinode *dp;
	int reqlink;
	int nlink;
	int mode;

	suj_ginode(ino, &ip);
	dp = ip.i_dp;
	nlink = DIP(dp, nlink);
	mode = DIP(dp, mode);
	if (nlink < 1)
		err_suj("Inode %ju link count %d invalid",
		    (uintmax_t)ino, nlink);
	if (mode == 0)
		err_suj("Inode %ju has a link of %d with 0 mode",
		    (uintmax_t)ino, nlink);
	nlink--;
	if ((mode & IFMT) == IFDIR)
		reqlink = 2;
	else
		reqlink = 1;
	if (nlink < reqlink) {
		if (debug)
			printf("ino %ju not enough links to live %d < %d\n",
			    (uintmax_t)ino, nlink, reqlink);
		ino_reclaim(&ip, ino, mode);
		return;
	}
	DIP_SET(dp, nlink, nlink);
	suj_inodirty(&ip);
}

/*
 * Adjust the inode link count to 'nlink'.  If the count reaches zero
 * free it.
 */
static void
ino_adjust(struct suj_ino *sino)
{
	struct jrefrec *rrec;
	struct suj_rec *srec;
	struct suj_ino *stmp;
	union dinode *dp;
	struct suj_dino ip;
	nlink_t nlink;
	nlink_t reqlink;
	int recmode;
	int isdot;
	int mode;
	ino_t ino;

	nlink = sino->si_nlink;
	ino = sino->si_ino;
	mode = sino->si_mode & IFMT;
	/*
	 * If it's a directory with no dot links, it was truncated before
	 * the name was cleared.  We need to clear the dirent that
	 * points at it.
	 */
	if (mode == IFDIR && nlink == 1 && sino->si_dotlinks == 0) {
		sino->si_nlink = nlink = 0;
		TAILQ_FOREACH(srec, &sino->si_recs, sr_next) {
			rrec = (struct jrefrec *)srec->sr_rec;
			if (ino_isat(rrec->jr_parent, rrec->jr_diroff, ino,
			    &recmode, &isdot) == 0)
				continue;
			ino_clrat(rrec->jr_parent, rrec->jr_diroff, ino);
			break;
		}
		if (srec == NULL)
			err_suj("Directory %ju name not found", (uintmax_t)ino);
	}
	/*
	 * If it's a directory with no real names pointing to it go ahead
	 * and truncate it.  This will free any children.
	 */
	if (mode == IFDIR && nlink - sino->si_dotlinks == 0) {
		sino->si_nlink = nlink = 0;
		/*
		 * Mark any .. links so they know not to free this inode
		 * when they are removed.
		 */
		TAILQ_FOREACH(srec, &sino->si_recs, sr_next) {
			rrec = (struct jrefrec *)srec->sr_rec;
			if (rrec->jr_diroff == DOTDOT_OFFSET) {
				stmp = ino_lookup(rrec->jr_parent, 0);
				if (stmp)
					ino_setskip(stmp, ino);
			}
		}
	}
	suj_ginode(ino, &ip);
	dp = ip.i_dp;
	mode = DIP(dp, mode) & IFMT;
	if (nlink > FBSD_LINK_MAX)
		err_suj("ino %ju nlink manipulation error, new %ju, old %d",
		    (uintmax_t)ino, (uintmax_t)nlink, DIP(dp, nlink));
	if (debug)
	       printf("Adjusting ino %ju, nlink %ju, old link %d lastmode %o\n",
		    (uintmax_t)ino, (uintmax_t)nlink, DIP(dp, nlink),
		    sino->si_mode);
	if (mode == 0) {
		if (debug)
			printf("ino %ju, zero inode freeing bitmap\n",
			    (uintmax_t)ino);
		ino_free(ino, sino->si_mode);
		return;
	}
	/* XXX Should be an assert? */
	if (mode != sino->si_mode && debug)
		printf("ino %ju, mode %o != %o\n",
		    (uintmax_t)ino, mode, sino->si_mode);
	if ((mode & IFMT) == IFDIR)
		reqlink = 2;
	else
		reqlink = 1;
	/* If the inode doesn't have enough links to live, free it. */
	if (nlink < reqlink) {
		if (debug)
			printf("ino %ju not enough links to live %ju < %ju\n",
			    (uintmax_t)ino, (uintmax_t)nlink,
			    (uintmax_t)reqlink);
		ino_reclaim(&ip, ino, mode);
		return;
	}
	/* If required write the updated link count. */
	if (DIP(dp, nlink) == nlink) {
		if (debug)
			printf("ino %ju, link matches, skipping.\n",
			    (uintmax_t)ino);
		return;
	}
	DIP_SET(dp, nlink, nlink);
	suj_inodirty(&ip);
}

/*
 * Truncate some or all blocks in an indirect, freeing any that are required
 * and zeroing the indirect.
 */
static void
indir_trunc(ino_t ino, daddr_t lbn, daddr_t blk, daddr_t lastlbn,
	union dinode *dp)
{
	struct bufarea *bp;
	daddr_t lbnadd;
	daddr_t nblk;
	daddr_t next;
	daddr_t nlbn;
	int isdirty;
	int level;
	int i;

	if (blk == 0)
		return;
	isdirty = 0;
	level = lbn_level(lbn);
	if (level == -1)
		err_suj("Invalid level for lbn %jd", lbn);
	lbnadd = 1;
	for (i = level; i > 0; i--)
		lbnadd *= FFS_NINDIR(fs);
	bp = suj_getblk(blk, fs->fs_bsize);
	for (i = 0; i < FFS_NINDIR(fs); i++) {
		if ((nblk = IBLK(bp, i)) == 0)
			continue;
		if (level != 0) {
			nlbn = (lbn + 1) - (i * lbnadd);
			/*
			 * Calculate the lbn of the next indirect to
			 * determine if any of this indirect must be
			 * reclaimed.
			 */
			next = -(lbn + level) + ((i+1) * lbnadd);
			if (next <= lastlbn)
				continue;
			indir_trunc(ino, nlbn, nblk, lastlbn, dp);
			/* If all of this indirect was reclaimed, free it. */
			nlbn = next - lbnadd;
			if (nlbn < lastlbn)
				continue;
		} else {
			nlbn = -lbn + i * lbnadd;
			if (nlbn < lastlbn)
				continue;
		}
		isdirty = 1;
		blk_free(ino, nblk, 0, fs->fs_frag);
		IBLK_SET(bp, i, 0);
	}
	if (isdirty)
		dirty(bp);
}

/*
 * Truncate an inode to the minimum of the given size or the last populated
 * block after any over size have been discarded.  The kernel would allocate
 * the last block in the file but fsck does not and neither do we.  This
 * code never extends files, only shrinks them.
 */
static void
ino_trunc(ino_t ino, off_t size)
{
	struct suj_dino ip;
	union dinode *dp;
	struct bufarea *bp;
	daddr_t bn;
	uint64_t totalfrags;
	daddr_t nextlbn;
	daddr_t lastlbn;
	daddr_t tmpval;
	daddr_t lbn;
	daddr_t i;
	int blksize, frags;
	off_t cursize;
	off_t off;
	int mode;

	suj_ginode(ino, &ip);
	dp = ip.i_dp;
	mode = DIP(dp, mode) & IFMT;
	cursize = DIP(dp, size);
	/* If no size change, nothing to do */
	if (size == cursize)
		return;
	if (debug)
		printf("Truncating ino %ju, mode %o to size %jd from "
		    "size %jd\n", (uintmax_t)ino, mode, size, cursize);

	/* Skip datablocks for short links and devices. */
	if (mode == 0 || mode == IFBLK || mode == IFCHR ||
	    (mode == IFLNK && cursize < fs->fs_maxsymlinklen))
		return;
	/* Don't extend. */
	if (size > cursize)
		return;
	lastlbn = ffs_lblkno(fs, ffs_blkroundup(fs, size));
	for (i = lastlbn; i < UFS_NDADDR; i++) {
		if ((bn = DIP(dp, db[i])) == 0)
			continue;
		blksize = ffs_sblksize(fs, cursize, i);
		blk_free(ino, bn, 0, ffs_numfrags(fs, blksize));
		DIP_SET(dp, db[i], 0);
	}
	/*
	 * Follow indirect blocks, freeing anything required.
	 */
	for (i = 0, tmpval = FFS_NINDIR(fs), lbn = UFS_NDADDR; i < UFS_NIADDR; i++,
	    lbn = nextlbn) {
		nextlbn = lbn + tmpval;
		tmpval *= FFS_NINDIR(fs);
		/* If we're not freeing any in this indirect range skip it. */
		if (lastlbn >= nextlbn)
			continue;
		if ((bn = DIP(dp, ib[i])) == 0)
			continue;
		indir_trunc(ino, -lbn - i, bn, lastlbn, dp);
  		/* If we freed everything in this indirect free the indir. */
		if (lastlbn > lbn)
			continue;
		blk_free(ino, bn, 0, fs->fs_frag);
		DIP_SET(dp, ib[i], 0);
	}
	/*
	 * Now that we've freed any whole blocks that exceed the desired
	 * truncation size, figure out how many blocks remain and what the
	 * last populated lbn is.  We will set the size to this last lbn
	 * rather than worrying about allocating the final lbn as the kernel
	 * would've done.  This is consistent with normal fsck behavior.
	 */
	visitlbn = 0;
	totalfrags = ino_visit(dp, ino, null_visit, VISIT_INDIR | VISIT_EXT);
	if (size > (off_t)ffs_lblktosize(fs, visitlbn + 1))
		size = ffs_lblktosize(fs, visitlbn + 1);
	/*
	 * If we're truncating direct blocks we have to adjust frags
	 * accordingly.
	 */
	if (visitlbn < UFS_NDADDR && totalfrags) {
		long oldspace, newspace;

		bn = DIP(dp, db[visitlbn]);
		if (bn == 0)
			err_suj("Bad blk at ino %ju lbn %jd",
			    (uintmax_t)ino, visitlbn);
		oldspace = ffs_sblksize(fs, cursize, visitlbn);
		newspace = ffs_sblksize(fs, size, visitlbn);
		if (oldspace != newspace) {
			bn += ffs_numfrags(fs, newspace);
			frags = ffs_numfrags(fs, oldspace - newspace);
			blk_free(ino, bn, 0, frags);
			totalfrags -= frags;
		}
	}
	DIP_SET(dp, blocks, btodb(ffs_lfragtosize(fs, totalfrags)));
	DIP_SET(dp, size, size);
	suj_inodirty(&ip);
	/*
	 * If we've truncated into the middle of a block or frag we have
	 * to zero it here.  Otherwise the file could extend into
	 * uninitialized space later.
	 */
	off = ffs_blkoff(fs, size);
	if (off && DIP(dp, mode) != IFDIR) {
		long clrsize;

		bn = ino_blkatoff(dp, ino, visitlbn, &frags);
		if (bn == 0)
			err_suj("Block missing from ino %ju at lbn %jd",
			    (uintmax_t)ino, visitlbn);
		clrsize = frags * fs->fs_fsize;
		if (clrsize < off)
			err_suj("Bad size of ino %ju", (uintmax_t)ino);
		bp = suj_getblk(bn, clrsize);
		clrsize -= off;
		memset(&bp->b_un.b_buf[off], 0, clrsize);
		dirty(bp);
	}
	return;
}

/*
 * Process records available for one inode and determine whether the
 * link count is correct or needs adjusting.
 */
static void
ino_check(struct suj_ino *sino)
{
	struct suj_rec *srec;
	struct jrefrec *rrec;
	nlink_t dotlinks;
	nlink_t newlinks;
	nlink_t removes;
	nlink_t nlink;
	ino_t ino;
	int isdot;
	int isat;
	int mode;

	if (sino->si_hasrecs == 0)
		return;
	ino = sino->si_ino;
	rrec = (struct jrefrec *)TAILQ_FIRST(&sino->si_recs)->sr_rec;
	nlink = rrec->jr_nlink;
	newlinks = 0;
	dotlinks = 0;
	removes = sino->si_nlinkadj;
	TAILQ_FOREACH(srec, &sino->si_recs, sr_next) {
		rrec = (struct jrefrec *)srec->sr_rec;
		isat = ino_isat(rrec->jr_parent, rrec->jr_diroff,
		    rrec->jr_ino, &mode, &isdot);
		if (isat && (mode & IFMT) != (rrec->jr_mode & IFMT))
			err_suj("Inode mode/directory type mismatch %o != %o",
			    mode, rrec->jr_mode);
		if (debug)
			printf("jrefrec: op %s ino %ju, nlink %ju, parent %ju, "
			    "diroff %jd, mode %o, isat %d, isdot %d\n",
			    JOP_OPTYPE(rrec->jr_op), (uintmax_t)rrec->jr_ino,
			    (uintmax_t)rrec->jr_nlink,
			    (uintmax_t)rrec->jr_parent,
			    (uintmax_t)rrec->jr_diroff,
			    rrec->jr_mode, isat, isdot);
		mode = rrec->jr_mode & IFMT;
		if (rrec->jr_op == JOP_REMREF)
			removes++;
		newlinks += isat;
		if (isdot)
			dotlinks += isat;
	}
	/*
	 * The number of links that remain are the starting link count
	 * subtracted by the total number of removes with the total
	 * links discovered back in.  An incomplete remove thus
	 * makes no change to the link count but an add increases
	 * by one.
	 */
	if (debug)
		printf(
		    "ino %ju nlink %ju newlinks %ju removes %ju dotlinks %ju\n",
		    (uintmax_t)ino, (uintmax_t)nlink, (uintmax_t)newlinks,
		    (uintmax_t)removes, (uintmax_t)dotlinks);
	nlink += newlinks;
	nlink -= removes;
	sino->si_linkadj = 1;
	sino->si_nlink = nlink;
	sino->si_dotlinks = dotlinks;
	sino->si_mode = mode;
	ino_adjust(sino);
}

/*
 * Process records available for one block and determine whether it is
 * still allocated and whether the owning inode needs to be updated or
 * a free completed.
 */
static void
blk_check(struct suj_blk *jblk)
{
	struct suj_rec *srec;
	struct jblkrec *brec;
	struct suj_ino *sino;
	daddr_t blk;
	int mask;
	int frags;
	int isat;

	/*
	 * Each suj_blk actually contains records for any fragments in that
	 * block.  As a result we must evaluate each record individually.
	 */
	sino = NULL;
	TAILQ_FOREACH(srec, &jblk->sb_recs, sr_next) {
		brec = (struct jblkrec *)srec->sr_rec;
		frags = brec->jb_frags;
		blk = brec->jb_blkno + brec->jb_oldfrags;
		isat = blk_isat(brec->jb_ino, brec->jb_lbn, blk, &frags);
		if (sino == NULL || sino->si_ino != brec->jb_ino) {
			sino = ino_lookup(brec->jb_ino, 1);
			sino->si_blkadj = 1;
		}
		if (debug)
			printf("op %s blk %jd ino %ju lbn %jd frags %d isat %d "
			    "(%d)\n", JOP_OPTYPE(brec->jb_op), blk,
			    (uintmax_t)brec->jb_ino, brec->jb_lbn,
			    brec->jb_frags, isat, frags);
		/*
		 * If we found the block at this address we still have to
		 * determine if we need to free the tail end that was
		 * added by adding contiguous fragments from the same block.
		 */
		if (isat == 1) {
			if (frags == brec->jb_frags)
				continue;
			mask = blk_freemask(blk, brec->jb_ino, brec->jb_lbn,
			    brec->jb_frags);
			mask >>= frags;
			blk += frags;
			frags = brec->jb_frags - frags;
			blk_free(brec->jb_ino, blk, mask, frags);
			continue;
		}
		/*
		 * The block wasn't found, attempt to free it.  It won't be
		 * freed if it was actually reallocated.  If this was an
		 * allocation we don't want to follow indirects as they
		 * may not be written yet.  Any children of the indirect will
		 * have their own records.  If it's a free we need to
		 * recursively free children.
		 */
		blk_free_lbn(blk, brec->jb_ino, brec->jb_lbn, brec->jb_frags,
		    brec->jb_op == JOP_FREEBLK);
	}
}

/*
 * Walk the list of inode records for this cg and resolve moved and duplicate
 * inode references now that we have a complete picture.
 */
static void
cg_build(struct suj_cg *sc)
{
	struct suj_ino *sino;
	int i;

	for (i = 0; i < HASHSIZE; i++)
		LIST_FOREACH(sino, &sc->sc_inohash[i], si_next)
			ino_build(sino);
}

/*
 * Handle inodes requiring truncation.  This must be done prior to
 * looking up any inodes in directories.
 */
static void
cg_trunc(struct suj_cg *sc)
{
	struct suj_ino *sino;
	int i;

	for (i = 0; i < HASHSIZE; i++) {
		LIST_FOREACH(sino, &sc->sc_inohash[i], si_next) {
			if (sino->si_trunc) {
				ino_trunc(sino->si_ino,
				    sino->si_trunc->jt_size);
				sino->si_blkadj = 0;
				sino->si_trunc = NULL;
			}
			if (sino->si_blkadj)
				ino_adjblks(sino);
		}
	}
}

static void
cg_adj_blk(struct suj_cg *sc)
{
	struct suj_ino *sino;
	int i;

	for (i = 0; i < HASHSIZE; i++) {
		LIST_FOREACH(sino, &sc->sc_inohash[i], si_next) {
			if (sino->si_blkadj)
				ino_adjblks(sino);
		}
	}
}

/*
 * Free any partially allocated blocks and then resolve inode block
 * counts.
 */
static void
cg_check_blk(struct suj_cg *sc)
{
	struct suj_blk *jblk;
	int i;

	for (i = 0; i < HASHSIZE; i++)
		LIST_FOREACH(jblk, &sc->sc_blkhash[i], sb_next)
			blk_check(jblk);
}

/*
 * Walk the list of inode records for this cg, recovering any
 * changes which were not complete at the time of crash.
 */
static void
cg_check_ino(struct suj_cg *sc)
{
	struct suj_ino *sino;
	int i;

	for (i = 0; i < HASHSIZE; i++)
		LIST_FOREACH(sino, &sc->sc_inohash[i], si_next)
			ino_check(sino);
}

static void
cg_apply(void (*apply)(struct suj_cg *))
{
	struct suj_cg *scg;
	int i;

	for (i = 0; i < HASHSIZE; i++)
		LIST_FOREACH(scg, &cghash[i], sc_next)
			apply(scg);
}

/*
 * Process the unlinked but referenced file list.  Freeing all inodes.
 */
static void
ino_unlinked(void)
{
	struct suj_dino ip;
	union dinode *dp;
	uint16_t mode;
	ino_t inon;
	ino_t ino;

	ino = fs->fs_sujfree;
	fs->fs_sujfree = 0;
	while (ino != 0) {
		suj_ginode(ino, &ip);
		dp = ip.i_dp;
		mode = DIP(dp, mode) & IFMT;
		inon = *freelink(dp);
		*freelink(dp) = 0;
		suj_inodirty(&ip);
		/*
		 * XXX Should this be an error?
		 */
		if (DIP(dp, nlink) == 0) {
			if (debug)
				printf("Freeing unlinked ino %ju mode %o\n",
				    (uintmax_t)ino, mode);
			ino_reclaim(&ip, ino, mode);
		} else if (debug)
			printf("Skipping ino %ju mode %o with link %d\n",
			    (uintmax_t)ino, mode, DIP(dp, nlink));
		ino = inon;
	}
}

/*
 * Append a new record to the list of records requiring processing.
 */
static void
ino_append(union jrec *rec)
{
	struct jrefrec *refrec;
	struct jmvrec *mvrec;
	struct suj_ino *sino;
	struct suj_rec *srec;

	mvrec = &rec->rec_jmvrec;
	refrec = &rec->rec_jrefrec;
	if (debug && mvrec->jm_op == JOP_MVREF)
		printf("ino move: ino %ju, parent %ju, "
		    "diroff %jd, oldoff %jd\n",
		    (uintmax_t)mvrec->jm_ino, (uintmax_t)mvrec->jm_parent,
		    (uintmax_t)mvrec->jm_newoff, (uintmax_t)mvrec->jm_oldoff);
	else if (debug &&
	    (refrec->jr_op == JOP_ADDREF || refrec->jr_op == JOP_REMREF))
		printf("ino ref: op %s, ino %ju, nlink %ju, "
		    "parent %ju, diroff %jd\n",
		    JOP_OPTYPE(refrec->jr_op), (uintmax_t)refrec->jr_ino,
		    (uintmax_t)refrec->jr_nlink,
		    (uintmax_t)refrec->jr_parent, (uintmax_t)refrec->jr_diroff);
	sino = ino_lookup(((struct jrefrec *)rec)->jr_ino, 1);
	sino->si_hasrecs = 1;
	srec = suj_alloc(sizeof(*srec));
	srec->sr_rec = rec;
	TAILQ_INSERT_TAIL(&sino->si_newrecs, srec, sr_next);
}

/*
 * Add a reference adjustment to the sino list and eliminate dups.  The
 * primary loop in ino_build_ref() checks for dups but new ones may be
 * created as a result of offset adjustments.
 */
static void
ino_add_ref(struct suj_ino *sino, struct suj_rec *srec)
{
	struct jrefrec *refrec;
	struct suj_rec *srn;
	struct jrefrec *rrn;

	refrec = (struct jrefrec *)srec->sr_rec;
	/*
	 * We walk backwards so that the oldest link count is preserved.  If
	 * an add record conflicts with a remove keep the remove.  Redundant
	 * removes are eliminated in ino_build_ref.  Otherwise we keep the
	 * oldest record at a given location.
	 */
	for (srn = TAILQ_LAST(&sino->si_recs, srechd); srn;
	    srn = TAILQ_PREV(srn, srechd, sr_next)) {
		rrn = (struct jrefrec *)srn->sr_rec;
		if (rrn->jr_parent != refrec->jr_parent ||
		    rrn->jr_diroff != refrec->jr_diroff)
			continue;
		if (rrn->jr_op == JOP_REMREF || refrec->jr_op == JOP_ADDREF) {
			rrn->jr_mode = refrec->jr_mode;
			return;
		}
		/*
		 * Adding a remove.
		 *
		 * Replace the record in place with the old nlink in case
		 * we replace the head of the list.  Abandon srec as a dup.
		 */
		refrec->jr_nlink = rrn->jr_nlink;
		srn->sr_rec = srec->sr_rec;
		return;
	}
	TAILQ_INSERT_TAIL(&sino->si_recs, srec, sr_next);
}

/*
 * Create a duplicate of a reference at a previous location.
 */
static void
ino_dup_ref(struct suj_ino *sino, struct jrefrec *refrec, off_t diroff)
{
	struct jrefrec *rrn;
	struct suj_rec *srn;

	rrn = suj_alloc(sizeof(*refrec));
	*rrn = *refrec;
	rrn->jr_op = JOP_ADDREF;
	rrn->jr_diroff = diroff;
	srn = suj_alloc(sizeof(*srn));
	srn->sr_rec = (union jrec *)rrn;
	ino_add_ref(sino, srn);
}

/*
 * Add a reference to the list at all known locations.  We follow the offset
 * changes for a single instance and create duplicate add refs at each so
 * that we can tolerate any version of the directory block.  Eliminate
 * removes which collide with adds that are seen in the journal.  They should
 * not adjust the link count down.
 */
static void
ino_build_ref(struct suj_ino *sino, struct suj_rec *srec)
{
	struct jrefrec *refrec;
	struct jmvrec *mvrec;
	struct suj_rec *srp;
	struct suj_rec *srn;
	struct jrefrec *rrn;
	off_t diroff;

	refrec = (struct jrefrec *)srec->sr_rec;
	/*
	 * Search for a mvrec that matches this offset.  Whether it's an add
	 * or a remove we can delete the mvref after creating a dup record in
	 * the old location.
	 */
	if (!TAILQ_EMPTY(&sino->si_movs)) {
		diroff = refrec->jr_diroff;
		for (srn = TAILQ_LAST(&sino->si_movs, srechd); srn; srn = srp) {
			srp = TAILQ_PREV(srn, srechd, sr_next);
			mvrec = (struct jmvrec *)srn->sr_rec;
			if (mvrec->jm_parent != refrec->jr_parent ||
			    mvrec->jm_newoff != diroff)
				continue;
			diroff = mvrec->jm_oldoff;
			TAILQ_REMOVE(&sino->si_movs, srn, sr_next);
			free(srn);
			ino_dup_ref(sino, refrec, diroff);
		}
	}
	/*
	 * If a remove wasn't eliminated by an earlier add just append it to
	 * the list.
	 */
	if (refrec->jr_op == JOP_REMREF) {
		ino_add_ref(sino, srec);
		return;
	}
	/*
	 * Walk the list of records waiting to be added to the list.  We
	 * must check for moves that apply to our current offset and remove
	 * them from the list.  Remove any duplicates to eliminate removes
	 * with corresponding adds.
	 */
	TAILQ_FOREACH_SAFE(srn, &sino->si_newrecs, sr_next, srp) {
		switch (srn->sr_rec->rec_jrefrec.jr_op) {
		case JOP_ADDREF:
			/*
			 * This should actually be an error we should
			 * have a remove for every add journaled.
			 */
			rrn = (struct jrefrec *)srn->sr_rec;
			if (rrn->jr_parent != refrec->jr_parent ||
			    rrn->jr_diroff != refrec->jr_diroff)
				break;
			TAILQ_REMOVE(&sino->si_newrecs, srn, sr_next);
			break;
		case JOP_REMREF:
			/*
			 * Once we remove the current iteration of the
			 * record at this address we're done.
			 */
			rrn = (struct jrefrec *)srn->sr_rec;
			if (rrn->jr_parent != refrec->jr_parent ||
			    rrn->jr_diroff != refrec->jr_diroff)
				break;
			TAILQ_REMOVE(&sino->si_newrecs, srn, sr_next);
			ino_add_ref(sino, srec);
			return;
		case JOP_MVREF:
			/*
			 * Update our diroff based on any moves that match
			 * and remove the move.
			 */
			mvrec = (struct jmvrec *)srn->sr_rec;
			if (mvrec->jm_parent != refrec->jr_parent ||
			    mvrec->jm_oldoff != refrec->jr_diroff)
				break;
			ino_dup_ref(sino, refrec, mvrec->jm_oldoff);
			refrec->jr_diroff = mvrec->jm_newoff;
			TAILQ_REMOVE(&sino->si_newrecs, srn, sr_next);
			break;
		default:
			err_suj("ino_build_ref: Unknown op %s",
			    JOP_OPTYPE(srn->sr_rec->rec_jrefrec.jr_op));
		}
	}
	ino_add_ref(sino, srec);
}

/*
 * Walk the list of new records and add them in-order resolving any
 * dups and adjusted offsets.
 */
static void
ino_build(struct suj_ino *sino)
{
	struct suj_rec *srec;

	while ((srec = TAILQ_FIRST(&sino->si_newrecs)) != NULL) {
		TAILQ_REMOVE(&sino->si_newrecs, srec, sr_next);
		switch (srec->sr_rec->rec_jrefrec.jr_op) {
		case JOP_ADDREF:
		case JOP_REMREF:
			ino_build_ref(sino, srec);
			break;
		case JOP_MVREF:
			/*
			 * Add this mvrec to the queue of pending mvs.
			 */
			TAILQ_INSERT_TAIL(&sino->si_movs, srec, sr_next);
			break;
		default:
			err_suj("ino_build: Unknown op %s",
			    JOP_OPTYPE(srec->sr_rec->rec_jrefrec.jr_op));
		}
	}
	if (TAILQ_EMPTY(&sino->si_recs))
		sino->si_hasrecs = 0;
}

/*
 * Modify journal records so they refer to the base block number
 * and a start and end frag range.  This is to facilitate the discovery
 * of overlapping fragment allocations.
 */
static void
blk_build(struct jblkrec *blkrec)
{
	struct suj_rec *srec;
	struct suj_blk *jblk;
	struct jblkrec *blkrn;
	daddr_t blk;
	int frag;

	if (debug)
		printf("blk_build: op %s blkno %jd frags %d oldfrags %d "
		    "ino %ju lbn %jd\n",
		    JOP_OPTYPE(blkrec->jb_op), (uintmax_t)blkrec->jb_blkno,
		    blkrec->jb_frags, blkrec->jb_oldfrags,
		    (uintmax_t)blkrec->jb_ino, (uintmax_t)blkrec->jb_lbn);

	blk = ffs_blknum(fs, blkrec->jb_blkno);
	frag = ffs_fragnum(fs, blkrec->jb_blkno);
	if (blkrec->jb_blkno < 0 || blk + fs->fs_frag - frag > fs->fs_size)
		err_suj("Out-of-bounds journal block number %jd",
		    blkrec->jb_blkno);
	jblk = blk_lookup(blk, 1);
	/*
	 * Rewrite the record using oldfrags to indicate the offset into
	 * the block.  Leave jb_frags as the actual allocated count.
	 */
	blkrec->jb_blkno -= frag;
	blkrec->jb_oldfrags = frag;
	if (blkrec->jb_oldfrags + blkrec->jb_frags > fs->fs_frag)
		err_suj("Invalid fragment count %d oldfrags %d",
		    blkrec->jb_frags, frag);
	/*
	 * Detect dups.  If we detect a dup we always discard the oldest
	 * record as it is superseded by the new record.  This speeds up
	 * later stages but also eliminates free records which are used
	 * to indicate that the contents of indirects can be trusted.
	 */
	TAILQ_FOREACH(srec, &jblk->sb_recs, sr_next) {
		blkrn = (struct jblkrec *)srec->sr_rec;
		if (blkrn->jb_ino != blkrec->jb_ino ||
		    blkrn->jb_lbn != blkrec->jb_lbn ||
		    blkrn->jb_blkno != blkrec->jb_blkno ||
		    blkrn->jb_frags != blkrec->jb_frags ||
		    blkrn->jb_oldfrags != blkrec->jb_oldfrags)
			continue;
		if (debug)
			printf("Removed dup.\n");
		/* Discard the free which is a dup with an alloc. */
		if (blkrec->jb_op == JOP_FREEBLK)
			return;
		TAILQ_REMOVE(&jblk->sb_recs, srec, sr_next);
		free(srec);
		break;
	}
	srec = suj_alloc(sizeof(*srec));
	srec->sr_rec = (union jrec *)blkrec;
	TAILQ_INSERT_TAIL(&jblk->sb_recs, srec, sr_next);
}

static void
ino_build_trunc(struct jtrncrec *rec)
{
	struct suj_ino *sino;

	if (debug)
		printf("ino_build_trunc: op %d ino %ju, size %jd\n",
		    rec->jt_op, (uintmax_t)rec->jt_ino,
		    (uintmax_t)rec->jt_size);
	if (rec->jt_size < 0 || (uint64_t)rec->jt_size > fs->fs_maxfilesize)
		err_suj("ino_build: bad truncation size %jd",
		    (intmax_t)rec->jt_size);
	sino = ino_lookup(rec->jt_ino, 1);
	if (rec->jt_op == JOP_SYNC) {
		sino->si_trunc = NULL;
		return;
	}
	if (sino->si_trunc == NULL || sino->si_trunc->jt_size > rec->jt_size)
		sino->si_trunc = rec;
}

/*
 * Build up tables of the operations we need to recover.
 */
static void
suj_build(void)
{
	struct suj_seg *seg;
	union jrec *rec;
	int off;
	int i;

	TAILQ_FOREACH(seg, &allsegs, ss_next) {
		if (debug)
			printf("seg %jd has %d records, oldseq %jd.\n",
			    seg->ss_rec.jsr_seq, seg->ss_rec.jsr_cnt,
			    seg->ss_rec.jsr_oldest);
		off = 0;
		rec = (union jrec *)seg->ss_blk;
		for (i = 0; i < seg->ss_rec.jsr_cnt; off += JREC_SIZE, rec++) {
			/* skip the segrec. */
			if ((off % jdevsize) == 0)
				continue;
			switch (rec->rec_jrefrec.jr_op) {
			case JOP_ADDREF:
			case JOP_REMREF:
			case JOP_MVREF:
				ino_append(rec);
				break;
			case JOP_NEWBLK:
			case JOP_FREEBLK:
				blk_build((struct jblkrec *)rec);
				break;
			case JOP_TRUNC:
			case JOP_SYNC:
				ino_build_trunc((struct jtrncrec *)rec);
				break;
			default:
				err_suj("Unknown journal operation %s at %d",
				    JOP_OPTYPE(rec->rec_jrefrec.jr_op), off);
			}
			i++;
		}
	}
}

/*
 * Prune the journal segments to those we care about based on the
 * oldest sequence in the newest segment.  Order the segment list
 * based on sequence number.
 */
static void
suj_prune(void)
{
	struct suj_seg *seg;
	struct suj_seg *segn;
	uint64_t newseq;
	int discard;

	if (debug)
		printf("Pruning up to %jd\n", oldseq);
	/* First free the expired segments. */
	TAILQ_FOREACH_SAFE(seg, &allsegs, ss_next, segn) {
		if (seg->ss_rec.jsr_seq >= oldseq)
			continue;
		TAILQ_REMOVE(&allsegs, seg, ss_next);
		free(seg->ss_blk);
		free(seg);
	}
	/* Next ensure that segments are ordered properly. */
	seg = TAILQ_FIRST(&allsegs);
	if (seg == NULL) {
		if (debug)
			printf("Empty journal\n");
		return;
	}
	newseq = seg->ss_rec.jsr_seq;
	for (;;) {
		seg = TAILQ_LAST(&allsegs, seghd);
		if (seg->ss_rec.jsr_seq >= newseq)
			break;
		TAILQ_REMOVE(&allsegs, seg, ss_next);
		TAILQ_INSERT_HEAD(&allsegs, seg, ss_next);
		newseq = seg->ss_rec.jsr_seq;

	}
	if (newseq != oldseq) {
		TAILQ_FOREACH(seg, &allsegs, ss_next) {
			printf("%jd, ", seg->ss_rec.jsr_seq);
		}
		printf("\n");
		err_suj("Journal file sequence mismatch %jd != %jd",
		    newseq, oldseq);
	}
	/*
	 * The kernel may asynchronously write segments which can create
	 * gaps in the sequence space.  Throw away any segments after the
	 * gap as the kernel guarantees only those that are contiguously
	 * reachable are marked as completed.
	 */
	discard = 0;
	TAILQ_FOREACH_SAFE(seg, &allsegs, ss_next, segn) {
		if (!discard && newseq++ == seg->ss_rec.jsr_seq) {
			jrecs += seg->ss_rec.jsr_cnt;
			jbytes += seg->ss_rec.jsr_blocks * jdevsize;
			continue;
		}
		discard = 1;
		if (debug)
			printf("Journal order mismatch %jd != %jd pruning\n",
			    newseq-1, seg->ss_rec.jsr_seq);
		TAILQ_REMOVE(&allsegs, seg, ss_next);
		free(seg->ss_blk);
		free(seg);
	}
	if (debug)
		printf("Processing journal segments from %jd to %jd\n",
		    oldseq, newseq-1);
}

/*
 * Verify the journal inode before attempting to read records.
 */
static int
suj_verifyino(union dinode *dp)
{

	if (DIP(dp, nlink) != 1) {
		printf("Invalid link count %d for journal inode %ju\n",
		    DIP(dp, nlink), (uintmax_t)sujino);
		return (-1);
	}

	if ((DIP(dp, flags) & (SF_IMMUTABLE | SF_NOUNLINK)) !=
	    (SF_IMMUTABLE | SF_NOUNLINK)) {
		printf("Invalid flags 0x%X for journal inode %ju\n",
		    DIP(dp, flags), (uintmax_t)sujino);
		return (-1);
	}

	if (DIP(dp, mode) != (IFREG | IREAD)) {
		printf("Invalid mode %o for journal inode %ju\n",
		    DIP(dp, mode), (uintmax_t)sujino);
		return (-1);
	}

	if (DIP(dp, size) < SUJ_MIN) {
		printf("Invalid size %jd for journal inode %ju\n",
		    DIP(dp, size), (uintmax_t)sujino);
		return (-1);
	}

	if ((int64_t)DIP(dp, modrev) != fs->fs_mtime) {
		printf("Journal timestamp does not match fs mount time\n");
		return (-1);
	}

	return (0);
}

/*
 * An extent of the journal, in bytes.
 */
struct jextent {
	off_t		je_off;		/* Disk address. */
	off_t		je_len;		/* Length. */
};

static struct jextent *jextents;
static size_t njextents, jextavail;

/*
 * Add a file block from the journal to the extent map.  We can't read
 * each file block individually because the kernel treats it as a circular
 * buffer and segments may span multiple contiguous blocks.
 */
static void
suj_add_block(ino_t ino, daddr_t lbn, daddr_t blk, int frags)
{
	const off_t off = ffs_lfragtosize(fs, blk);
	const off_t len = ffs_lfragtosize(fs, frags);
	struct jextent *jext;

	if (chkrange(blk, frags))
		err_suj("Journal block %jd out of range", (intmax_t)blk);
	if (njextents > 0) {
		jext = &jextents[njextents - 1];
		if (jext->je_off + jext->je_len == off) {
			jext->je_len += len;
			return;
		}
	}
	if (njextents == jextavail) {
		jextavail = jextavail == 0 ? 10 : jextavail * 2;
		jext = realloc(jextents, jextavail * sizeof(*jext));
		if (jext == NULL)
			err_suj("Cannot allocate the journal map");
		jextents = jext;
	}
	jext = &jextents[njextents++];
	jext->je_off = off;
	jext->je_len = len;
}

/*
 * Read records until we exhaust the journal space.  If we find an
 * invalid record we start searching for a valid segment header at the
 * next block.  This is because we don't have a head/tail pointer and
 * must recover the information indirectly.  At the gap between the head
 * and tail we won't necessarily have a valid segment.
 */
static void
suj_read(void)
{
	const size_t bufsize = 1024 * 1024;
	struct jextent *jext;
	struct suj_seg *seg;
	struct jsegrec *rec, *recn;
	char *buf;
	off_t pos;
	size_t resid, off, recsize;
	int i;

	buf = aligned_alloc(DEV_BSIZE, bufsize);
	if (buf == NULL)
		err_suj("Cannot allocate %zu bytes", bufsize);
	for (jext = jextents; jext < jextents + njextents; jext++) {
		for (pos = 0; pos < jext->je_len; pos += off) {
			resid = MIN((off_t)bufsize, jext->je_len - pos);
			suj_pread(buf, resid, jext->je_off + pos);
			/*
			 * A header elsewhere is from a disk with smaller
			 * sectors: we would miss segments.  With larger
			 * ones the counts below do not fit.
			 */
			for (off = 0; off < resid; off += DEV_BSIZE) {
				rec = (struct jsegrec *)(void *)(buf + off);
				if (off % jdevsize != 0 &&
				    rec->jsr_time == fs->fs_mtime)
					err_suj("The journal has another "
					    "sector size");
			}
			for (off = 0; off < resid; off += recsize) {
				rec = (struct jsegrec *)(void *)(buf + off);
				recsize = jdevsize;
				if (rec->jsr_time != fs->fs_mtime ||
				    rec->jsr_cnt == 0)
					continue;
				recsize = rec->jsr_blocks * jdevsize;
				if (recsize == 0 || recsize > resid - off) {
					/*
					 * We may just have run out of
					 * buffer; read again from here.
					 */
					if (recsize != 0 && off != 0 &&
					    recsize <= (size_t)fs->fs_bsize)
						break;
					if (debug)
						printf("Found invalid segsize "
						    "%zu\n", recsize);
					recsize = jdevsize;
					continue;
				}
				if (rec->jsr_cnt > rec->jsr_blocks *
				    (jdevsize / JREC_SIZE - 1))
					err_suj("Invalid record count %u in "
					    "journal segment %ju",
					    rec->jsr_cnt,
					    (uintmax_t)rec->jsr_seq);
				/*
				 * Verify that all blocks in the segment
				 * are present.
				 */
				for (i = 1; i < rec->jsr_blocks; i++) {
					recn = (struct jsegrec *)(void *)
					    (buf + off + i * jdevsize);
					if (recn->jsr_seq != rec->jsr_seq ||
					    recn->jsr_time != rec->jsr_time)
						break;
				}
				if (i < rec->jsr_blocks) {
					if (debug)
						printf("Incomplete record "
						    "%ju (%d)\n",
						    (uintmax_t)rec->jsr_seq, i);
					recsize = i * jdevsize;
					continue;
				}
				seg = suj_alloc(sizeof(*seg));
				seg->ss_blk = suj_alloc(recsize);
				seg->ss_rec = *rec;
				memcpy(seg->ss_blk, rec, recsize);
				if (rec->jsr_oldest > oldseq)
					oldseq = rec->jsr_oldest;
				TAILQ_INSERT_TAIL(&allsegs, seg, ss_next);
			}
		}
	}
	free(buf);
	free(jextents);
	jextents = NULL;
	njextents = jextavail = 0;
	/*
	 * FreeBSD takes this for a file system that was not written to
	 * since it was mounted.  A damaged journal looks the same.
	 */
	if (TAILQ_EMPTY(&allsegs))
		err_suj("No valid segment in the journal");
}

/*
 * Look for the SUJ_FILE in a block of the root directory.
 */
static void
suj_find(ino_t ino, daddr_t lbn, daddr_t blk, int frags)
{
	const int size = ffs_lfragtosize(fs, frags);
	struct bufarea *bp;
	struct direct *dp;
	int off;

	bp = suj_getblk(blk, size);
	for (off = 0; off < size; off += dp->d_reclen) {
		dp = (struct direct *)(void *)(bp->b_un.b_buf + off);
		dir_check(ino, dp, off, size);
		if (dp->d_reclen == 0)
			break;
		if (dp->d_ino != 0 && dp->d_namlen == strlen(SUJ_FILE) &&
		    memcmp(dp->d_name, SUJ_FILE, strlen(SUJ_FILE)) == 0)
			sujino = dp->d_ino;
	}
}

/*
 * Journaled soft updates does not maintain cylinder group summary
 * information during cleanup, so this routine recalculates the summary
 * information in preparation for writing out the cylinder group.
 */
static void
cg_summary(struct cg *cgp)
{
	int32_t fragno, cgbno, maxbno;
	uint8_t *blksfree;
	int blk;
	int i;

	cgp->cg_cs.cs_nbfree = 0;
	cgp->cg_cs.cs_nffree = 0;
	memset(&cgp->cg_frsum, 0, sizeof(cgp->cg_frsum));
	maxbno = ffs_fragstoblks(fs, fs->fs_fpg);
	if (fs->fs_contigsumsize > 0) {
		for (i = 1; i <= fs->fs_contigsumsize; i++)
			cg_clustersum(cgp, 0)[i] = 0;
		memset(cg_clustersfree(cgp, 0), 0, howmany(maxbno, NBBY));
	}
	blksfree = cg_blksfree(cgp, 0);
	for (cgbno = 0; cgbno < maxbno; cgbno++) {
		if (ffs_isfreeblock(fs, blksfree, cgbno))
			continue;
		if (ffs_isblock(fs, blksfree, cgbno)) {
			ffs_clusteracct(fs, cgp, cgbno, 1);
			cgp->cg_cs.cs_nbfree++;
			continue;
		}
		fragno = ffs_blkstofrags(fs, cgbno);
		blk = blkmap(fs, blksfree, fragno);
		ffs_fragacct(fs, blk, cgp->cg_frsum, 1, 0);
		for (i = 0; i < fs->fs_frag; i++)
			if (isset(blksfree, fragno + i))
				cgp->cg_cs.cs_nffree++;
	}
}

static struct suj_cg *
cg_find(int cgx)
{
	struct suj_cg *sc;

	LIST_FOREACH(sc, &cghash[HASH(cgx)], sc_next)
		if (sc->sc_cgx == cgx)
			return sc;
	return NULL;
}

/*
 * The summary of every cylinder group, for the summary area and the
 * superblock.  FreeBSD takes the ones of the groups that the journal does
 * not touch from the summary area, which may be older than the groups.
 */
static struct csum *
suj_csum(struct csum_total *total)
{
	const size_t cgsize = roundup(fs->fs_cgsize, DEV_BSIZE);
	struct csum *cs;
	struct suj_cg *sc;
	struct cg *buf, *cgp;
	int cg;

	if (fs->fs_cssize < 0 ||
	    (size_t)fs->fs_cssize / sizeof(*cs) < (size_t)fs->fs_ncg ||
	    chkrange(fs->fs_csaddr, howmany(fs->fs_cssize, fs->fs_fsize)))
		err_suj("Bad summary area");
	cs = aligned_alloc(DEV_BSIZE, roundup(fs->fs_cssize, fs->fs_fsize));
	buf = aligned_alloc(DEV_BSIZE, cgsize);
	if (cs == NULL || buf == NULL)
		err_suj("Cannot allocate the summary");
	memset(cs, 0, roundup(fs->fs_cssize, fs->fs_fsize));
	memset(total, 0, sizeof(*total));
	for (cg = 0; cg < (int)fs->fs_ncg; cg++) {
		if ((sc = cg_find(cg)) != NULL) {
			cgp = sc->sc_cgp;
			if (sc->sc_dirty) {
				cg_summary(cgp);
				ffs_cg_setckhash(fs, cgp);
			}
		} else {
			cgp = buf;
			suj_pread(cgp, fs->fs_cgsize,
			    ffs_lfragtosize(fs, cgtod(fs, cg)));
			if (!cg_ok(cgp, cg))
				err_suj("Cylinder group %d is damaged", cg);
		}
		cs[cg] = cgp->cg_cs;
		total->cs_ndir += cgp->cg_cs.cs_ndir;
		total->cs_nbfree += cgp->cg_cs.cs_nbfree;
		total->cs_nifree += cgp->cg_cs.cs_nifree;
		total->cs_nffree += cgp->cg_cs.cs_nffree;
	}
	free(buf);
	return cs;
}

/*
 * Two blocks to be written that share a fragment: one of them is stale.
 */
static void
suj_overlap(void)
{
	struct bufarea *bp, *np;
	daddr_t bno;
	int i;

	for (i = 0; i < HASHSIZE; i++)
		for (bp = bufhash[i]; bp != NULL; bp = bp->b_next) {
			if (!bp->b_dirty)
				continue;
			for (bno = bp->b_bno + 1; bno < bp->b_bno +
			    howmany(bp->b_size, fs->fs_fsize); bno++)
				for (np = bufhash[HASH(bno)]; np != NULL;
				    np = np->b_next)
					if (np->b_bno == bno && np->b_dirty)
						err_suj("Block %jd is in use "
						    "twice", (intmax_t)bno);
		}
}

static void
suj_write(const void *buf, size_t size, off_t off)
{

	/* FS_NEEDSFSCK is on the disk by now. */
	if (pwrite(fswritefd, buf, size, off) != (ssize_t)size)
		errexit("cannot write %zu bytes at %jd; run fsck again",
		    size, (intmax_t)off);
	fsmodified = 1;
}

/*
 * Only the superblock; flush() would write the summary as well.
 */
static void
suj_writesb(void)
{
	int force = 0;

	(void)fsync(fswritefd);
	(void)ioctl(fswritefd, DIOCCACHESYNC, &force);
	sbdirty();
	sblk.b_dirty = 0;
	suj_write(sblk.b_un.b_buf, sblk.b_size, (off_t)sblk.b_bno * dev_bsize);
	(void)fsync(fswritefd);
	(void)ioctl(fswritefd, DIOCCACHESYNC, &force);
}

/*
 * Everything went well: write it all.  FS_NEEDSFSCK stands in the
 * superblock meanwhile, since what is on the disk is neither the state
 * the journal describes nor the recovered one until we are done.
 */
static void
suj_commit(void)
{
	struct csum_total total;
	struct csum *cs;
	struct suj_cg *sc;
	struct bufarea *bp;
	int i;

	cs = suj_csum(&total);
	suj_overlap();

	fs->fs_flags |= FS_NEEDSFSCK;
	suj_writesb();
	for (i = 0; i < HASHSIZE; i++) {
		LIST_FOREACH(sc, &cghash[i], sc_next)
			if (sc->sc_dirty)
				suj_write(sc->sc_cgp, fs->fs_cgsize,
				    ffs_lfragtosize(fs, cgtod(fs, sc->sc_cgx)));
		for (bp = bufhash[i]; bp != NULL; bp = bp->b_next)
			if (bp->b_dirty)
				suj_write(bp->b_un.b_buf, bp->b_size,
				    ffs_lfragtosize(fs, bp->b_bno));
	}
	suj_write(cs, roundup(fs->fs_cssize, fs->fs_fsize),
	    ffs_lfragtosize(fs, fs->fs_csaddr));
	free(cs);

	fs->fs_cstotal = total;
	fs->fs_pendinginodes = 0;
	fs->fs_pendingblocks = 0;
	fs->fs_clean = FS_ISCLEAN;
	fs->fs_flags &= ~FS_NEEDSFSCK;
	fs->fs_time = time(NULL);
	/* The journal is of the old fs_mtime, and is not used again. */
	if (fs->fs_mtime < fs->fs_time)
		fs->fs_mtime = fs->fs_time;
	else
		fs->fs_mtime++;
	suj_writesb();
}

/*
 * Free the caches; nothing in them is of use to the full check.
 */
static void
suj_free(void)
{
	struct suj_seg *seg;
	struct suj_cg *sc;
	struct suj_ino *sino;
	struct suj_blk *jblk1;
	struct bufarea *bp;
	int i, j;

	while ((seg = TAILQ_FIRST(&allsegs)) != NULL) {
		TAILQ_REMOVE(&allsegs, seg, ss_next);
		free(seg->ss_blk);
		free(seg);
	}
	for (i = 0; i < HASHSIZE; i++) {
		while ((sc = LIST_FIRST(&cghash[i])) != NULL) {
			LIST_REMOVE(sc, sc_next);
			for (j = 0; j < HASHSIZE; j++) {
				while ((sino = LIST_FIRST(&sc->sc_inohash[j]))
				    != NULL) {
					LIST_REMOVE(sino, si_next);
					free(sino);
				}
				while ((jblk1 = LIST_FIRST(&sc->sc_blkhash[j]))
				    != NULL) {
					LIST_REMOVE(jblk1, sb_next);
					free(jblk1);
				}
			}
			free(sc->sc_cgp);
			free(sc);
		}
		while ((bp = bufhash[i]) != NULL) {
			bufhash[i] = bp->b_next;
			free(bp->b_un.b_buf);
			free(bp);
		}
	}
	lastcg = NULL;
	free(jextents);
	jextents = NULL;
	njextents = jextavail = 0;
}

/*
 * Not inlined: suj_check() calls setjmp(), and what is kept in registers
 * there may be lost when err_suj() gets back to it.
 */
static __noinline int
suj_recover(const char *filesys)
{
	struct suj_dino ip;
	union dinode *jip;
	uint64_t frags;
	int i;

	for (i = 0; i < FSMAXSNAP; i++)
		if (fs->fs_snapinum[i] != 0)
			err_suj("File system has snapshots");
	/*
	 * Search the root directory for the SUJ_FILE.
	 */
	suj_ginode(UFS_ROOTINO, &ip);
	if ((DIP(ip.i_dp, mode) & IFMT) != IFDIR)
		err_suj("Root inode is not a directory");
	(void)ino_visit(ip.i_dp, UFS_ROOTINO, suj_find, 0);
	if (sujino == 0)
		err_suj("No %s in the root directory", SUJ_FILE);
	/*
	 * Fetch the journal inode and verify it.
	 */
	suj_ginode(sujino, &ip);
	jip = ip.i_dp;
	printf("** SU+J Recovering %s\n", filesys);
	if (suj_verifyino(jip) != 0 || (!preen && !reply("USE JOURNAL")))
		return 0;
	/*
	 * Build a list of journal blocks before parsing the available
	 * journal blocks in with suj_read().
	 */
	printf("** Reading %jd byte journal from inode %ju.\n",
	    (intmax_t)DIP(jip, size), (uintmax_t)sujino);
	frags = ino_visit(jip, sujino, suj_add_block, 0);
	if (frags != (uint64_t)ffs_numfrags(fs, DIP(jip, size)))
		err_suj("Sparse journal inode %ju", (uintmax_t)sujino);
	suj_read();

	printf("** Building recovery table.\n");
	suj_prune();
	suj_build();
	cg_apply(cg_build);
	printf("** Resolving unreferenced inode list.\n");
	ino_unlinked();
	printf("** Processing journal entries.\n");
	cg_apply(cg_trunc);
	cg_apply(cg_check_blk);
	cg_apply(cg_adj_blk);
	cg_apply(cg_check_ino);
	if (!preen && !reply("WRITE CHANGES"))
		return 0;
	suj_commit();
	if (jrecs > 0 || jbytes > 0) {
		printf("** %ju journal records in %ju bytes for %ju%% "
		    "utilization\n", (uintmax_t)jrecs, (uintmax_t)jbytes,
		    (uintmax_t)(jrecs * 100 / (jbytes / JREC_SIZE)));
		printf("** Freed %ju inodes (%ju dirs) %ju blocks, and %ju "
		    "frags.\n", (uintmax_t)freeinos, (uintmax_t)freedir,
		    (uintmax_t)freeblocks, (uintmax_t)freefrags);
	}
	return 1;
}

/*
 * Orchestrate the verification of a filesystem via the softupdates journal.
 * Return 1 if the file system is consistent now, or 0, with nothing
 * written, for the full check to be made.
 */
int
suj_check(const char *filesys)
{
	const uint32_t sujfree = sblock->fs_sujfree;
	int done;

	TAILQ_INIT(&allsegs);
	fs = sblock;
	/*
	 * FreeBSD writes the journal in units of the sector size.
	 */
	jdevsize = secsize;
	if (jdevsize < DEV_BSIZE || jdevsize > (size_t)fs->fs_fsize ||
	    !powerof2(jdevsize))
		return 0;
	if (setjmp(jmpbuf) != 0) {
		pwarn("UNEXPECTED SU+J INCONSISTENCY\n");
		done = 0;
	} else
		done = suj_recover(filesys);
	suj_free();
	if (!done) {
		sblock->fs_sujfree = sujfree;
		pwarn("FALLING BACK TO THE FULL CHECK\n");
	}
	return done;
}
