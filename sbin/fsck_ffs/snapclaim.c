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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/cdefs.h>
#ifndef lint
__RCSID("$NetBSD$");
#endif /* not lint */

#include <sys/param.h>
#include <sys/stat.h>
#include <sys/time.h>

#include <ufs/ufs/dinode.h>
#include <ufs/ffs/fs.h>
#include <ufs/ffs/ffs_extern.h>

#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "fsck.h"
#include "extern.h"
#include "fsutil.h"

/*
 * A snapshot has no block (0) where it uses the one of the file system, and
 * BLK_NOCOPY where that was free.  When the kernel frees a block, a snapshot
 * that uses it claims it by pointing to the same block number, see
 * ffs_snapblkfree().  The blocks that fsck_ffs is about to free have to be
 * claimed here, or the kernel gives them to somebody else, maybe to a
 * snapshot for a copy, which it cannot handle.
 *
 * One claim is enough if there are more snapshots.  A block that is only
 * partly free is copied when the rest of it is written.
 */

static daddr_t snapclaim_indir(struct inodesc *, daddr_t, int, daddr_t);

/* Return true if the block is free, and the snapshot is to claim it. */
static bool
snapclaim_wanted(struct inodesc *idesc, daddr_t blkno)
{
	char msg[64];
	int i;

	if (chkrange(blkno, sblock->fs_frag))
		return false;
	for (i = 0; i < sblock->fs_frag; i++)
		if (testbmap(blkno + i))
			return false;
	(void)snprintf(msg, sizeof(msg), "FREE BLK(S) USED BY SNAPSHOT I=%llu",
	    (unsigned long long)idesc->id_number);
	if (dofix(idesc, msg) == 0) {
		markclean = 0;
		return false;
	}
	return true;
}

static void
snapclaim_block(daddr_t blkno)
{
	int i;

	for (i = 0; i < sblock->fs_frag; i++)
		setbmap(blkno + i);
	n_blks += sblock->fs_frag;
}

/*
 * Look at the blocks from lbn on that the indirect block at blkno has.
 * Return how many were claimed.
 */
static daddr_t
snapclaim_indir(struct inodesc *idesc, daddr_t blkno, int level, daddr_t lbn)
{
	const daddr_t numblks = ffs_fragstoblks(sblock, sblock->fs_size);
	struct bufarea *bp;
	daddr_t nblk, span, n = 0;
	int i;

	if (chkrange(blkno, sblock->fs_frag))
		return 0;
	for (span = 1, i = 0; i < level; i++)
		span *= FFS_NINDIR(sblock);

	bp = getdatablk(blkno, sblock->fs_bsize);
	if (bp->b_errs == 0) {
		for (i = 0; i < FFS_NINDIR(sblock) && lbn < numblks;
		    i++, lbn += span) {
			if (is_ufs2)
				nblk = iswap64(bp->b_un.b_indir2[i]);
			else
				nblk = iswap32(bp->b_un.b_indir1[i]);
			if (level > 0) {
				n += snapclaim_indir(idesc, nblk, level - 1,
				    lbn);
				continue;
			}
			if (nblk != 0)
				continue;
			nblk = ffs_blkstofrags(sblock, lbn);
			if (!snapclaim_wanted(idesc, nblk))
				continue;
			if (is_ufs2)
				bp->b_un.b_indir2[i] = iswap64(nblk);
			else
				bp->b_un.b_indir1[i] =
				    iswap32((int32_t)nblk);
			dirty(bp);
			snapclaim_block(nblk);
			n++;
		}
	}
	bp->b_flags &= ~B_INUSE;

	return n;
}

/*
 * Claim the free blocks from the beginning of the file system on.  Return
 * how many.
 */
static daddr_t
snapclaim_blks(struct inodesc *idesc, daddr_t numblks)
{
	union dinode *dp;
	daddr_t blkno, lbn, span, n = 0;
	int i;

	dp = ginode(idesc->id_number);
	for (lbn = 0; lbn < UFS_NDADDR && lbn < numblks; lbn++) {
		blkno = ffs_blkstofrags(sblock, lbn);
		if (DIP(dp, db[lbn]) != 0 || !snapclaim_wanted(idesc, blkno))
			continue;
		if (is_ufs2)
			dp->dp2.di_db[lbn] = iswap64(blkno);
		else
			dp->dp1.di_db[lbn] = iswap32((int32_t)blkno);
		inodirty();
		snapclaim_block(blkno);
		n++;
	}
	for (span = 1, i = 0; i < UFS_NIADDR && lbn < numblks; i++) {
		if (is_ufs2)
			blkno = iswap64(dp->dp2.di_ib[i]);
		else
			blkno = iswap32(dp->dp1.di_ib[i]);
		span *= FFS_NINDIR(sblock);
		n += snapclaim_indir(idesc, blkno, i, lbn);
		lbn += span;
	}

	return n;
}

static void
snapclaim_inode(ino_t inum)
{
	struct inodesc idesc;
	union dinode *dp;
	int64_t blocks;
	daddr_t n;

	if (inum < UFS_ROOTINO || inum > maxino ||
	    inoinfo(inum)->ino_state != FSTATE)
		return;
	dp = ginode(inum);
	if ((iswap32(DIP(dp, flags)) & SF_SNAPSHOT) == 0)
		return;

	memset(&idesc, 0, sizeof(idesc));
	idesc.id_type = SNAP;
	idesc.id_number = inum;
	idesc.id_fix = DONTKNOW;
	n = snapclaim_blks(&idesc, ffs_fragstoblks(sblock, sblock->fs_size));
	if (n == 0)
		return;

	dp = ginode(inum);
	n *= btodb(sblock->fs_bsize);
	if (is_ufs2) {
		blocks = iswap64(dp->dp2.di_blocks);
		dp->dp2.di_blocks = iswap64(blocks + n);
	} else {
		blocks = iswap32(dp->dp1.di_blocks);
		dp->dp1.di_blocks = iswap32((int32_t)(blocks + n));
	}
	inodirty();
}

void
snapclaim(void)
{
	int i;

	if (doswap)
		return;		/* converted the byte order, run fsck again */

	for (i = 0; i < FSMAXSNAP && sblock->fs_snapinum[i] != 0; i++)
		snapclaim_inode(sblock->fs_snapinum[i]);
}
