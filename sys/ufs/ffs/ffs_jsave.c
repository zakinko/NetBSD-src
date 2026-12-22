/*	$NetBSD$	*/

/*-
 * Copyright (c) 2026 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Showta Ishizaki.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * The journal of a file system that FreeBSD made.
 *
 * Our fs_journal_version .. fs_journallocs[3] are FreeBSD's fs_unrefs,
 * fs_providersize, fs_metaspace, fs_save_maxfilesize and fs_sparecon64[0],
 * and our FS_DOWAPBL is its FS_NFS4ACLS.  FreeBSD places data blocks
 * by fs_metaspace and grows the file system by fs_providersize, so they
 * must not be left as our journal locators.
 *
 * In core, such a superblock always has our view: FreeBSD's bytes and
 * bit are in fs_jsave and fs_jsave_flags, and fs_jsave_magic says so.
 * On disk it has FreeBSD's view whenever there is no journal, which
 * is after every unmount, and ours while there is one.  While it has
 * ours, fs_clean is 0 on disk and ours is in fs_jsave_clean, so that
 * FreeBSD, if started before us after a crash, checks all of it rather
 * than taking the file system as clean, and fs_jsave_time is the
 * fs_time we wrote, so that we notice when FreeBSD has written since,
 * and do not replay a journal that is older than what is on disk.
 * fs_time counts seconds, so a write by FreeBSD in the very second of our
 * last one is not noticed; FreeBSD has nothing finer in the superblock.
 *
 * Our writes are not ordered as soft updates would order them, so the
 * file system has FS_DOSOFTDEP clear on disk while it is not clean:
 * with it, fsck -p of either system would trust the inode maps, which
 * may be behind, instead of looking at every inode.  fs_jsave_flags says
 * whether it was set, and it goes back once the file system is clean.
 * FS_SUJ alone does not tell: FreeBSD's tunefs -n disable leaves it.
 *
 * NetBSD itself never sets what we take as FreeBSD's, see
 * ffs_jsave_fbsd().
 */

#if HAVE_NBTOOL_CONFIG_H
#include "nbtool_config.h"
#endif

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD$");

#include <sys/param.h>
#include <sys/stat.h>
#if defined(_KERNEL)
#include <sys/systm.h>
#include <sys/vnode.h>
#include <sys/mount.h>
#include <sys/wapbl.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#define FFS_EI /* always include byteswapped filesystems support */
#endif

#include <ufs/ufs/dinode.h>
#include <ufs/ufs/ufs_bswap.h>
#include <ufs/ufs/ufs_wapbl.h>
#include <ufs/ffs/fs.h>
#include <ufs/ffs/ffs_extern.h>

/*
 * Whether a superblock as read from disk is one FreeBSD made.  Journaled
 * soft updates and check-hashes are FreeBSD's alone.  Its newfs sets
 * fs_providersize, which is our fs_journallocs[0], 0 unless there is a
 * journal.  FS_DOSOFTDEP may also be left from our own soft updates,
 * which NetBSD 5 was the last to have.  FreeBSD's ffs_mountfs() sets
 * fs_mtime on every read-write mount, which we leave 0 without FS_SUJ.
 * fs_mtime alone does not count: FreeBSD may just have mounted ours.
 */
static bool
ffs_jsave_fbsd(const struct fs *fs)
{

	if ((fs->fs_flags & FS_SUJ) != 0 || ffs_ckhash_present(fs))
		return true;
	if (fs->fs_journal_version == 0 && fs->fs_journallocs[0] != 0)
		return true;
	return (fs->fs_flags & FS_DOSOFTDEP) != 0 && fs->fs_mtime != 0;
}

/*
 * In the old UFS1 superblock layout these places are the rotational
 * tables, and there is no journal.
 */
static bool
ffs_jsave_oldlayout(const struct fs *fs)
{

	return fs->fs_magic == FS_UFS1_MAGIC &&
	    (fs->fs_old_flags & FS_FLAGS_UPDATED) == 0;
}

/*
 * Whether our journal fields are in use: a journal, or only a request
 * for one from tunefs -l.
 */
int
ffs_jsave_journal(const struct fs *fs)
{
	const uint8_t *p = (const uint8_t *)&fs->fs_journal_version;
	size_t i;

	if (fs->fs_flags & FS_DOWAPBL)
		return true;
	for (i = 0; i < sizeof(fs->fs_jsave); i++)
		if (p[i] != 0)
			return true;
	return false;
}

/* Whether there is a journal, as opposed to a request for one. */
int
ffs_jsave_haslog(const struct fs *fs)
{

	return (fs->fs_flags & FS_DOWAPBL) != 0 || fs->fs_journal_version != 0;
}

/*
 * Whether our journal fields hold a journal that a kernel without this
 * file wrote over FreeBSD's fields.  FreeBSD keeps 0 in its
 * fs_sparecon64[0], our locator of the log inode, and fs_unrefs, our
 * fs_journal_version and the rest, is 0 when it is clean and a count of
 * inodes otherwise, never a version and location in its low bytes along
 * with a sane block size or inode.
 */
static bool
ffs_jsave_oldlog(const struct fs *fs)
{
	uint64_t blksz;

	if (fs->fs_journal_version != UFS_WAPBL_VERSION ||
	    fs->fs_journal_reserved[0] != 0 || fs->fs_journal_reserved[1] != 0)
		return false;
	switch (fs->fs_journal_location) {
	case UFS_WAPBL_JOURNALLOC_IN_FILESYSTEM:
		return fs->fs_journallocs[UFS_WAPBL_INFS_INO] != 0;
	case UFS_WAPBL_JOURNALLOC_END_PARTITION:
		blksz = fs->fs_journallocs[UFS_WAPBL_EPART_BLKSZ];
		return blksz >= DEV_BSIZE && blksz <= MAXBSIZE &&
		    powerof2(blksz);
	default:
		return false;
	}
}

/*
 * FreeBSD's FS_NFS4ACLS is our FS_DOWAPBL, kept in fs_jsave_flags.  Give
 * it our FS_NFS4ACLS in core so that its ACLs are not ignored; where we
 * cannot use its extended attributes ffs_acls() then refuses the mount.
 */
static void
ffs_jsave_acls(struct fs *fs)
{

	if (fs->fs_jsave_flags & FS_DOWAPBL)
		fs->fs_flags |= FS_NFS4ACLS;
}

/* Keep FreeBSD's fields and bit, as on disk, in fs_jsave. */
static void
ffs_jsave_keep(struct fs *fs)
{

	memcpy(fs->fs_jsave, &fs->fs_journal_version, sizeof(fs->fs_jsave));
	memset(&fs->fs_journal_version, 0, sizeof(fs->fs_jsave));
	fs->fs_jsave_flags = fs->fs_flags & (FS_DOWAPBL | FS_DOSOFTDEP);
	fs->fs_flags &= ~FS_DOWAPBL;
}

/* Our fs_jsave_* other than the saved fields themselves. */
static void
ffs_jsave_clear(struct fs *fs)
{

	fs->fs_jsave_time = 0;
	fs->fs_jsave_clean = 0;
	fs->fs_jsave_view = 0;
	memset(fs->fs_jsave_tag, 0, sizeof(fs->fs_jsave_tag));
}

/*
 * A tag of each of the five 8-byte fields that our journal fields
 * overlay, to tell afterwards which of them FreeBSD has changed.  There is
 * room for 8 bits each: one change in 256 goes unnoticed, and the value
 * from before our journal is then the one that is kept.
 */
static uint8_t
ffs_jsave_tag(const struct fs *fs, size_t i)
{
	const uint8_t *p = (const uint8_t *)&fs->fs_journal_version + i * 8;
	uint8_t t = 0x5a;
	size_t j;

	for (j = 0; j < 8; j++)
		t = (uint8_t)((t << 1 | t >> 7) ^ p[j]);
	return t;
}

__CTASSERT(sizeof(((struct fs *)0)->fs_jsave) ==
    8 * sizeof(((struct fs *)0)->fs_jsave_tag));

/*
 * Whether iblk, the block of the inode that fs names as the one of the log
 * in the file system, has it as such: allocated, SF_LOG, starting where
 * the log does and as large.
 */
int
ffs_infs_log_ok(const struct fs *fs, const void *iblk, int needswap)
{
	const uint64_t ino = fs->fs_journallocs[UFS_WAPBL_INFS_INO];
	const uint64_t blksz = fs->fs_journallocs[UFS_WAPBL_INFS_BLKSZ];
	const struct ufs1_dinode *dp1;
	const struct ufs2_dinode *dp2;
	uint64_t addr, size;
	uint32_t flags;
	uint16_t mode;

	if (fs->fs_magic == FS_UFS1_MAGIC) {
		dp1 = (const struct ufs1_dinode *)iblk + ino_to_fsbo(fs, ino);
		mode = ufs_rw16(dp1->di_mode, needswap);
		flags = ufs_rw32(dp1->di_flags, needswap);
		size = ufs_rw64(dp1->di_size, needswap);
		addr = ufs_rw32(dp1->di_db[0], needswap);
	} else {
		dp2 = (const struct ufs2_dinode *)iblk + ino_to_fsbo(fs, ino);
		mode = ufs_rw16(dp2->di_mode, needswap);
		flags = ufs_rw32(dp2->di_flags, needswap);
		size = ufs_rw64(dp2->di_size, needswap);
		addr = ufs_rw64(dp2->di_db[0], needswap);
	}
	return (mode & IFMT) == IFREG && (flags & SF_LOG) != 0 &&
	    blksz != 0 && addr != 0 &&
	    addr * fs->fs_fsize / blksz ==
	    fs->fs_journallocs[UFS_WAPBL_INFS_ADDR] &&
	    fs->fs_journallocs[UFS_WAPBL_INFS_COUNT] <= size / blksz;
}

/*
 * Give a superblock just read from disk, in host byte order, our view.
 */
int
ffs_jsave_read(struct fs *fs)
{
	uint8_t req[sizeof(fs->fs_jsave)];
	uint32_t flags;
	size_t i;

	if (ffs_jsave_oldlayout(fs))
		return FFS_JSAVE_NONE;
	if (fs->fs_jsave_magic == FS_JSAVE_MAGIC &&
	    (fs->fs_jsave_view & (FS_JSAVE_FBSDVIEW | FS_JSAVE_REQUEST)) != 0) {
		/*
		 * FreeBSD's fields, written while not clean or with only
		 * a request for a log in fs_jsave: only the FS_DOSOFTDEP
		 * that we clear on disk is to be kept, as long as nobody
		 * has written since.  FreeBSD writes another fs_time, and
		 * its fsck and tunefs leave fs_clean set: then the bit on
		 * disk is the one that counts, or we would undo a tunefs
		 * -n disable.
		 */
		if (fs->fs_jsave_view & FS_JSAVE_REQUEST)
			memcpy(req, fs->fs_jsave, sizeof(req));
		else
			memset(req, 0, sizeof(req));
		flags = 0;
		if ((fs->fs_jsave_view & FS_JSAVE_FBSDVIEW) != 0 &&
		    fs->fs_clean == 0 && fs->fs_jsave_time == fs->fs_time)
			flags = fs->fs_jsave_flags;
		ffs_jsave_keep(fs);
		memcpy(&fs->fs_journal_version, req, sizeof(req));
		fs->fs_jsave_flags |= flags & FS_DOSOFTDEP;
		ffs_jsave_clear(fs);
		ffs_jsave_acls(fs);
		return FFS_JSAVE_FBSD;
	}
	if (fs->fs_jsave_magic == FS_JSAVE_MAGIC) {
		if (fs->fs_jsave_time != fs->fs_time) {
			/*
			 * FreeBSD has written since our journal, which it
			 * does not know: what the journal holds is older
			 * than what is on disk.  Forget it, and leave
			 * fs_clean as FreeBSD left it.  FreeBSD took our
			 * fields and bit for its own: where it has changed
			 * one since, its value is the one to keep, and
			 * otherwise what we kept in fs_jsave.
			 */
			for (i = 0; i < sizeof(fs->fs_jsave_tag); i++)
				if (ffs_jsave_tag(fs, i) != fs->fs_jsave_tag[i])
					memcpy(fs->fs_jsave + i * 8,
					    (uint8_t *)&fs->fs_journal_version +
					    i * 8, 8);
			if (((fs->fs_flags & FS_DOWAPBL) != 0) !=
			    ((fs->fs_jsave_view & FS_JSAVE_WAPBLBIT) != 0))
				fs->fs_jsave_flags =
				    (fs->fs_jsave_flags & ~FS_DOWAPBL) |
				    (fs->fs_flags & FS_DOWAPBL);
			fs->fs_jsave_flags =
			    (fs->fs_jsave_flags & ~FS_DOSOFTDEP) |
			    (fs->fs_flags & FS_DOSOFTDEP);
			memset(&fs->fs_journal_version, 0,
			    sizeof(fs->fs_jsave));
			fs->fs_flags &= ~FS_DOWAPBL;
			ffs_jsave_clear(fs);
			ffs_jsave_acls(fs);
			return FFS_JSAVE_STALE;
		}
		fs->fs_clean = fs->fs_jsave_clean;
		/*
		 * Only we have written since FreeBSD: FS_NEEDSFSCK is
		 * what ffs_sbupdate() sets for FreeBSD while we are not
		 * clean, and our journal, not FreeBSD's, keeps the file
		 * system consistent.  If it was not clean to begin with,
		 * FS_NEEDSFSCK may be FreeBSD's and stays.
		 */
		fs->fs_flags &= ~FS_DOSOFTDEP;
		if (fs->fs_clean != 0)
			fs->fs_flags &= ~FS_NEEDSFSCK;
		ffs_jsave_acls(fs);
		return FFS_JSAVE_JOURNAL;
	}
	if (!ffs_jsave_fbsd(fs))
		return FFS_JSAVE_NONE;
	if (ffs_jsave_oldlog(fs)) {
		/*
		 * FreeBSD's fields are gone, and 0 in each is what it
		 * takes as unset, so that is what goes back.  FS_DOWAPBL,
		 * if set, is the journal's, not FreeBSD's FS_NFS4ACLS.
		 */
		memset(fs->fs_jsave, 0, sizeof(fs->fs_jsave));
		fs->fs_jsave_flags = fs->fs_flags & FS_DOSOFTDEP;
		ffs_jsave_clear(fs);
		fs->fs_jsave_magic = FS_JSAVE_MAGIC;
		return FFS_JSAVE_OLDLOG;
	}
	ffs_jsave_keep(fs);
	ffs_jsave_clear(fs);
	fs->fs_jsave_magic = FS_JSAVE_MAGIC;
	ffs_jsave_acls(fs);
	return FFS_JSAVE_FBSD;
}

/* Keep a request for a log, if any, in fs_jsave of a FreeBSD view. */
static void
ffs_jsave_putreq(struct fs *fs, bool req, const uint8_t *reqb)
{

	if (req) {
		memcpy(fs->fs_jsave, reqb, sizeof(fs->fs_jsave));
		fs->fs_jsave_view |= FS_JSAVE_REQUEST;
	} else
		memset(fs->fs_jsave, 0, sizeof(fs->fs_jsave));
}

/*
 * Give a copy of the superblock about to be written, in host byte order,
 * the view that belongs on disk.
 */
void
ffs_jsave_write(struct fs *fs)
{
	uint8_t reqb[sizeof(fs->fs_jsave)];
	size_t i;
	bool req;

	if (fs->fs_jsave_magic != FS_JSAVE_MAGIC || ffs_jsave_oldlayout(fs))
		return;
	/* Our FS_NFS4ACLS stands for FreeBSD's, as tunefs -a may change. */
	if (fs->fs_flags & FS_NFS4ACLS)
		fs->fs_jsave_flags |= FS_DOWAPBL;
	else
		fs->fs_jsave_flags &= ~FS_DOWAPBL;
	fs->fs_flags &= ~FS_NFS4ACLS;
	if (ffs_jsave_haslog(fs)) {
		fs->fs_jsave_time = fs->fs_time;
		fs->fs_jsave_clean = fs->fs_clean;
		fs->fs_clean = 0;
		fs->fs_jsave_view = (fs->fs_flags & FS_DOWAPBL) ?
		    FS_JSAVE_WAPBLBIT : 0;
		for (i = 0; i < sizeof(fs->fs_jsave_tag); i++)
			fs->fs_jsave_tag[i] = ffs_jsave_tag(fs, i);
		fs->fs_flags &= ~FS_DOSOFTDEP;
		return;
	}
	/*
	 * A request from tunefs -l, without a log yet, would put the size
	 * of the log in FreeBSD's fs_metaspace, which FreeBSD refuses when
	 * it is over half a cylinder group: keep it in fs_jsave instead.
	 */
	req = ffs_jsave_journal(fs);
	memcpy(reqb, &fs->fs_journal_version, sizeof(reqb));
	memcpy(&fs->fs_journal_version, fs->fs_jsave, sizeof(fs->fs_jsave));
	fs->fs_flags = (fs->fs_flags & ~FS_DOWAPBL) |
	    (fs->fs_jsave_flags & FS_DOWAPBL);
	/* FreeBSD takes any fs_clean but 0, our FS_WASCLEAN too, as clean. */
	if ((fs->fs_clean & FS_ISCLEAN) == 0)
		fs->fs_clean = 0;
	ffs_jsave_clear(fs);
	/*
	 * Without FS_DOSOFTDEP the next ffs_jsave_read() might not know
	 * a file system FreeBSD made with soft updates alone, so keep our
	 * marker, and FS_DOSOFTDEP in fs_jsave_flags, while not clean.
	 */
	if ((fs->fs_clean & FS_ISCLEAN) == 0) {
		fs->fs_jsave_view = FS_JSAVE_FBSDVIEW;
		fs->fs_jsave_time = fs->fs_time;
		fs->fs_jsave_flags &= FS_DOSOFTDEP;
		ffs_jsave_putreq(fs, req, reqb);
		fs->fs_flags &= ~FS_DOSOFTDEP;
		return;
	}
	fs->fs_flags |= fs->fs_jsave_flags & FS_DOSOFTDEP;
	fs->fs_jsave_flags = 0;
	if (!req)
		fs->fs_jsave_magic = 0;
	ffs_jsave_putreq(fs, req, reqb);
}
