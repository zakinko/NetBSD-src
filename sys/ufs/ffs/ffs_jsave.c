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
 *
 * NetBSD itself never sets the flags we take as FreeBSD's.
 */

#if HAVE_NBTOOL_CONFIG_H
#include "nbtool_config.h"
#endif

#include <sys/cdefs.h>
__KERNEL_RCSID(0, "$NetBSD$");

#include <sys/param.h>
#if defined(_KERNEL)
#include <sys/systm.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#endif

#include <ufs/ufs/dinode.h>
#include <ufs/ffs/fs.h>
#include <ufs/ffs/ffs_extern.h>

/*
 * Whether a superblock as read from disk is one FreeBSD made.  Soft
 * updates, journaled or not, and check-hashes are FreeBSD's alone.
 */
static bool
ffs_jsave_fbsd(const struct fs *fs)
{

	return (fs->fs_flags & (FS_DOSOFTDEP | FS_SUJ)) != 0 ||
	    ffs_ckhash_present(fs);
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
 * FreeBSD's FS_NFS4ACLS is our FS_DOWAPBL, kept in fs_jsave_flags.  Give
 * it our FS_NFS4ACLS in core so that its ACLs are not ignored; without
 * extended attributes in our sense ffs_acls() then refuses the mount.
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
 * overlay, to tell afterwards which of them FreeBSD has changed.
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
 * Give a superblock just read from disk, in host byte order, our view.
 */
int
ffs_jsave_read(struct fs *fs)
{
	uint32_t flags;
	size_t i;

	if (ffs_jsave_oldlayout(fs))
		return FFS_JSAVE_NONE;
	if (fs->fs_jsave_magic == FS_JSAVE_MAGIC &&
	    (fs->fs_jsave_view & FS_JSAVE_FBSDVIEW) != 0) {
		/*
		 * FreeBSD's fields, written while not clean: only the
		 * FS_DOSOFTDEP that ffs_mount() drops is to be kept.
		 */
		flags = fs->fs_jsave_flags;
		ffs_jsave_keep(fs);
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
			fs->fs_jsave_flags |= fs->fs_flags & FS_DOSOFTDEP;
			memset(&fs->fs_journal_version, 0,
			    sizeof(fs->fs_jsave));
			fs->fs_flags &= ~FS_DOWAPBL;
			ffs_jsave_clear(fs);
			ffs_jsave_acls(fs);
			return FFS_JSAVE_STALE;
		}
		fs->fs_clean = fs->fs_jsave_clean;
		/*
		 * Only we have written since FreeBSD, which then had
		 * neither set: FS_NEEDSFSCK is what ffs_sbupdate() sets
		 * for FreeBSD while we are not clean, and our journal,
		 * not FreeBSD's, keeps the file system consistent.
		 */
		if (fs->fs_flags & FS_SUJ)
			fs->fs_flags &= ~FS_NEEDSFSCK;
		ffs_jsave_acls(fs);
		return FFS_JSAVE_JOURNAL;
	}
	if (!ffs_jsave_fbsd(fs))
		return FFS_JSAVE_NONE;
	ffs_jsave_keep(fs);
	ffs_jsave_clear(fs);
	fs->fs_jsave_magic = FS_JSAVE_MAGIC;
	ffs_jsave_acls(fs);
	return FFS_JSAVE_FBSD;
}

/*
 * Give a copy of the superblock about to be written, in host byte order,
 * the view that belongs on disk.
 */
void
ffs_jsave_write(struct fs *fs)
{
	size_t i;

	if (fs->fs_jsave_magic != FS_JSAVE_MAGIC || ffs_jsave_oldlayout(fs))
		return;
	/* Our FS_NFS4ACLS stands for FreeBSD's, as tunefs -a may change. */
	if (fs->fs_jsave_flags & FS_DOWAPBL) {
		if ((fs->fs_flags & FS_NFS4ACLS) == 0)
			fs->fs_jsave_flags &= ~FS_DOWAPBL;
		fs->fs_flags &= ~FS_NFS4ACLS;
	}
	if (ffs_jsave_journal(fs)) {
		fs->fs_jsave_time = fs->fs_time;
		fs->fs_jsave_clean = fs->fs_clean;
		fs->fs_clean = 0;
		fs->fs_jsave_view = (fs->fs_flags & FS_DOWAPBL) ?
		    FS_JSAVE_WAPBLBIT : 0;
		for (i = 0; i < sizeof(fs->fs_jsave_tag); i++)
			fs->fs_jsave_tag[i] = ffs_jsave_tag(fs, i);
		return;
	}
	memcpy(&fs->fs_journal_version, fs->fs_jsave, sizeof(fs->fs_jsave));
	fs->fs_flags = (fs->fs_flags & ~FS_DOWAPBL) |
	    (fs->fs_jsave_flags & FS_DOWAPBL);
	/* FreeBSD takes any fs_clean but 0, our FS_WASCLEAN too, as clean. */
	if ((fs->fs_clean & FS_ISCLEAN) == 0)
		fs->fs_clean = 0;
	ffs_jsave_clear(fs);
	/*
	 * ffs_mount() drops FS_DOSOFTDEP without FS_SUJ, after which the
	 * next ffs_jsave_read() would not know a file system FreeBSD made
	 * with soft updates alone.  Give it back once clean; while not
	 * clean FreeBSD must check all of it, which it does only without,
	 * so keep our marker and FS_DOSOFTDEP in fs_jsave_flags meanwhile.
	 */
	if ((fs->fs_clean & FS_ISCLEAN) == 0) {
		fs->fs_jsave_view = FS_JSAVE_FBSDVIEW;
		fs->fs_jsave_flags &= FS_DOSOFTDEP;
		memset(fs->fs_jsave, 0, sizeof(fs->fs_jsave));
		return;
	}
	fs->fs_flags |= fs->fs_jsave_flags & FS_DOSOFTDEP;
	fs->fs_jsave_magic = 0;
	fs->fs_jsave_flags = 0;
	memset(fs->fs_jsave, 0, sizeof(fs->fs_jsave));
}
