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
 * A log that is older than the file system, because a system that does not
 * know the log wrote to it, must not be replayed.
 */

#include <atf-c.h>

#include <sys/types.h>
#include <sys/mount.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <ufs/ufs/ufsmount.h>
#include <ufs/ffs/fs.h>

#include <rump/rump.h>
#include <rump/rump_syscalls.h>

#include "h_macros.h"

#define	IMG	"ffs.img"
#define	MNT	"/mp"

static struct ufs_args args = { .fspec = __UNCONST("/diskdev") };

/* What the callback returns, from a rump kernel that is then just gone. */
static int
in_rump(int (*func)(void))
{
	int status;
	pid_t pid;

	ATF_REQUIRE((pid = fork()) != -1);
	if (pid == 0) {
		rump_init();
		if (rump_pub_etfs_register("/diskdev", IMG, RUMP_ETFS_BLK) ||
		    rump_sys_mkdir(MNT, 0777) == -1)
			err(255, "setup");
		_exit((*func)());
	}
	ATF_REQUIRE_EQ(waitpid(pid, &status, 0), pid);
	ATF_REQUIRE_MSG(WIFEXITED(status), "status %#x", status);
	return WEXITSTATUS(status);
}

static int
domount(int flags)
{

	return rump_sys_mount(MOUNT_FFS, MNT, flags, &args,
	    sizeof(args)) == -1 ? errno : 0;
}

/* Leave a log that is still to be replayed. */
static int
use_and_crash(void)
{
	int error, i;
	char name[32];

	if ((error = domount(MNT_LOG)) != 0)
		return error;
	for (i = 0; i < 20; i++) {
		snprintf(name, sizeof(name), MNT "/%d", i);
		if (rump_sys_mkdir(name, 0777) == -1)
			return errno;
	}
	rump_sys_sync();
	return 0;
}

static int
mount_rw(void)
{
	int error;

	if ((error = domount(0)) != 0)
		return error;
	return rump_sys_unmount(MNT, 0) == -1 ? errno : 0;
}

static int
mount_ro_then_rw(void)
{
	int error;

	if ((error = domount(MNT_RDONLY)) != 0 ||
	    (error = domount(MNT_UPDATE)) != 0)
		return error;
	return rump_sys_unmount(MNT, 0) == -1 ? errno : 0;
}

/* Go on without the old log, and crash.  The mount writes the superblock. */
static int
force_and_crash(void)
{
	int error;

	if ((error = domount(MNT_FORCE)) != 0)
		return error;
	return rump_sys_mkdir(MNT "/force", 0777) == -1 ? errno : 0;
}

/* The same with a log of our own, that is still to be replayed. */
static int
force_log_and_crash(void)
{
	int error;

	if ((error = domount(MNT_FORCE | MNT_LOG)) != 0)
		return error;
	if (rump_sys_mkdir(MNT "/force", 0777) == -1)
		return errno;
	rump_sys_sync();
	return 0;
}

static int
mount_rw_and_look(void)
{
	int error;

	if ((error = domount(0)) != 0)
		return error;
	if (rump_sys_rmdir(MNT "/force") == -1)
		return errno;
	return rump_sys_unmount(MNT, 0) == -1 ? errno : 0;
}

static void
sb_io(int level, struct fs *fs, bool dowrite)
{
	static union {
		struct fs fs;
		char buf[SBLOCKSIZE];
	} u;
	off_t off = level == 1 ? SBLOCK_UFS1 : SBLOCK_UFS2;
	int fd;

	RL(fd = open(IMG, O_RDWR));
	ATF_REQUIRE_EQ(pread(fd, &u, sizeof(u), off), (ssize_t)sizeof(u));
	if (dowrite) {
		u.fs = *fs;
		ATF_REQUIRE_EQ(pwrite(fd, &u, sizeof(u), off),
		    (ssize_t)sizeof(u));
	} else
		*fs = u.fs;
	RL(close(fd));
}

static void
make_fs(int level)
{
	char cmd[128];

	snprintf(cmd, sizeof(cmd), "newfs -F -O%d -s 40000 " IMG " >/dev/null",
	    level);
	ATF_REQUIRE_EQ(system(cmd), 0);
}

static void
stale(int level, void (*change)(struct fs *))
{
	struct fs fs;

	make_fs(level);
	ATF_REQUIRE_EQ(in_rump(use_and_crash), 0);
	sb_io(level, &fs, false);
	ATF_REQUIRE(fs.fs_flags & FS_DOWAPBL);
	(*change)(&fs);
	sb_io(level, &fs, true);

	ATF_CHECK_EQ(in_rump(mount_rw), EFTYPE);
	ATF_CHECK_EQ(in_rump(mount_ro_then_rw), EFTYPE);
	/* fsck_ffs -p must not stop at the log, but check everything. */
	ATF_CHECK_EQ(system("fsck_ffs -p -F " IMG), 0);
	ATF_CHECK_EQ(in_rump(mount_rw), 0);
}

/* A read/write mount somewhere else, FreeBSD and OpenBSD: */
static void
set_time(struct fs *fs)
{

	fs->fs_time++;
}

static void
set_clean(struct fs *fs)
{

	fs->fs_clean = FS_ISCLEAN;
}

/* Linux and DragonFly: */
static void
set_old_time(struct fs *fs)
{

	fs->fs_old_time++;
}

#define	STALE(name, level, change)					\
ATF_TC(name);								\
ATF_TC_HEAD(name, tc)							\
{									\
									\
	atf_tc_set_md_var(tc, "descr", "a log is not replayed after "	\
	    #change "() in UFS" #level);				\
	atf_tc_set_md_var(tc, "require.progs", "newfs fsck_ffs");	\
}									\
ATF_TC_BODY(name, tc)							\
{									\
									\
	stale(level, change);						\
}

STALE(time_v1, 1, set_time)
STALE(clean_v1, 1, set_clean)
STALE(old_time_v1, 1, set_old_time)
STALE(time_v2, 2, set_time)
STALE(clean_v2, 2, set_clean)
STALE(old_time_v2, 2, set_old_time)

ATF_TC(force);
ATF_TC_HEAD(force, tc)
{

	atf_tc_set_md_var(tc, "descr", "a stale log is not replayed after a "
	    "forced mount either, but the log of that mount is");
	atf_tc_set_md_var(tc, "require.progs", "newfs");
}
ATF_TC_BODY(force, tc)
{
	struct fs fs;
	int level;

	for (level = 1; level <= 2; level++) {
		make_fs(level);
		ATF_REQUIRE_EQ(in_rump(use_and_crash), 0);
		sb_io(level, &fs, false);
		set_time(&fs);
		sb_io(level, &fs, true);

		ATF_REQUIRE_EQ(in_rump(force_and_crash), 0);
		sb_io(level, &fs, false);
		ATF_CHECK_EQ(fs.fs_flags & FS_DOWAPBL, 0);
		ATF_CHECK_EQ(in_rump(mount_rw), 0);

		/* That directory may be there or not, start again. */
		make_fs(level);
		ATF_REQUIRE_EQ(in_rump(use_and_crash), 0);
		sb_io(level, &fs, false);
		set_time(&fs);
		sb_io(level, &fs, true);

		ATF_REQUIRE_EQ(in_rump(force_log_and_crash), 0);
		sb_io(level, &fs, false);
		ATF_CHECK(fs.fs_flags & FS_DOWAPBL);
		ATF_CHECK_EQ(in_rump(mount_rw_and_look), 0);
	}
}

ATF_TC(own);
ATF_TC_HEAD(own, tc)
{

	atf_tc_set_md_var(tc, "descr", "our own log is replayed");
	atf_tc_set_md_var(tc, "require.progs", "newfs");
}
ATF_TC_BODY(own, tc)
{
	struct fs fs;
	int level;

	for (level = 1; level <= 2; level++) {
		make_fs(level);
		ATF_REQUIRE_EQ(in_rump(use_and_crash), 0);
		ATF_CHECK_EQ(in_rump(level == 1 ? mount_rw : mount_ro_then_rw),
		    0);
		sb_io(level, &fs, false);
		ATF_CHECK_EQ(fs.fs_clean, FS_ISCLEAN);
	}
}

ATF_TC(unclean);
ATF_TC_HEAD(unclean, tc)
{

	atf_tc_set_md_var(tc, "descr", "replaying the log does not mark a "
	    "file system clean that was not clean before the log");
	atf_tc_set_md_var(tc, "require.progs", "newfs");
}
ATF_TC_BODY(unclean, tc)
{
	struct fs fs;
	int i;

	for (i = 0; i < 2; i++) {
		make_fs(2);
		sb_io(2, &fs, false);
		fs.fs_clean = 0;
		sb_io(2, &fs, true);
		ATF_REQUIRE_EQ(in_rump(use_and_crash), 0);
		ATF_CHECK_EQ(in_rump(i == 0 ? mount_rw : mount_ro_then_rw), 0);
		sb_io(2, &fs, false);
		ATF_CHECK_EQ(fs.fs_clean, 0);
	}
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, time_v1);
	ATF_TP_ADD_TC(tp, clean_v1);
	ATF_TP_ADD_TC(tp, old_time_v1);
	ATF_TP_ADD_TC(tp, time_v2);
	ATF_TP_ADD_TC(tp, clean_v2);
	ATF_TP_ADD_TC(tp, old_time_v2);
	ATF_TP_ADD_TC(tp, force);
	ATF_TP_ADD_TC(tp, own);
	ATF_TP_ADD_TC(tp, unclean);

	return atf_no_error();
}
