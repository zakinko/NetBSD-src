/* Open a file over NFS, wait until its ACL has been taken away, then try
 * read, write, truncate and a fresh open through the old descriptor. */
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void
show(const char *what, int r)
{
	printf("  %-10s %s\n", what, r < 0 ? strerror(errno) : "ok");
}

int
main(int argc, char **argv)
{
	char buf[512];
	int fd, fd2;

	if (argc != 3)
		errx(2, "usage: probe file syncdir");
	if ((fd = open(argv[1], O_RDWR | O_DIRECT)) < 0)
		err(1, "open before");
	char p[1024];
	snprintf(p, sizeof p, "%s/ready", argv[2]);
	close(open(p, O_CREAT | O_WRONLY, 0666));
	snprintf(p, sizeof p, "%s/go", argv[2]);
	while (access(p, F_OK) != 0)
		usleep(100000);
	show("read", (int)pread(fd, buf, sizeof buf, 0));
	memset(buf, 'x', sizeof buf);
	int w = (int)pwrite(fd, buf, sizeof buf, 0);
	if (w >= 0)
		w = fsync(fd);
	show("write", w);
	show("truncate", ftruncate(fd, 0));
	fd2 = open(argv[1], O_RDONLY);
	show("new open", fd2);
	return 0;
}
