/* As the owner: create a file read-only and write to it through the
 * descriptor the create returned, then set its times to now. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void
show(const char *what, int r)
{
	printf("  %-10s %s\n", what, r < 0 ? strerror(errno) : "ok");
}

int
main(int argc, char **argv)
{
	int fd, r;

	if (argc != 2)
		return 2;
	unlink(argv[1]);
	fd = open(argv[1], O_CREAT | O_EXCL | O_WRONLY, 0444);
	show("create", fd);
	if (fd >= 0) {
		r = (int)write(fd, "x\n", 2);
		if (r >= 0)
			r = fsync(fd);
		show("write", r);
		close(fd);
	}
	show("touch", utimensat(AT_FDCWD, argv[1], NULL, 0));
	return 0;
}
