/*
 * Try a write lock on the first bytes of a file without waiting, as a
 * local process would: exit 0 if granted, 1 if refused.  rangetry FILE
 */
#include <err.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct flock fl;
	int fd;

	if (argc != 2 || (fd = open(argv[1], O_RDWR)) == -1)
		err(2, "rangetry");
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	fl.l_start = 0;
	fl.l_len = 10;
	return fcntl(fd, F_SETLK, &fl) == -1;
}
