/*
 * Try a write lock on the first bytes of a file without waiting, as a
 * local process would: exit 0 if granted, 1 if refused.  With SECONDS,
 * hold it that long first.  rangetry FILE [SECONDS]
 */
#include <err.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct flock fl;
	int fd;

	if (argc < 2 || argc > 3 || (fd = open(argv[1], O_RDWR)) == -1)
		err(2, "rangetry");
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	fl.l_start = 0;
	fl.l_len = 10;
	if (fcntl(fd, F_SETLK, &fl) == -1)
		return 1;
	if (argc == 3)
		sleep(atoi(argv[2]));
	return 0;
}
