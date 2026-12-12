/*
 * Whether a lock of anyone's covers the file, without taking one:
 * F_GETLK for the whole file.  Exit 0 if one does, 1 if none.
 * rangeget FILE
 */
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct flock fl;
	int fd;

	if (argc != 2 || (fd = open(argv[1], O_RDWR)) == -1)
		err(2, "rangeget");
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	if (fcntl(fd, F_GETLK, &fl) == -1)
		err(2, "F_GETLK");
	if (fl.l_type == F_UNLCK)
		return 1;
	printf("held by pid %d, type %d, %lld+%lld\n", (int)fl.l_pid,
	    fl.l_type, (long long)fl.l_start, (long long)fl.l_len);
	return 0;
}
