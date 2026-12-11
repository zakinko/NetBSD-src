/*
 * Time stat(2), open(2)+close(2) and create+unlink in one directory,
 * to see what judging a file by its directory's ACL costs.
 * usage: aclscope-bench <dir> <nfiles> <rounds> stat|open|create
 * Prints nanoseconds per operation.
 */
#include <sys/stat.h>
#include <err.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct timespec t0, t1;
	struct stat st;
	char path[1024];
	long n, r, i, j, ops = 0;
	int fd;

	if (argc != 5)
		errx(2, "usage: dir nfiles rounds stat|open|create");
	n = atol(argv[2]);
	r = atol(argv[3]);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	for (j = 0; j < r; j++) {
		for (i = 0; i < n; i++) {
			if (strcmp(argv[4], "create") == 0)
				snprintf(path, sizeof (path), "%s/c%ld.%ld",
				    argv[1], j, i);
			else
				snprintf(path, sizeof (path), "%s/f%ld",
				    argv[1], i);
			if (strcmp(argv[4], "stat") == 0) {
				if (stat(path, &st) != 0)
					err(1, "stat %s", path);
			} else if (strcmp(argv[4], "open") == 0) {
				if ((fd = open(path, O_RDONLY)) < 0)
					err(1, "open %s", path);
				close(fd);
			} else {
				if ((fd = open(path, O_CREAT | O_EXCL |
				    O_WRONLY, 0644)) < 0)
					err(1, "create %s", path);
				close(fd);
				if (unlink(path) != 0)
					err(1, "unlink %s", path);
			}
			ops++;
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("%.0f\n", ((t1.tv_sec - t0.tv_sec) * 1e9 +
	    (t1.tv_nsec - t0.tv_nsec)) / ops);
	return (0);
}
