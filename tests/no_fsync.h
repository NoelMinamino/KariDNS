#ifndef NO_FSYNC_H
#define NO_FSYNC_H
/*
 * no_fsync.h - for a test of the control channel, or of what the server has from it: nothing waits for the real disk.  They write a file to the disk before each handshake, each change of a key and each answer of root, and one
 * fsync() took up to 8 s on a host whose disk had other work: an enrollment has six and more of them, and no limit of a test is right for that.  What is written is there for every other process all the
 * same, also when one of them is killed.  Instead of those of the C library, so it holds for everything that the program is made of; one that fails, or is slow, is made by the test itself.
 */
#include <unistd.h>

int fsync(int fd) { return fd < 0 ? -1 : 0; }
#ifndef __APPLE__                                /* (kari_fdatasync() is fsync() there) */
int fdatasync(int fd) { return fd < 0 ? -1 : 0; }
#endif

#endif
