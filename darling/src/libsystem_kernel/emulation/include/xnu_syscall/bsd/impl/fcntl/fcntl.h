#ifndef LINUX_FCNTL_H
#define LINUX_FCNTL_H

long sys_fcntl(int fd, int cmd, long arg);
long sys_fcntl_nocancel(int fd, int cmd, long arg);

/* Returns zero or a negative Darwin errno; does not bypass the page cache. */
long __darling_fadvise_noreuse(int fd);

#endif // LINUX_FCNTL_H
