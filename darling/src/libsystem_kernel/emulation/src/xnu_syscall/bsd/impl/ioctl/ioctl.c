#include <darling/emulation/xnu_syscall/bsd/impl/ioctl/ioctl.h>

#include <sys/errno.h>
#include <stddef.h>
#include <stdbool.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/termios.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/filio.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/termios.h>
#include <darling/emulation/xnu_syscall/bsd/helper/ioctl/socket.h>
#include <sys/disk.h>
#include <darling/emulation/conversion/errno.h>
#include <linux_premigration/image_device.h>

static long image_device_ioctl(int fd, unsigned int cmd, void* arg, int* handled)
{
	*handled = 0;
	switch (cmd) {
		case DKIOCGETBLOCKSIZE:
		case DKIOCGETPHYSICALBLOCKSIZE:
		case DKIOCGETBLOCKCOUNT:
		case DKIOCISWRITABLE:
		case DKIOCEJECT:
			break;
		default: return 0;
	}
	struct linux_stat st;
#ifdef __NR_fstat64
	long status = LINUX_SYSCALL(__NR_fstat64, fd, &st);
#else
	long status = LINUX_SYSCALL(__NR_fstat, fd, &st);
#endif
	if (status < 0) { *handled = 1; return errno_linux_to_bsd(status); }
	struct DADeviceInfo info;
	if (!image_device_fd_info(fd, &st, &info)) return 0;
	*handled = 1;
	/* BSD and Linux disagree on _IOC direction bits. Never forward a
	 * Darwin disk command verbatim to the Linux FUSE endpoint. */
	status = LINUX_SYSCALL(__NR_ioctl, fd, DA_DEVICE_IOCTL_INFO, &info);
	if (status < 0) return errno_linux_to_bsd(status);
	if (!image_device_valid(&st, &info)) return -ENXIO;
	if (info.flags & DA_DEVICE_EJECTED) return -ENXIO;
	if (cmd == DKIOCEJECT) {
		status = LINUX_SYSCALL(__NR_ioctl, fd, DA_DEVICE_IOCTL_EJECT, 0);
		return status < 0 ? errno_linux_to_bsd(status) : status;
	}
	uint64_t count = info.size / info.blockSize;
	uint32_t blockSize = info.blockSize;
	uint32_t writable = !(info.flags & DA_DEVICE_READONLY);
	const void* output = &blockSize;
	size_t length = sizeof(blockSize);
	if (cmd == DKIOCGETBLOCKCOUNT) { output = &count; length = sizeof(count); }
	if (cmd == DKIOCISWRITABLE) { output = &writable; length = sizeof(writable); }
	/* Let Linux validate the caller's entire output range, including read-only
	 * and unmapped pages; a direct C store would fault the guest process. */
	struct { void* base; size_t length; } local = { (void*)output, length },
		remote = { arg, length };
	status = LINUX_SYSCALL(__NR_process_vm_writev, LINUX_SYSCALL(__NR_getpid),
		&local, 1, &remote, 1, 0);
	return status == length ? 0 : -EFAULT;
}

#define IOCTL_STEP(x) { int state, retval; state = (x); \
	if (state == IOCTL_HANDLED) return retval; }

// Emulated ioctl implementation
long sys_ioctl(int fd, int cmd, void* arg)
{
	int handled;
	long device_result = image_device_ioctl(fd, (unsigned int)cmd, arg, &handled);
	if (handled) return device_result;
	IOCTL_STEP(handle_filio(fd, cmd, arg, &retval));
	IOCTL_STEP(handle_socket(fd, cmd, arg, &retval));
	IOCTL_STEP(handle_termios(fd, cmd, arg, &retval));
	
run_ioctl:
	return __real_ioctl(fd, cmd, arg);
}
