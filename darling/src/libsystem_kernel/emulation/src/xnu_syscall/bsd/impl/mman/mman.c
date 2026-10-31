#include <darling/emulation/xnu_syscall/bsd/impl/mman/mman.h>

#include <darling/emulation/conversion/mman/duct_mman.h>
#include <darling/emulation/conversion/errno.h>
#include <darling/emulation/common/base.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/elfcalls_wrapper.h>
#include <darlingserver/anonymous-vm.h>

static int prot_bsd_to_linux(int prot)
{
	int linux_prot = 0;

	if (prot & PROT_READ)
		linux_prot |= LINUX_PROT_READ;
	if (prot & PROT_WRITE)
		linux_prot |= LINUX_PROT_WRITE;
	if (prot & PROT_EXEC)
		linux_prot |= LINUX_PROT_EXEC;

	return linux_prot;
}

void* sys_mmap(void* start, unsigned long len, int prot, int flags, int fd, long pos)
{
	int linux_prot;
	int linux_flags = 0;
	void* ret;

	linux_prot = prot_bsd_to_linux(prot);

	// if (flags & MAP_32BIT)
	// 	linux_flags |= LINUX_MAP_32BIT;
	if (flags & MAP_ANON)
		linux_flags |= LINUX_MAP_ANONYMOUS;
	if (flags & MAP_FIXED)
		linux_flags |= LINUX_MAP_FIXED;
	if (flags & MAP_SHARED)
		linux_flags |= LINUX_MAP_SHARED;
	if (flags & MAP_PRIVATE)
		linux_flags |= LINUX_MAP_PRIVATE;
	// if (flags & MAP_STACK)
	// 	linux_flags |= LINUX_MAP_STACK;

#ifdef __i386__
	linux_flags |= LINUX_MAP_32BIT;
#endif
	struct darling_vm_request request = {
		.operation = DARLING_VM_MMAP, .address = (uintptr_t)start,
		.size = len, .protection = linux_prot, .flags = linux_flags, .fd = fd, .offset = pos,
	};
	struct darling_vm_result result;
	int status = darling_vm_operation(&request, &result);
	ret = status ? (void*)(intptr_t)status : (void*)(uintptr_t)result.address;

	if ((unsigned long)ret > (unsigned long) -4096)
		ret = (void*)(long) errno_linux_to_bsd((int) ret);

	return ret;
}

long sys_munmap(void* addr, unsigned long len)
{
	int ret;

	struct darling_vm_request request = {
		.operation = DARLING_VM_UNMAP, .address = (uintptr_t)addr, .size = len,
	};
	struct darling_vm_result result;
	ret = darling_vm_operation(&request, &result);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_mprotect(void* addr, unsigned long len, int prot)
{
	int linux_prot, ret;

	linux_prot = prot_bsd_to_linux(prot);

	struct darling_vm_request request = {
		.operation = DARLING_VM_PROTECT, .address = (uintptr_t)addr,
		.size = len, .protection = linux_prot,
	};
	struct darling_vm_result result;
	ret = darling_vm_operation(&request, &result);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_mincore(void* addr, unsigned long len, unsigned char* vec)
{
	int ret;

	ret = LINUX_SYSCALL3(__NR_mincore, addr, len, vec);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_mlock(void* addr, unsigned long len)
{
	int ret;

	ret = LINUX_SYSCALL2(__NR_mlock, addr, len);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}

long sys_munlock(void* addr, unsigned long len)
{
	int ret;

	ret = LINUX_SYSCALL2(__NR_munlock, addr, len);
	if (ret < 0)
		ret = errno_linux_to_bsd(ret);

	return ret;
}
