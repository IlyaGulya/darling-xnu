#ifndef LINUX_ULOCK_WAIT2_H
#define LINUX_ULOCK_WAIT2_H

#include <stdint.h>

long sys_ulock_wait2(uint32_t operation, void* addr, uint64_t value, uint64_t timeout, uint64_t value2);

#endif // LINUX_ULOCK_WAIT2_H
