/*
 * Copyright (c) 1999-2007 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 * 
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 * 
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 * 
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 * 
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 */

#include "SYS.h"

#if defined(__x86_64__)

__SYSCALL(___lseek, lseek, 3)

#elif defined(__i386__)

#ifdef DARLING
/*
 * sys_lseek returns a signed 64-bit result, including sign-extended errno.
 * Unlike ordinary int-return handlers, its high word is meaningful: valid
 * sparse-file offsets can have a low word in the negative-errno interval.
 */
LEAF(___lseek, 0)
	movl $SYS_lseek, %eax
	call __darling_bsd_syscall
	cmpl $-1, %edx
	jne 2f
	cmpl $-4095, %eax
	jb 2f
	negl %eax
	BRANCH_EXTERN(tramp_cerror_nocancel)
2:
	ret
#else
__SYSCALL_INT(___lseek, lseek, 3)
#endif

#elif defined(__arm__)

__SYSCALL(___lseek, lseek, 4)

#elif defined(__arm64__)

__SYSCALL(___lseek, lseek, 3)

#else
#error Unsupported architecture
#endif
