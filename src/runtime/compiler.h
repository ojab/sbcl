#ifndef SBCL_INCLUDED_COMPILER_H
#define SBCL_INCLUDED_COMPILER_H

#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define SBCL_UNUSED __attribute__((unused))
#else
#define SBCL_UNUSED
#endif

/* Clang provides the GCC atomic builtins even when compiling in MSVC mode. */
#if defined(__clang__) || !defined(_MSC_VER)
#define SBCL_SYNC_VAL_COMPARE_AND_SWAP __sync_val_compare_and_swap
#define SBCL_SYNC_BOOL_COMPARE_AND_SWAP __sync_bool_compare_and_swap
#define SBCL_SYNC_FETCH_AND_ADD __sync_fetch_and_add
#define SBCL_SYNC_ADD_AND_FETCH __sync_add_and_fetch
#define SBCL_SYNC_FETCH_AND_SUB __sync_fetch_and_sub
#define SBCL_SYNC_FETCH_AND_AND __sync_fetch_and_and
#define SBCL_SYNC_FETCH_AND_OR __sync_fetch_and_or
#define SBCL_SYNC_FETCH_AND_XOR __sync_fetch_and_xor
#define SBCL_SYNC_XOR_AND_FETCH __sync_xor_and_fetch
#endif

#if defined(_MSC_VER)
#include <intrin.h>
#define SBCL_ALIGNED(bytes) __declspec(align(bytes))
#define SBCL_PACKED
#define SBCL_COMPILER_BARRIER() _ReadWriteBarrier()
void *sbcl_msvc_frame_address(void);
unsigned short sbcl_msvc_fnstsw(void);
void sbcl_msvc_fnstenv(void *environment);
void sbcl_msvc_fldenv(const void *environment);
void sbcl_msvc_fldcw(const void *control_word);
void sbcl_msvc_fnclex(void);
void sbcl_msvc_fninit(void);
void sbcl_msvc_pending_interrupt(void);
#define SBCL_FRAME_ADDRESS() sbcl_msvc_frame_address()

#if !defined(__clang__)
#define SBCL_SYNC_VAL_COMPARE_AND_SWAP(pointer, old_value, new_value) \
    (sizeof(*(pointer)) == 8 ? \
     (uintptr_t)_InterlockedCompareExchange64((volatile __int64 *)(pointer), \
                                              (__int64)(new_value), (__int64)(old_value)) : \
     sizeof(*(pointer)) == 4 ? \
     (uintptr_t)_InterlockedCompareExchange((volatile long *)(pointer), \
                                            (long)(intptr_t)(new_value), (long)(intptr_t)(old_value)) : \
     sizeof(*(pointer)) == 2 ? \
     (uintptr_t)_InterlockedCompareExchange16((volatile short *)(pointer), \
                                              (short)(intptr_t)(new_value), (short)(intptr_t)(old_value)) : \
     (uintptr_t)_InterlockedCompareExchange8((volatile char *)(pointer), \
                                             (char)(intptr_t)(new_value), (char)(intptr_t)(old_value)))
#define SBCL_SYNC_BOOL_COMPARE_AND_SWAP(pointer, old_value, new_value) \
    (sizeof(*(pointer)) == 8 ? \
     _InterlockedCompareExchange64((volatile __int64 *)(pointer), \
                                   (__int64)(new_value), (__int64)(old_value)) == (__int64)(old_value) : \
     sizeof(*(pointer)) == 4 ? \
     _InterlockedCompareExchange((volatile long *)(pointer), \
                                 (long)(intptr_t)(new_value), (long)(intptr_t)(old_value)) == (long)(intptr_t)(old_value) : \
     sizeof(*(pointer)) == 2 ? \
     _InterlockedCompareExchange16((volatile short *)(pointer), \
                                   (short)(intptr_t)(new_value), (short)(intptr_t)(old_value)) == (short)(intptr_t)(old_value) : \
     _InterlockedCompareExchange8((volatile char *)(pointer), \
                                  (char)(intptr_t)(new_value), (char)(intptr_t)(old_value)) == (char)(intptr_t)(old_value))
#define SBCL_SYNC_FETCH_AND_ADD(pointer, value) \
    (sizeof(*(pointer)) == 8 ? \
     (uintptr_t)_InterlockedExchangeAdd64((volatile __int64 *)(pointer), (__int64)(value)) : \
     sizeof(*(pointer)) == 4 ? \
     (uintptr_t)_InterlockedExchangeAdd((volatile long *)(pointer), (long)(intptr_t)(value)) : \
     sizeof(*(pointer)) == 2 ? \
     (uintptr_t)_InterlockedExchangeAdd16((volatile short *)(pointer), (short)(intptr_t)(value)) : \
     (uintptr_t)_InterlockedExchangeAdd8((volatile char *)(pointer), (char)(intptr_t)(value)))
#define SBCL_SYNC_ADD_AND_FETCH(pointer, value) \
    (SBCL_SYNC_FETCH_AND_ADD(pointer, value) + (uintptr_t)(value))
#define SBCL_SYNC_FETCH_AND_SUB(pointer, value) \
    SBCL_SYNC_FETCH_AND_ADD(pointer, -(value))
#define SBCL_SYNC_FETCH_AND_AND(pointer, value) \
    (sizeof(*(pointer)) == 8 ? \
     (uintptr_t)_InterlockedAnd64((volatile __int64 *)(pointer), (__int64)(value)) : \
     sizeof(*(pointer)) == 4 ? \
     (uintptr_t)_InterlockedAnd((volatile long *)(pointer), (long)(intptr_t)(value)) : \
     sizeof(*(pointer)) == 2 ? \
     (uintptr_t)_InterlockedAnd16((volatile short *)(pointer), (short)(intptr_t)(value)) : \
     (uintptr_t)_InterlockedAnd8((volatile char *)(pointer), (char)(intptr_t)(value)))
#define SBCL_SYNC_FETCH_AND_OR(pointer, value) \
    (sizeof(*(pointer)) == 8 ? \
     (uintptr_t)_InterlockedOr64((volatile __int64 *)(pointer), (__int64)(value)) : \
     sizeof(*(pointer)) == 4 ? \
     (uintptr_t)_InterlockedOr((volatile long *)(pointer), (long)(intptr_t)(value)) : \
     sizeof(*(pointer)) == 2 ? \
     (uintptr_t)_InterlockedOr16((volatile short *)(pointer), (short)(intptr_t)(value)) : \
     (uintptr_t)_InterlockedOr8((volatile char *)(pointer), (char)(intptr_t)(value)))
#define SBCL_SYNC_FETCH_AND_XOR(pointer, value) \
    (sizeof(*(pointer)) == 8 ? \
     (uintptr_t)_InterlockedXor64((volatile __int64 *)(pointer), (__int64)(value)) : \
     sizeof(*(pointer)) == 4 ? \
     (uintptr_t)_InterlockedXor((volatile long *)(pointer), (long)(intptr_t)(value)) : \
     sizeof(*(pointer)) == 2 ? \
     (uintptr_t)_InterlockedXor16((volatile short *)(pointer), (short)(intptr_t)(value)) : \
     (uintptr_t)_InterlockedXor8((volatile char *)(pointer), (char)(intptr_t)(value)))
#define SBCL_SYNC_XOR_AND_FETCH(pointer, value) \
    (SBCL_SYNC_FETCH_AND_XOR(pointer, value) ^ (uintptr_t)(value))
#endif
#else
#define SBCL_ALIGNED(bytes) __attribute__((aligned(bytes)))
#define SBCL_PACKED __attribute__((packed))
#define SBCL_COMPILER_BARRIER() __asm__ volatile ("")
#define SBCL_FRAME_ADDRESS() __builtin_frame_address(0)
#endif

#if defined(__GNUC__) && (defined(__x86_64__) || defined(_M_X64))
#define SBCL_SYSV_ABI __attribute__((sysv_abi))
#else
#define SBCL_SYSV_ABI
#endif

#endif
