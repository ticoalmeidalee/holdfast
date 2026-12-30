#ifndef HOLDFAST_PROTOCOL_H
#define HOLDFAST_PROTOCOL_H

#include <stddef.h>
#ifdef _KERNEL_MODE
#include <ntdef.h>
typedef UINT32 HF_U32;
typedef UINT16 HF_U16;
#else
#include <stdint.h>
typedef uint32_t HF_U32;
typedef uint16_t HF_U16;
#endif

#define HOLDFAST_PORT_NAME L"\\HoldfastScanPort"
#define HOLDFAST_PROTOCOL_VERSION 1u
#define HOLDFAST_PATH_UNITS 1024u

#define HOLDFAST_WRITE       0x01u
#define HOLDFAST_EXECUTE     0x02u
#define HOLDFAST_SCRIPT_READ 0x04u
#define HOLDFAST_RENAME      0x08u

#define HOLDFAST_ALLOW   0u
#define HOLDFAST_BLOCK   1u
#define HOLDFAST_TIMEOUT 2u

/* Little-endian payloads only. FltMgr owns the transport headers.
 * Rust: #[repr(C)], u32 fields and [u16; 1024]. Never use a Rust enum
 * for an unvalidated verdict. PathUnits counts UTF-16 units, excluding NUL. */
#pragma pack(push, 4)
typedef struct _HOLDFAST_SCAN_REQUEST {
    HF_U32 Version;
    HF_U32 ProcessId;
    HF_U32 Flags;
    HF_U32 PathUnits;
    HF_U16 Path[HOLDFAST_PATH_UNITS];
} HOLDFAST_SCAN_REQUEST;

typedef struct _HOLDFAST_SCAN_REPLY {
    HF_U32 Version;
    HF_U32 Verdict;
} HOLDFAST_SCAN_REPLY;
#pragma pack(pop)

#if defined(__cplusplus)
#define HF_ASSERT(e) static_assert((e), #e)
#else
#define HF_ASSERT(e) _Static_assert((e), #e)
#endif
HF_ASSERT(sizeof(HOLDFAST_SCAN_REQUEST) == 2064);
HF_ASSERT(offsetof(HOLDFAST_SCAN_REQUEST, ProcessId) == 4);
HF_ASSERT(offsetof(HOLDFAST_SCAN_REQUEST, Flags) == 8);
HF_ASSERT(offsetof(HOLDFAST_SCAN_REQUEST, PathUnits) == 12);
HF_ASSERT(offsetof(HOLDFAST_SCAN_REQUEST, Path) == 16);
HF_ASSERT(sizeof(HOLDFAST_SCAN_REPLY) == 8);
HF_ASSERT(offsetof(HOLDFAST_SCAN_REPLY, Verdict) == 4);
#ifdef _MSC_VER
HF_ASSERT(__alignof(HOLDFAST_SCAN_REQUEST) == 4);
HF_ASSERT(__alignof(HOLDFAST_SCAN_REPLY) == 4);
#endif
#undef HF_ASSERT

#endif
