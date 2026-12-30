#ifndef HOLDFAST_BRIDGE_H
#define HOLDFAST_BRIDGE_H
#include <stdint.h>
#include <stddef.h>

// UTF-8 C strings. Empty list paths mean unconfigured. Caller provides a 1024-byte output buffer.
// Modes: 0 file, 1 ASCII hostname, 2 validate hash file, 3 validate domain file, 4 coverage.
// Returns 0 for no match or validation success, 1 for a finding, 2 for incomplete or error.
int32_t hf_check(int32_t mode, const char *input, const char *hashes_path,
                 const char *domains_path, char *message, size_t capacity);
#endif
