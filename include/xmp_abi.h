/*
 * XMP (Cross-Runner Mod Package) Core C11 / C++20 Host-Plugin ABI v1.0
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 CaullenOmdahl
 *
 * Zero-dependency binary interface shared between Xbox-to-PC harnesses,
 * host renderer backends, and native guest/host XMP plugins across both
 * Win64 PE (`pe-x86_64`) and Linux ELF (`elf-x86_64`) targets.
 */

#ifndef XMP_ABI_H
#define XMP_ABI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define XMP_ABI_MAJOR 1u
#define XMP_ABI_MINOR 0u

#if defined(_WIN32) || defined(__CYGWIN__)
#  define XMP_CALL __cdecl
#  if defined(XMP_BUILDING_HOST)
#    define XMP_PLUGIN_EXPORT
#  else
#    define XMP_PLUGIN_EXPORT __declspec(dllexport)
#  endif
#else
#  define XMP_CALL
#  if defined(XMP_BUILDING_HOST)
#    define XMP_PLUGIN_EXPORT
#  elif defined(__GNUC__) || defined(__clang__)
#    define XMP_PLUGIN_EXPORT __attribute__((visibility("default")))
#  else
#    define XMP_PLUGIN_EXPORT
#  endif
#endif

/* Fixed-width 32-bit status code returned across all XMP ABI boundaries. */
typedef int32_t xmp_status_t;

enum {
    XMP_OK                    =  0,
    XMP_ERR_INVALID_ARG       = -1,
    XMP_ERR_ABI_MISMATCH      = -2,
    XMP_ERR_NOT_SUPPORTED     = -3,
    XMP_ERR_CONFLICT          = -4,
    XMP_ERR_WRONG_THREAD      = -5,
    XMP_ERR_OUT_OF_BOUNDS     = -6,
    XMP_ERR_INTERNAL          = -7,
    XMP_ERR_PERMISSION_DENIED = -8,
    XMP_ERR_NOT_FOUND         = -9,
    XMP_ERR_BUFFER_TOO_SMALL  = -10
};

/* Fixed-width 32-bit severity level for structured host logging. */
typedef int32_t xmp_log_level_t;

enum {
    XMP_LOG_TRACE = 0,
    XMP_LOG_DEBUG = 1,
    XMP_LOG_INFO  = 2,
    XMP_LOG_WARN  = 3,
    XMP_LOG_ERROR = 4
};

/*
 * Non-owning UTF-8 byte slice.
 * Host-supplied strings guarantee `data[len] == '\0'` whenever `data != NULL`.
 */
typedef struct xmp_str_t {
    const char *data;
    size_t      len;
} xmp_str_t;

/* Opaque 64-bit resource/registration handle (`id == 0` is invalid/null). */
typedef struct xmp_handle_t {
    uint64_t id;
} xmp_handle_t;

#define XMP_HANDLE_NULL_ID 0ull

static inline bool xmp_handle_is_valid(xmp_handle_t handle) {
    return handle.id != XMP_HANDLE_NULL_ID;
}

static inline xmp_str_t xmp_str_from_parts(const char *data, size_t len) {
    xmp_str_t s;
    s.data = data;
    s.len  = len;
    return s;
}

static inline xmp_str_t xmp_str_from_cstr(const char *cstr) {
    size_t len = 0u;
    if (cstr != NULL) {
        while (cstr[len] != '\0') {
            ++len;
        }
    }
    return xmp_str_from_parts(cstr, len);
}

/*
 * Static metadata descriptor optionally returned by `xmp_plugin_query_meta`.
 */
typedef struct xmp_plugin_meta_v1_t {
    uint32_t    size;
    uint16_t    abi_major;
    uint16_t    abi_minor;
    const char *id;
    const char *name;
    const char *version;
    const char *author;
    const char *summary;
} xmp_plugin_meta_v1_t;

/*
 * Host context table passed to `xmp_plugin_init`.
 * All pointers and string slices remain valid until `xmp_plugin_shutdown` returns.
 */
typedef struct xmp_host_v1_t {
    uint32_t  size;
    uint16_t  abi_major;
    uint16_t  abi_minor;
    void     *ctx;

    xmp_str_t runner_name;
    xmp_str_t runner_version;
    xmp_str_t plane;
    xmp_str_t target_abi;
    xmp_str_t graphics_api;
    xmp_str_t title_id;
    xmp_str_t title_version;
    xmp_str_t plugin_root_dir;
    xmp_str_t plugin_data_dir;

    void (XMP_CALL *log)(
        void           *ctx,
        xmp_log_level_t level,
        xmp_str_t       message);

    xmp_status_t (XMP_CALL *query_service)(
        void        *ctx,
        const char  *service_id,
        uint16_t     min_major,
        uint16_t     min_minor,
        const void **out_vtable);
} xmp_host_v1_t;

/*
 * Validates that a host table satisfies the plugin's minimum v1.x contract.
 */
static inline bool xmp_host_compatible(
    const xmp_host_v1_t *host,
    uint16_t             req_major,
    uint16_t             req_minor)
{
    if (host == NULL) {
        return false;
    }
    if (host->size < sizeof(xmp_host_v1_t)) {
        return false;
    }
    if (host->abi_major != req_major || host->abi_minor < req_minor) {
        return false;
    }
    if (host->log == NULL || host->query_service == NULL) {
        return false;
    }
    return true;
}

/* Function pointer typedefs for dynamic symbol resolution by runners. */
typedef xmp_status_t (XMP_CALL *xmp_plugin_query_meta_fn)(xmp_plugin_meta_v1_t *out_meta);
typedef xmp_status_t (XMP_CALL *xmp_plugin_init_fn)(const xmp_host_v1_t *host);
typedef void         (XMP_CALL *xmp_plugin_shutdown_fn)(void);

/* Canonical C11 plugin entrypoint declarations. */
XMP_PLUGIN_EXPORT xmp_status_t XMP_CALL xmp_plugin_init(const xmp_host_v1_t *host);
XMP_PLUGIN_EXPORT void         XMP_CALL xmp_plugin_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* XMP_ABI_H */
