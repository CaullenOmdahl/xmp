/*
 * XMP (Cross-Runner Mod Package) Capability Service Vtables v1.0
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 CaullenOmdahl
 *
 * Capability-gated service interfaces queried via `host->query_service(...)`.
 * Every service vtable begins with the standard 16-byte header:
 *   uint32_t size;
 *   uint16_t version_major;
 *   uint16_t version_minor;
 *   void    *ctx;
 */

#ifndef XMP_SERVICES_H
#define XMP_SERVICES_H

#include "xmp_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Canonical service identifier strings. */
#define XMP_SERVICE_LOADER_V1         "xmp.loader.v1"
#define XMP_SERVICE_HOOKS_V1          "xmp.hooks.v1"
#define XMP_SERVICE_CONFIG_V1         "xmp.config.v1"
#define XMP_SERVICE_TICK_V1           "xmp.tick.v1"
#define XMP_SERVICE_INPUT_V1          "xmp.input.v1"
#define XMP_SERVICE_OVERLAY_V1        "xmp.overlay.v1"
#define XMP_SERVICE_DISPLAY_V1        "xmp.display.v1"
#define XMP_SERVICE_VFS_LOOSE_FILE_V1 "xmp.vfs.loose_file.v1"
#define XMP_SERVICE_VFS_PACK_ENTRY_V1 "xmp.vfs.pack_entry.v1"
#define XMP_SERVICE_COSAVE_V1         "xmp.cosave.v1"

/* Common prefix shared by every XMP service vtable. */
typedef struct xmp_service_header_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;
} xmp_service_header_v1_t;

static inline bool xmp_service_compatible(
    const void *vtable,
    size_t      expected_min_size,
    uint16_t    req_major,
    uint16_t    req_minor)
{
    const xmp_service_header_v1_t *hdr = (const xmp_service_header_v1_t *)vtable;
    if (hdr == NULL) {
        return false;
    }
    if ((size_t)hdr->size < expected_min_size) {
        return false;
    }
    if (hdr->version_major != req_major || hdr->version_minor < req_minor) {
        return false;
    }
    return true;
}

/* ========================================================================== *
 * 1. "xmp.loader.v1" - Pristine PE scanning & two-phase atomic code patching *
 * ========================================================================== */

typedef struct xmp_loader_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    uintptr_t (XMP_CALL *main_image_base)(void *ctx);
    size_t    (XMP_CALL *main_image_size)(void *ctx);

    /*
     * Scans the immutable on-disk / pre-relocation PE byte snapshot prior to
     * runner TLS, import, or descriptor mutations. `pattern_aob` uses space-
     * separated uppercase/lowercase hex bytes with `??` wildcards.
     */
    xmp_status_t (XMP_CALL *find_pattern_pristine)(
        void       *ctx,
        const char *pattern_aob,
        size_t     *out_rva);

    /*
     * Enqueues a verified code mutation inside `[image_base .. image_end)` for
     * interval-conflict checking and atomic commit during loader staging.
     */
    xmp_status_t (XMP_CALL *queue_code_patch)(
        void          *ctx,
        size_t         rva,
        const uint8_t *expected_bytes,
        size_t         expected_len,
        const uint8_t *write_bytes,
        size_t         write_len);
} xmp_loader_service_v1_t;

/* ========================================================================== *
 * 2. "xmp.hooks.v1" - Managed detour chaining & runner lifecycle callbacks   *
 * ========================================================================== */

typedef int32_t xmp_lifecycle_event_t;

enum {
    XMP_LIFECYCLE_PRE_LOADER   = 0,
    XMP_LIFECYCLE_POST_LOADER  = 1,
    XMP_LIFECYCLE_POST_INIT    = 2,
    XMP_LIFECYCLE_PRE_SHUTDOWN = 3
};

typedef void (XMP_CALL *xmp_lifecycle_cb_t)(
    xmp_lifecycle_event_t event,
    void                 *user_data);

typedef struct xmp_hooks_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *chain_detour)(
        void         *ctx,
        void         *target_fn,
        void         *detour_fn,
        void        **out_trampoline,
        xmp_handle_t *out_hook);

    xmp_status_t (XMP_CALL *remove_detour)(
        void        *ctx,
        xmp_handle_t hook);

    xmp_status_t (XMP_CALL *register_lifecycle)(
        void                 *ctx,
        xmp_lifecycle_event_t event,
        xmp_lifecycle_cb_t    callback,
        void                 *user_data,
        xmp_handle_t         *out_handle);
} xmp_hooks_service_v1_t;

/* ========================================================================== *
 * 3. "xmp.config.v1" - Validated user settings & arbitrated keybinds         *
 * ========================================================================== */

enum {
    XMP_KEYMOD_NONE  = 0u,
    XMP_KEYMOD_SHIFT = (1u << 0),
    XMP_KEYMOD_CTRL  = (1u << 1),
    XMP_KEYMOD_ALT   = (1u << 2),
    XMP_KEYMOD_SUPER = (1u << 3)
};

typedef struct xmp_keybind_t {
    uint32_t key_code;
    uint32_t modifiers;
    uint32_t pad_chord_mask;
    uint32_t reserved;
} xmp_keybind_t;

typedef struct xmp_config_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *get_bool)(
        void       *ctx,
        const char *key,
        bool       *out_value);

    xmp_status_t (XMP_CALL *get_i64)(
        void       *ctx,
        const char *key,
        int64_t    *out_value);

    xmp_status_t (XMP_CALL *get_f64)(
        void       *ctx,
        const char *key,
        double     *out_value);

    xmp_status_t (XMP_CALL *get_string)(
        void       *ctx,
        const char *key,
        char       *out_buf,
        size_t      buf_cap,
        size_t     *out_len);

    xmp_status_t (XMP_CALL *get_keybind)(
        void          *ctx,
        const char    *keybind_id,
        xmp_keybind_t *out_binding);
} xmp_config_service_v1_t;

/* ========================================================================== *
 * 4. "xmp.tick.v1" - Guest-TLS-safe periodic frame/simulation tick           *
 * ========================================================================== */

typedef void (XMP_CALL *xmp_tick_cb_t)(
    double   dt_seconds,
    uint64_t frame_index,
    void    *user_data);

typedef struct xmp_tick_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *register_tick)(
        void         *ctx,
        int32_t       priority,
        xmp_tick_cb_t callback,
        void         *user_data,
        xmp_handle_t *out_handle);

    xmp_status_t (XMP_CALL *unregister_tick)(
        void        *ctx,
        xmp_handle_t handle);
} xmp_tick_service_v1_t;

/* ========================================================================== *
 * 5. "xmp.input.v1" - Gamepad state filter pipeline & UI input capture       *
 * ========================================================================== */

enum {
    XMP_PAD_DPAD_UP    = (1u << 0),
    XMP_PAD_DPAD_DOWN  = (1u << 1),
    XMP_PAD_DPAD_LEFT  = (1u << 2),
    XMP_PAD_DPAD_RIGHT = (1u << 3),
    XMP_PAD_START      = (1u << 4),
    XMP_PAD_BACK       = (1u << 5),
    XMP_PAD_LTHUMB     = (1u << 6),
    XMP_PAD_RTHUMB     = (1u << 7),
    XMP_PAD_LB         = (1u << 8),
    XMP_PAD_RB         = (1u << 9),
    XMP_PAD_GUIDE      = (1u << 10),
    XMP_PAD_A          = (1u << 12),
    XMP_PAD_B          = (1u << 13),
    XMP_PAD_X          = (1u << 14),
    XMP_PAD_Y          = (1u << 15)
};

typedef struct xmp_pad_state_t {
    uint32_t packet_number;
    uint32_t buttons;
    float    left_trigger;
    float    right_trigger;
    float    thumb_lx;
    float    thumb_ly;
    float    thumb_rx;
    float    thumb_ry;
} xmp_pad_state_t;

/*
 * Synchronous gamepad filter callback invoked in deterministic priority order
 * before the title reads controller state. Plugins may mask or synthesize
 * button bits, triggers, and analog stick axes in-place.
 */
typedef void (XMP_CALL *xmp_pad_filter_cb_t)(
    uint32_t         controller_index,
    xmp_pad_state_t *inout_state,
    void            *user_data);

typedef struct xmp_input_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *register_pad_filter)(
        void               *ctx,
        int32_t             priority,
        xmp_pad_filter_cb_t callback,
        void               *user_data,
        xmp_handle_t       *out_handle);

    xmp_status_t (XMP_CALL *unregister_pad_filter)(
        void        *ctx,
        xmp_handle_t handle);

    xmp_status_t (XMP_CALL *set_input_captured)(
        void *ctx,
        bool  captured);
} xmp_input_service_v1_t;

/* ========================================================================== *
 * 6. "xmp.overlay.v1" - Cross-API 2D draw-list compositor (Vulkan & D3D12)   *
 * ========================================================================== */

#define XMP_OVERLAY_TEX_WHITE 0ull

typedef struct xmp_vertex_2d_t {
    float    pos[2];
    float    uv[2];
    uint32_t rgba_u32;
} xmp_vertex_2d_t;

typedef struct xmp_draw_cmd_t {
    uint32_t elem_count;
    uint32_t idx_offset;
    uint32_t vtx_offset;
    float    clip_rect[4];
    uint64_t texture_id;
} xmp_draw_cmd_t;

typedef struct xmp_overlay_frame_v1_t {
    uint32_t size;
    float    display_width;
    float    display_height;
    float    dpi_scale;
    double   delta_seconds;
    void    *submit_ctx;

    xmp_status_t (XMP_CALL *submit_draw_list)(
        void                  *submit_ctx,
        const xmp_vertex_2d_t *vertices,
        uint32_t               vertex_count,
        const uint32_t        *indices,
        uint32_t               index_count,
        const xmp_draw_cmd_t  *cmds,
        uint32_t               cmd_count);
} xmp_overlay_frame_v1_t;

typedef void (XMP_CALL *xmp_overlay_draw_cb_t)(
    const xmp_overlay_frame_v1_t *frame,
    void                         *user_data);

typedef struct xmp_overlay_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *create_texture_rgba8)(
        void          *ctx,
        uint32_t       width,
        uint32_t       height,
        const uint8_t *rgba8_pixels,
        uint64_t      *out_texture_id);

    xmp_status_t (XMP_CALL *update_texture_rgba8)(
        void          *ctx,
        uint64_t       texture_id,
        uint32_t       x,
        uint32_t       y,
        uint32_t       width,
        uint32_t       height,
        const uint8_t *rgba8_pixels);

    xmp_status_t (XMP_CALL *destroy_texture)(
        void    *ctx,
        uint64_t texture_id);

    xmp_status_t (XMP_CALL *register_draw_callback)(
        void                 *ctx,
        int32_t               z_order,
        xmp_overlay_draw_cb_t callback,
        void                 *user_data,
        xmp_handle_t         *out_handle);

    xmp_status_t (XMP_CALL *unregister_draw_callback)(
        void        *ctx,
        xmp_handle_t handle);
} xmp_overlay_service_v1_t;

/* ========================================================================== *
 * 7. "xmp.display.v1" - Swapchain HDR & luminance override service           *
 * ========================================================================== */

typedef struct xmp_hdr_config_t {
    bool    enabled;
    uint8_t reserved[3];
    float   max_luminance;
    float   min_luminance;
    float   max_full_frame_luminance;
} xmp_hdr_config_t;

typedef struct xmp_display_info_t {
    uint32_t width;
    uint32_t height;
    float    refresh_hz;
    bool     hdr_supported;
    bool     hdr_active;
    uint8_t  reserved[2];
    float    native_max_luminance;
} xmp_display_info_t;

typedef struct xmp_display_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *set_hdr_override)(
        void                   *ctx,
        const xmp_hdr_config_t *config);

    xmp_status_t (XMP_CALL *get_display_info)(
        void               *ctx,
        xmp_display_info_t *out_info);
} xmp_display_service_v1_t;

/* ========================================================================== *
 * 8. "xmp.vfs.loose_file.v1" & "xmp.vfs.pack_entry.v1" - Split VFS services  *
 * ========================================================================== */

typedef struct xmp_vfs_loose_file_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *mount_overlay_dir)(
        void         *ctx,
        const char   *virtual_prefix,
        const char   *host_dir_path,
        int32_t       priority,
        xmp_handle_t *out_mount);

    xmp_status_t (XMP_CALL *redirect_file)(
        void         *ctx,
        const char   *virtual_path,
        const char   *replacement_host_path,
        int32_t       priority,
        xmp_handle_t *out_rule);

    xmp_status_t (XMP_CALL *unmount)(
        void        *ctx,
        xmp_handle_t handle);
} xmp_vfs_loose_file_service_v1_t;

typedef xmp_status_t (XMP_CALL *xmp_pack_stream_cb_t)(
    uint64_t entry_hash,
    uint64_t offset,
    void    *dst_buf,
    size_t   byte_len,
    size_t  *out_read,
    void    *user_data);

typedef struct xmp_vfs_pack_entry_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *override_entry_file)(
        void         *ctx,
        const char   *archive_id,
        uint64_t      entry_hash,
        const char   *replacement_host_path,
        int32_t       priority,
        xmp_handle_t *out_handle);

    xmp_status_t (XMP_CALL *override_entry_stream)(
        void                *ctx,
        const char          *archive_id,
        uint64_t             entry_hash,
        uint64_t             uncompressed_size,
        xmp_pack_stream_cb_t stream_cb,
        void                *user_data,
        int32_t              priority,
        xmp_handle_t        *out_handle);

    xmp_status_t (XMP_CALL *remove_override)(
        void        *ctx,
        xmp_handle_t handle);
} xmp_vfs_pack_entry_service_v1_t;

/* ========================================================================== *
 * 9. "xmp.cosave.v1" - Sidecar co-save blob persistence                      *
 * ========================================================================== */

typedef struct xmp_cosave_service_v1_t {
    uint32_t size;
    uint16_t version_major;
    uint16_t version_minor;
    void    *ctx;

    xmp_status_t (XMP_CALL *read_blob)(
        void       *ctx,
        const char *slot_id,
        const char *record_key,
        uint8_t    *out_buf,
        size_t      buf_cap,
        size_t     *out_len);

    xmp_status_t (XMP_CALL *write_blob)(
        void          *ctx,
        const char    *slot_id,
        const char    *record_key,
        const uint8_t *data,
        size_t         data_len);
} xmp_cosave_service_v1_t;

#ifdef __cplusplus
}
#endif

#endif /* XMP_SERVICES_H */
