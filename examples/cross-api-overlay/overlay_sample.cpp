/*
 * Sample XMP C++20 Plugin: Cross-API 2D Overlay (`xmp.overlay.v1`)
 *
 * Submits backend-agnostic 2D textured triangles during swapchain `Present`,
 * allowing a single overlay plugin codebase to composite cleanly on both
 * Vulkan (`vkQueuePresentKHR`) and D3D12 (`IDXGISwapChain::Present`) runners.
 */

#include "xmp_abi.h"
#include "xmp_services.h"

#include <array>
#include <cstdint>

namespace {

struct OverlayContext {
    const xmp_host_v1_t            *host{nullptr};
    const xmp_overlay_service_v1_t *overlay{nullptr};
    xmp_handle_t                    draw_handle{XMP_HANDLE_NULL_ID};
    uint64_t                        badge_texture{XMP_OVERLAY_TEX_WHITE};
};

OverlayContext g_ctx{};

constexpr uint32_t pack_rgba8(uint8_t r, uint8_t g, uint8_t b, uint8_t a) noexcept {
    return static_cast<uint32_t>(r) |
           (static_cast<uint32_t>(g) << 8u) |
           (static_cast<uint32_t>(b) << 16u) |
           (static_cast<uint32_t>(a) << 24u);
}

void XMP_CALL on_overlay_present(const xmp_overlay_frame_v1_t *frame, void *user_data) {
    auto *ctx = static_cast<OverlayContext *>(user_data);
    if (ctx == nullptr || frame == nullptr || frame->submit_draw_list == nullptr) {
        return;
    }
    if (frame->size < sizeof(xmp_overlay_frame_v1_t)) {
        return;
    }

    const float scale = (frame->dpi_scale > 0.0f) ? frame->dpi_scale : 1.0f;
    const float x0    = 24.0f * scale;
    const float y0    = 24.0f * scale;
    const float x1    = x0 + (220.0f * scale);
    const float y1    = y0 + (48.0f * scale);

    constexpr uint32_t kTint = pack_rgba8(32u, 200u, 168u, 230u);

    const std::array<xmp_vertex_2d_t, 4> vertices{{
        {{x0, y0}, {0.0f, 0.0f}, kTint},
        {{x1, y0}, {1.0f, 0.0f}, kTint},
        {{x1, y1}, {1.0f, 1.0f}, kTint},
        {{x0, y1}, {0.0f, 1.0f}, kTint},
    }};

    const std::array<uint32_t, 6> indices{{0u, 1u, 2u, 0u, 2u, 3u}};

    const std::array<xmp_draw_cmd_t, 1> cmds{{
        xmp_draw_cmd_t{
            6u,
            0u,
            0u,
            {0.0f, 0.0f, frame->display_width, frame->display_height},
            ctx->badge_texture,
        },
    }};

    (void)frame->submit_draw_list(
        frame->submit_ctx,
        vertices.data(),
        static_cast<uint32_t>(vertices.size()),
        indices.data(),
        static_cast<uint32_t>(indices.size()),
        cmds.data(),
        static_cast<uint32_t>(cmds.size()));
}

} // namespace

extern "C" XMP_PLUGIN_EXPORT xmp_status_t XMP_CALL xmp_plugin_init(const xmp_host_v1_t *host) {
    if (!xmp_host_compatible(host, XMP_ABI_MAJOR, XMP_ABI_MINOR)) {
        return XMP_ERR_ABI_MISMATCH;
    }

    const void *raw_overlay = nullptr;
    const xmp_status_t query_rc =
        host->query_service(host->ctx, XMP_SERVICE_OVERLAY_V1, 1u, 0u, &raw_overlay);
    if (query_rc != XMP_OK) {
        return query_rc;
    }
    if (!xmp_service_compatible(raw_overlay, sizeof(xmp_overlay_service_v1_t), 1u, 0u)) {
        return XMP_ERR_ABI_MISMATCH;
    }

    g_ctx.host    = host;
    g_ctx.overlay = static_cast<const xmp_overlay_service_v1_t *>(raw_overlay);

    /* Upload a compact 2x2 RGBA8 procedural accent texture. */
    const std::array<uint8_t, 16> pixels{{
        255u, 255u, 255u, 255u,  200u, 240u, 255u, 255u,
        200u, 240u, 255u, 255u,  255u, 255u, 255u, 255u,
    }};

    xmp_status_t rc = g_ctx.overlay->create_texture_rgba8(
        g_ctx.overlay->ctx,
        2u,
        2u,
        pixels.data(),
        &g_ctx.badge_texture);
    if (rc != XMP_OK) {
        g_ctx.badge_texture = XMP_OVERLAY_TEX_WHITE;
    }

    rc = g_ctx.overlay->register_draw_callback(
        g_ctx.overlay->ctx,
        50,
        on_overlay_present,
        &g_ctx,
        &g_ctx.draw_handle);
    if (rc != XMP_OK) {
        if (g_ctx.badge_texture != XMP_OVERLAY_TEX_WHITE) {
            (void)g_ctx.overlay->destroy_texture(g_ctx.overlay->ctx, g_ctx.badge_texture);
            g_ctx.badge_texture = XMP_OVERLAY_TEX_WHITE;
        }
        return rc;
    }

    host->log(
        host->ctx,
        XMP_LOG_INFO,
        xmp_str_from_cstr("acme.telemetry-hud registered cross-API Present overlay"));
    return XMP_OK;
}

extern "C" XMP_PLUGIN_EXPORT void XMP_CALL xmp_plugin_shutdown(void) {
    if (g_ctx.overlay != nullptr) {
        if (xmp_handle_is_valid(g_ctx.draw_handle)) {
            (void)g_ctx.overlay->unregister_draw_callback(
                g_ctx.overlay->ctx,
                g_ctx.draw_handle);
            g_ctx.draw_handle.id = XMP_HANDLE_NULL_ID;
        }
        if (g_ctx.badge_texture != XMP_OVERLAY_TEX_WHITE) {
            (void)g_ctx.overlay->destroy_texture(
                g_ctx.overlay->ctx,
                g_ctx.badge_texture);
            g_ctx.badge_texture = XMP_OVERLAY_TEX_WHITE;
        }
    }
    g_ctx = OverlayContext{};
}
