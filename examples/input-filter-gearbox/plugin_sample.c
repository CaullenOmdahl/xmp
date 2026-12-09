/*
 * Sample XMP C11 Plugin: Manual Gearbox Gamepad Filter (`xmp.input.v1`)
 *
 * Demonstrates masking controller buttons (`B`, `X`, `LB`) before the target
 * title observes them, tracking edge transitions for manual gear shifting
 * without modifying or recompiling the runner binary.
 */

#include "xmp_abi.h"
#include "xmp_services.h"

typedef struct gearbox_state_t {
    const xmp_host_v1_t          *host;
    const xmp_input_service_v1_t *input;
    xmp_handle_t                  filter_handle;
    bool                          enabled;
    bool                          require_clutch_lb;
    int32_t                       current_gear;
    int32_t                       max_gear;
    uint32_t                      prev_raw_buttons;
} gearbox_state_t;

static gearbox_state_t g_state;

static void log_info(const char *msg) {
    if (g_state.host != NULL && g_state.host->log != NULL) {
        g_state.host->log(g_state.host->ctx, XMP_LOG_INFO, xmp_str_from_cstr(msg));
    }
}

static void XMP_CALL on_pad_filter(
    uint32_t         controller_index,
    xmp_pad_state_t *inout_state,
    void            *user_data)
{
    gearbox_state_t *st = (gearbox_state_t *)user_data;
    uint32_t raw_buttons;
    uint32_t newly_pressed;
    bool clutch_engaged;

    if (st == NULL || inout_state == NULL || !st->enabled || controller_index != 0u) {
        return;
    }

    raw_buttons   = inout_state->buttons;
    newly_pressed = raw_buttons & (~st->prev_raw_buttons);
    st->prev_raw_buttons = raw_buttons;

    clutch_engaged = !st->require_clutch_lb || ((raw_buttons & (uint32_t)XMP_PAD_LB) != 0u);

    if (clutch_engaged) {
        /* Shift up on `B` rising edge, shift down on `X` rising edge. */
        if ((newly_pressed & (uint32_t)XMP_PAD_B) != 0u && st->current_gear < st->max_gear) {
            st->current_gear += 1;
        }
        if ((newly_pressed & (uint32_t)XMP_PAD_X) != 0u && st->current_gear > -1) {
            st->current_gear -= 1;
        }
    }

    /*
     * Mask `B`, `X`, and `LB` from the pad state so the title's default
     * actions bound to those buttons do not fire while manual mode is active.
     */
    inout_state->buttons &= ~((uint32_t)XMP_PAD_B | (uint32_t)XMP_PAD_X | (uint32_t)XMP_PAD_LB);
}

XMP_PLUGIN_EXPORT xmp_status_t XMP_CALL xmp_plugin_init(const xmp_host_v1_t *host) {
    const void *raw_input  = NULL;
    const void *raw_config = NULL;
    xmp_status_t rc;

    if (!xmp_host_compatible(host, XMP_ABI_MAJOR, XMP_ABI_MINOR)) {
        return XMP_ERR_ABI_MISMATCH;
    }

    g_state.host              = host;
    g_state.input             = NULL;
    g_state.filter_handle.id  = XMP_HANDLE_NULL_ID;
    g_state.enabled           = true;
    g_state.require_clutch_lb = true;
    g_state.current_gear      = 1;
    g_state.max_gear          = 6;
    g_state.prev_raw_buttons  = 0u;

    /* Optionally read user preferences from `xmp.config.v1`. */
    if (host->query_service(host->ctx, XMP_SERVICE_CONFIG_V1, 1u, 0u, &raw_config) == XMP_OK &&
        xmp_service_compatible(raw_config, sizeof(xmp_config_service_v1_t), 1u, 0u))
    {
        const xmp_config_service_v1_t *cfg = (const xmp_config_service_v1_t *)raw_config;
        bool b_val = true;
        int64_t i_val = 6;
        if (cfg->get_bool(cfg->ctx, "enabled", &b_val) == XMP_OK) {
            g_state.enabled = b_val;
        }
        if (cfg->get_bool(cfg->ctx, "require_clutch_lb", &b_val) == XMP_OK) {
            g_state.require_clutch_lb = b_val;
        }
        if (cfg->get_i64(cfg->ctx, "max_gear", &i_val) == XMP_OK && i_val >= 1 && i_val <= 10) {
            g_state.max_gear = (int32_t)i_val;
        }
    }

    /* Acquire required `xmp.input.v1` capability service. */
    rc = host->query_service(host->ctx, XMP_SERVICE_INPUT_V1, 1u, 0u, &raw_input);
    if (rc != XMP_OK) {
        return rc;
    }
    if (!xmp_service_compatible(raw_input, sizeof(xmp_input_service_v1_t), 1u, 0u)) {
        return XMP_ERR_ABI_MISMATCH;
    }

    g_state.input = (const xmp_input_service_v1_t *)raw_input;
    rc = g_state.input->register_pad_filter(
        g_state.input->ctx,
        100,
        on_pad_filter,
        &g_state,
        &g_state.filter_handle);
    if (rc != XMP_OK) {
        return rc;
    }

    log_info("acme.manual-gearbox initialized pad filter for B/X/LB");
    return XMP_OK;
}

XMP_PLUGIN_EXPORT void XMP_CALL xmp_plugin_shutdown(void) {
    if (g_state.input != NULL && xmp_handle_is_valid(g_state.filter_handle)) {
        (void)g_state.input->unregister_pad_filter(
            g_state.input->ctx,
            g_state.filter_handle);
        g_state.filter_handle.id = XMP_HANDLE_NULL_ID;
    }
    log_info("acme.manual-gearbox shut down cleanly");
    g_state.input = NULL;
    g_state.host  = NULL;
}
