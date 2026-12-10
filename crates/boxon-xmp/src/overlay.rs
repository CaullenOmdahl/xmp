//! `"xmp.overlay.v1"` texture store, `z_order` callback registry, and 2D draw-list rasterizer.
//!
//! # Ownership, Threading, and Dataflow
//! [`OverlayState`] is protected by an internal `Mutex` inside the XMP host singleton. During each
//! title `Present`, [`OverlayState::render_frame`] invokes registered `XmpOverlayDrawCb` callbacks
//! in ascending `(z_order, handle)` order, clusters non-overlapping draw-command bounding boxes
//! into at most [`MAX_PANELS`] disjoint screen rectangles, and rasterizes textured/colored 2D
//! triangles into premultiplied RGBA8 (`r | g<<8 | b<<16 | a<<24`) [`OverlayPanel`]s ready for
//! `vkback`'s zero-descriptor storage-buffer blend pass.

use std::collections::BTreeMap;
use std::ffi::c_void;

use crate::abi::{
    XMP_ERR_INVALID_ARG, XMP_ERR_NOT_FOUND, XMP_OK, XMP_OVERLAY_TEX_WHITE, XmpDrawCmd, XmpHandle,
    XmpOverlayDrawCb, XmpOverlayFrameV1, XmpStatus, XmpVertex2d,
};

/// Maximum disjoint overlay rectangles emitted per frame before coalescing.
pub const MAX_PANELS: usize = 4;

/// Premultiplied RGBA8 (`r | g<<8 | b<<16 | a<<24`) screen rectangle produced for presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OverlayPanel {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u32>,
}

struct TextureRgba8 {
    width: u32,
    height: u32,
    pixels: Vec<u8>,
}

#[derive(Clone, Copy)]
struct DrawCallbackEntry {
    handle: u64,
    owner_pkg: usize,
    z_order: i32,
    callback: XmpOverlayDrawCb,
    user_data: usize,
}

pub struct SubmittedBatch {
    vertices: Vec<XmpVertex2d>,
    indices: Vec<u32>,
    cmds: Vec<XmpDrawCmd>,
    bbox: [u32; 4], // [x0, y0, x1, y1]
}

/// Host state backing `"xmp.overlay.v1"`.
#[derive(Default)]
pub struct OverlayState {
    next_tex_id: u64,
    next_cb_id: u64,
    textures: BTreeMap<u64, TextureRgba8>,
    callbacks: Vec<DrawCallbackEntry>,
}

impl OverlayState {
    pub fn new() -> Self {
        Self {
            next_tex_id: 1,
            next_cb_id: 1,
            textures: BTreeMap::new(),
            callbacks: Vec::new(),
        }
    }

    pub fn has_callbacks(&self) -> bool {
        !self.callbacks.is_empty()
    }

    pub fn create_texture(&mut self, width: u32, height: u32, rgba8: &[u8]) -> Result<u64, XmpStatus> {
        let expected = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
            .ok_or(XMP_ERR_INVALID_ARG)?;
        if width == 0 || height == 0 || width > 8192 || height > 8192 || rgba8.len() < expected {
            return Err(XMP_ERR_INVALID_ARG);
        }
        let id = self.next_tex_id;
        self.next_tex_id += 1;
        self.textures.insert(
            id,
            TextureRgba8 {
                width,
                height,
                pixels: rgba8[..expected].to_vec(),
            },
        );
        Ok(id)
    }

    pub fn update_texture(
        &mut self,
        id: u64,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
        rgba8: &[u8],
    ) -> XmpStatus {
        let Some(tex) = self.textures.get_mut(&id) else {
            return XMP_ERR_NOT_FOUND;
        };
        if width == 0
            || height == 0
            || x.checked_add(width).is_none_or(|end| end > tex.width)
            || y.checked_add(height).is_none_or(|end| end > tex.height)
        {
            return XMP_ERR_INVALID_ARG;
        }
        let row_bytes = (width as usize) * 4;
        let Some(total) = row_bytes.checked_mul(height as usize) else {
            return XMP_ERR_INVALID_ARG;
        };
        if rgba8.len() < total {
            return XMP_ERR_INVALID_ARG;
        }
        let dst_stride = (tex.width as usize) * 4;
        for row in 0..height as usize {
            let src_off = row * row_bytes;
            let dst_off = ((y as usize + row) * dst_stride) + (x as usize * 4);
            tex.pixels[dst_off..dst_off + row_bytes]
                .copy_from_slice(&rgba8[src_off..src_off + row_bytes]);
        }
        XMP_OK
    }

    pub fn destroy_texture(&mut self, id: u64) -> XmpStatus {
        if id == XMP_OVERLAY_TEX_WHITE {
            return XMP_ERR_INVALID_ARG;
        }
        if self.textures.remove(&id).is_some() {
            XMP_OK
        } else {
            XMP_ERR_NOT_FOUND
        }
    }

    pub fn register_callback(
        &mut self,
        owner_pkg: usize,
        z_order: i32,
        callback: XmpOverlayDrawCb,
        user_data: *mut c_void,
    ) -> XmpHandle {
        let id = self.next_cb_id;
        self.next_cb_id += 1;
        self.callbacks.push(DrawCallbackEntry {
            handle: id,
            owner_pkg,
            z_order,
            callback,
            user_data: user_data as usize,
        });
        self.callbacks.sort_by_key(|e| (e.z_order, e.handle));
        XmpHandle { id }
    }

    pub fn unregister_callback(&mut self, handle: XmpHandle) -> XmpStatus {
        if let Some(pos) = self.callbacks.iter().position(|c| c.handle == handle.id) {
            self.callbacks.remove(pos);
            XMP_OK
        } else {
            XMP_ERR_NOT_FOUND
        }
    }

    pub fn remove_package_callbacks(&mut self, owner_pkg: usize) {
        self.callbacks.retain(|c| c.owner_pkg != owner_pkg);
    }

    /// Snapshots registered callbacks so draw invocation runs outside the host state lock.
    pub fn snapshot_callbacks(&self) -> Vec<(XmpOverlayDrawCb, usize)> {
        self.callbacks
            .iter()
            .map(|c| (c.callback, c.user_data))
            .collect()
    }

    /// Rasterizes collected draw batches into up to [`MAX_PANELS`] disjoint premultiplied panels.
    pub fn rasterize_batches(
        &self,
        display_w: u32,
        display_h: u32,
        batches: &[SubmittedBatch],
    ) -> Vec<OverlayPanel> {
        if batches.is_empty() || display_w == 0 || display_h == 0 {
            return Vec::new();
        }
        let rects = cluster_disjoint_rects(
            &batches.iter().map(|b| b.bbox).collect::<Vec<_>>(),
            MAX_PANELS,
        );
        let mut panels: Vec<OverlayPanel> = rects
            .into_iter()
            .filter(|r| r[2] > r[0] && r[3] > r[1])
            .map(|r| {
                let w = r[2] - r[0];
                let h = r[3] - r[1];
                OverlayPanel {
                    x: r[0],
                    y: r[1],
                    width: w,
                    height: h,
                    pixels: vec![0u32; (w as usize) * (h as usize)],
                }
            })
            .collect();

        for batch in batches {
            for cmd in &batch.cmds {
                if cmd.elem_count < 3 {
                    continue;
                }
                let cx0 = cmd.clip_rect[0].floor().max(0.0) as i32;
                let cy0 = cmd.clip_rect[1].floor().max(0.0) as i32;
                let cx1 = (cmd.clip_rect[2].ceil() as i32).min(display_w as i32);
                let cy1 = (cmd.clip_rect[3].ceil() as i32).min(display_h as i32);
                if cx1 <= cx0 || cy1 <= cy0 {
                    continue;
                }
                let tex = if cmd.texture_id == XMP_OVERLAY_TEX_WHITE {
                    None
                } else {
                    self.textures.get(&cmd.texture_id)
                };
                let tri_count = (cmd.elem_count / 3) as usize;
                let base_idx = cmd.idx_offset as usize;
                let vtx_off = cmd.vtx_offset as usize;

                for panel in &mut panels {
                    let px0 = (panel.x as i32).max(cx0);
                    let py0 = (panel.y as i32).max(cy0);
                    let px1 = ((panel.x + panel.width) as i32).min(cx1);
                    let py1 = ((panel.y + panel.height) as i32).min(cy1);
                    if px1 <= px0 || py1 <= py0 {
                        continue;
                    }
                    let clip = [px0, py0, px1, py1];

                    let mut t = 0usize;
                    while t < tri_count {
                        // Fast path: axis-aligned solid rectangle formed by 2 triangles (6 indices).
                        if tex.is_none()
                            && t + 1 < tri_count
                            && let Some((rx0, ry0, rx1, ry1, col)) =
                                try_axis_aligned_solid_quad(batch, base_idx + t * 3, vtx_off)
                        {
                            fill_rect_clipped(panel, clip, rx0, ry0, rx1, ry1, col);
                            t += 2;
                            continue;
                        }

                        let idx_pos = base_idx + t * 3;
                        if idx_pos + 3 <= batch.indices.len() {
                            let i0 = batch.indices[idx_pos] as usize + vtx_off;
                            let i1 = batch.indices[idx_pos + 1] as usize + vtx_off;
                            let i2 = batch.indices[idx_pos + 2] as usize + vtx_off;
                            if i0 < batch.vertices.len()
                                && i1 < batch.vertices.len()
                                && i2 < batch.vertices.len()
                            {
                                rasterize_triangle(
                                    panel,
                                    clip,
                                    &batch.vertices[i0],
                                    &batch.vertices[i1],
                                    &batch.vertices[i2],
                                    tex,
                                );
                            }
                        }
                        t += 1;
                    }
                }
            }
        }
        panels.retain(|p| p.pixels.iter().any(|&px| px != 0));
        panels
    }
}

/// Collector passed via `XmpOverlayFrameV1::submit_ctx` during a frame's draw callbacks.
pub struct FrameCollector {
    display_w: u32,
    display_h: u32,
    batches: Vec<SubmittedBatch>,
}

impl FrameCollector {
    pub fn new(display_w: u32, display_h: u32) -> Self {
        Self {
            display_w,
            display_h,
            batches: Vec::new(),
        }
    }

    pub fn into_batches(self) -> Vec<SubmittedBatch> {
        self.batches
    }
}

/// C ABI callback installed in [`XmpOverlayFrameV1::submit_draw_list`].
///
/// # Safety
/// `submit_ctx` must point to a valid [`FrameCollector`] for the duration of the draw callback,
/// and `(vertices, indices, cmds)` must reference valid arrays of their declared counts.
pub unsafe extern "C" fn submit_draw_list_c(
    submit_ctx: *mut c_void,
    vertices: *const XmpVertex2d,
    vertex_count: u32,
    indices: *const u32,
    index_count: u32,
    cmds: *const XmpDrawCmd,
    cmd_count: u32,
) -> XmpStatus {
    if submit_ctx.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    if vertex_count == 0 || index_count == 0 || cmd_count == 0 {
        return XMP_OK;
    }
    if vertices.is_null() || indices.is_null() || cmds.is_null() {
        return XMP_ERR_INVALID_ARG;
    }
    // SAFETY: Caller passes `&mut FrameCollector` in `submit_ctx` and valid slice pointers.
    let collector = unsafe { &mut *(submit_ctx as *mut FrameCollector) };
    // SAFETY: Non-null and bounded by caller-provided counts.
    let v_slice = unsafe { std::slice::from_raw_parts(vertices, vertex_count as usize) };
    // SAFETY: Non-null and bounded by caller-provided counts.
    let i_slice = unsafe { std::slice::from_raw_parts(indices, index_count as usize) };
    // SAFETY: Non-null and bounded by caller-provided counts.
    let c_slice = unsafe { std::slice::from_raw_parts(cmds, cmd_count as usize) };

    let Some(bbox) = compute_batch_bbox(
        v_slice,
        i_slice,
        c_slice,
        collector.display_w,
        collector.display_h,
    ) else {
        return XMP_OK;
    };

    collector.batches.push(SubmittedBatch {
        vertices: v_slice.to_vec(),
        indices: i_slice.to_vec(),
        cmds: c_slice.to_vec(),
        bbox,
    });
    XMP_OK
}

/// Invokes a snapshot of draw callbacks and collects their submitted batches.
pub fn collect_frame_batches(
    callbacks: &[(XmpOverlayDrawCb, usize)],
    display_w: u32,
    display_h: u32,
    dt_seconds: f64,
) -> Vec<SubmittedBatch> {
    let mut collector = FrameCollector::new(display_w, display_h);
    let dpi_scale = (display_h as f32 / 1080.0).clamp(0.75, 3.0);
    let frame = XmpOverlayFrameV1 {
        size: std::mem::size_of::<XmpOverlayFrameV1>() as u32,
        display_width: display_w as f32,
        display_height: display_h as f32,
        dpi_scale,
        delta_seconds: dt_seconds,
        submit_ctx: (&raw mut collector).cast::<c_void>(),
        submit_draw_list: submit_draw_list_c,
    };
    for &(cb, user) in callbacks {
        // SAFETY: Registered plugin draw callback invoked with valid `XmpOverlayFrameV1` pointer.
        unsafe { cb(&raw const frame, user as *mut c_void) };
    }
    collector.into_batches()
}

fn compute_batch_bbox(
    vertices: &[XmpVertex2d],
    indices: &[u32],
    cmds: &[XmpDrawCmd],
    display_w: u32,
    display_h: u32,
) -> Option<[u32; 4]> {
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;

    for cmd in cmds {
        let start = cmd.idx_offset as usize;
        let end = start.saturating_add(cmd.elem_count as usize).min(indices.len());
        let v_off = cmd.vtx_offset as usize;
        let mut cmd_min_x = f32::INFINITY;
        let mut cmd_min_y = f32::INFINITY;
        let mut cmd_max_x = f32::NEG_INFINITY;
        let mut cmd_max_y = f32::NEG_INFINITY;
        for &idx in &indices[start..end] {
            if let Some(v) = vertices.get(idx as usize + v_off) {
                if v.pos[0].is_finite() && v.pos[1].is_finite() {
                    cmd_min_x = cmd_min_x.min(v.pos[0]);
                    cmd_min_y = cmd_min_y.min(v.pos[1]);
                    cmd_max_x = cmd_max_x.max(v.pos[0]);
                    cmd_max_y = cmd_max_y.max(v.pos[1]);
                }
            }
        }
        if cmd_min_x <= cmd_max_x && cmd_min_y <= cmd_max_y {
            min_x = min_x.min(cmd_min_x.max(cmd.clip_rect[0]));
            min_y = min_y.min(cmd_min_y.max(cmd.clip_rect[1]));
            max_x = max_x.max(cmd_max_x.min(cmd.clip_rect[2]));
            max_y = max_y.max(cmd_max_y.min(cmd.clip_rect[3]));
        }
    }

    if !min_x.is_finite() || !max_x.is_finite() {
        return None;
    }
    let x0 = (min_x.floor().max(0.0) as u32).min(display_w);
    let y0 = (min_y.floor().max(0.0) as u32).min(display_h);
    let x1 = (max_x.ceil().max(0.0) as u32).min(display_w);
    let y1 = (max_y.ceil().max(0.0) as u32).min(display_h);
    (x1 > x0 && y1 > y0).then_some([x0, y0, x1, y1])
}

fn rects_overlap(a: [u32; 4], b: [u32; 4]) -> bool {
    a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]
}

fn union_rect(a: [u32; 4], b: [u32; 4]) -> [u32; 4] {
    [a[0].min(b[0]), a[1].min(b[1]), a[2].max(b[2]), a[3].max(b[3])]
}

fn cluster_disjoint_rects(bboxes: &[[u32; 4]], max_panels: usize) -> Vec<[u32; 4]> {
    let mut out: Vec<[u32; 4]> = Vec::new();
    for &b in bboxes {
        out.push(b);
        // Coalesce any overlapping rectangles to guarantee disjoint screen regions.
        let mut merged = true;
        while merged {
            merged = false;
            'outer: for i in 0..out.len() {
                for j in (i + 1)..out.len() {
                    if rects_overlap(out[i], out[j]) {
                        out[i] = union_rect(out[i], out[j]);
                        out.remove(j);
                        merged = true;
                        break 'outer;
                    }
                }
            }
        }
    }
    while out.len() > max_panels {
        // Merge the pair with the smallest bounding-box area increase.
        let mut best_pair = (0usize, 1usize, u64::MAX);
        for i in 0..out.len() {
            for j in (i + 1)..out.len() {
                let u = union_rect(out[i], out[j]);
                let area = u64::from(u[2] - u[0]) * u64::from(u[3] - u[1]);
                if area < best_pair.2 {
                    best_pair = (i, j, area);
                }
            }
        }
        out[best_pair.0] = union_rect(out[best_pair.0], out[best_pair.1]);
        out.remove(best_pair.1);
    }
    out
}

fn try_axis_aligned_solid_quad(
    batch: &SubmittedBatch,
    idx_pos: usize,
    vtx_off: usize,
) -> Option<(i32, i32, i32, i32, u32)> {
    let idx = batch.indices.get(idx_pos..idx_pos + 6)?;
    let mut xs = [0.0f32; 6];
    let mut ys = [0.0f32; 6];
    let first_col = batch.vertices.get(idx[0] as usize + vtx_off)?.rgba_u32;
    let mut min_x = f32::INFINITY;
    let mut min_y = f32::INFINITY;
    let mut max_x = f32::NEG_INFINITY;
    let mut max_y = f32::NEG_INFINITY;
    for k in 0..6 {
        let v = batch.vertices.get(idx[k] as usize + vtx_off)?;
        if v.rgba_u32 != first_col {
            return None;
        }
        xs[k] = v.pos[0];
        ys[k] = v.pos[1];
        min_x = min_x.min(v.pos[0]);
        min_y = min_y.min(v.pos[1]);
        max_x = max_x.max(v.pos[0]);
        max_y = max_y.max(v.pos[1]);
    }
    for k in 0..6 {
        let on_x = (xs[k] - min_x).abs() < 0.01 || (xs[k] - max_x).abs() < 0.01;
        let on_y = (ys[k] - min_y).abs() < 0.01 || (ys[k] - max_y).abs() < 0.01;
        if !on_x || !on_y {
            return None;
        }
    }
    let rx0 = min_x.round() as i32;
    let ry0 = min_y.round() as i32;
    let rx1 = max_x.round() as i32;
    let ry1 = max_y.round() as i32;
    (rx1 > rx0 && ry1 > ry0).then_some((rx0, ry0, rx1, ry1, first_col))
}

#[inline]
fn blend_over_premul(dst_premul: u32, straight_rgba: u32) -> u32 {
    let sa = (straight_rgba >> 24) & 0xFF;
    if sa == 0 {
        return dst_premul;
    }
    let sr = ((straight_rgba & 0xFF) * sa + 127) / 255;
    let sg = (((straight_rgba >> 8) & 0xFF) * sa + 127) / 255;
    let sb = (((straight_rgba >> 16) & 0xFF) * sa + 127) / 255;
    if sa == 255 || dst_premul == 0 {
        return sr | (sg << 8) | (sb << 16) | (sa << 24);
    }
    let inv = 255 - sa;
    let dr = dst_premul & 0xFF;
    let dg = (dst_premul >> 8) & 0xFF;
    let db = (dst_premul >> 16) & 0xFF;
    let da = (dst_premul >> 24) & 0xFF;
    let or = (sr + (dr * inv + 127) / 255).min(255);
    let og = (sg + (dg * inv + 127) / 255).min(255);
    let ob = (sb + (db * inv + 127) / 255).min(255);
    let oa = (sa + (da * inv + 127) / 255).min(255);
    or | (og << 8) | (ob << 16) | (oa << 24)
}

fn fill_rect_clipped(
    panel: &mut OverlayPanel,
    clip: [i32; 4],
    rx0: i32,
    ry0: i32,
    rx1: i32,
    ry1: i32,
    rgba: u32,
) {
    if (rgba >> 24) == 0 {
        return;
    }
    let x0 = rx0.max(clip[0]);
    let y0 = ry0.max(clip[1]);
    let x1 = rx1.min(clip[2]);
    let y1 = ry1.min(clip[3]);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    let ox = panel.x as i32;
    let oy = panel.y as i32;
    let stride = panel.width as usize;
    for py in y0..y1 {
        let row_off = ((py - oy) as usize) * stride;
        let slice = &mut panel.pixels[row_off + (x0 - ox) as usize..row_off + (x1 - ox) as usize];
        if (rgba >> 24) == 255 {
            let opaque = (rgba & 0x00FF_FFFF) | 0xFF00_0000;
            slice.fill(opaque);
        } else {
            for dst in slice {
                *dst = blend_over_premul(*dst, rgba);
            }
        }
    }
}

fn rasterize_triangle(
    panel: &mut OverlayPanel,
    clip: [i32; 4],
    v0: &XmpVertex2d,
    v1: &XmpVertex2d,
    v2: &XmpVertex2d,
    tex: Option<&TextureRgba8>,
) {
    let min_x = (v0.pos[0].min(v1.pos[0]).min(v2.pos[0]).floor() as i32).max(clip[0]);
    let min_y = (v0.pos[1].min(v1.pos[1]).min(v2.pos[1]).floor() as i32).max(clip[1]);
    let max_x = (v0.pos[0].max(v1.pos[0]).max(v2.pos[0]).ceil() as i32).min(clip[2]);
    let max_y = (v0.pos[1].max(v1.pos[1]).max(v2.pos[1]).ceil() as i32).min(clip[3]);
    if max_x <= min_x || max_y <= min_y {
        return;
    }

    let edge = |ax: f32, ay: f32, bx: f32, by: f32, px: f32, py: f32| -> f32 {
        (px - ax) * (by - ay) - (py - ay) * (bx - ax)
    };
    let area = edge(
        v0.pos[0], v0.pos[1], v1.pos[0], v1.pos[1], v2.pos[0], v2.pos[1],
    );
    if area.abs() < 1e-5 {
        return;
    }
    let inv_area = 1.0 / area;
    let same_col = v0.rgba_u32 == v1.rgba_u32 && v1.rgba_u32 == v2.rgba_u32;

    let ox = panel.x as i32;
    let oy = panel.y as i32;
    let stride = panel.width as usize;

    for py in min_y..max_y {
        let cy = py as f32 + 0.5;
        let row_off = ((py - oy) as usize) * stride;
        for px in min_x..max_x {
            let cx = px as f32 + 0.5;
            let w0 = edge(v1.pos[0], v1.pos[1], v2.pos[0], v2.pos[1], cx, cy) * inv_area;
            let w1 = edge(v2.pos[0], v2.pos[1], v0.pos[0], v0.pos[1], cx, cy) * inv_area;
            let w2 = 1.0 - w0 - w1;
            if w0 < -1e-4 || w1 < -1e-4 || w2 < -1e-4 {
                continue;
            }
            let mut rgba = if same_col {
                v0.rgba_u32
            } else {
                interp_color(v0.rgba_u32, v1.rgba_u32, v2.rgba_u32, w0, w1, w2)
            };
            if let Some(t) = tex {
                let u = (w0 * v0.uv[0] + w1 * v1.uv[0] + w2 * v2.uv[0]).clamp(0.0, 1.0);
                let v = (w0 * v0.uv[1] + w1 * v1.uv[1] + w2 * v2.uv[1]).clamp(0.0, 1.0);
                let tx = ((u * t.width as f32) as u32).min(t.width - 1) as usize;
                let ty = ((v * t.height as f32) as u32).min(t.height - 1) as usize;
                let off = (ty * t.width as usize + tx) * 4;
                let tr = u32::from(t.pixels[off]);
                let tg = u32::from(t.pixels[off + 1]);
                let tb = u32::from(t.pixels[off + 2]);
                let ta = u32::from(t.pixels[off + 3]);
                let vr = rgba & 0xFF;
                let vg = (rgba >> 8) & 0xFF;
                let vb = (rgba >> 16) & 0xFF;
                let va = (rgba >> 24) & 0xFF;
                rgba = ((vr * tr + 127) / 255)
                    | (((vg * tg + 127) / 255) << 8)
                    | (((vb * tb + 127) / 255) << 16)
                    | (((va * ta + 127) / 255) << 24);
            }
            let idx = row_off + (px - ox) as usize;
            panel.pixels[idx] = blend_over_premul(panel.pixels[idx], rgba);
        }
    }
}

#[inline]
fn interp_color(c0: u32, c1: u32, c2: u32, w0: f32, w1: f32, w2: f32) -> u32 {
    let ch = |shift: u32| -> u32 {
        let a = ((c0 >> shift) & 0xFF) as f32;
        let b = ((c1 >> shift) & 0xFF) as f32;
        let c = ((c2 >> shift) & 0xFF) as f32;
        (a * w0 + b * w1 + c * w2).round().clamp(0.0, 255.0) as u32
    };
    ch(0) | (ch(8) << 8) | (ch(16) << 16) | (ch(24) << 24)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rasterizes_disjoint_pill_and_menu_panels_with_textures() {
        let mut state = OverlayState::new();
        let tex_id = state
            .create_texture(2, 1, &[255, 255, 255, 255, 255, 255, 255, 0])
            .unwrap();

        let mut collector = FrameCollector::new(1920, 1080);
        // Panel 1: top-left menu box [20..120, 20..80].
        let v1 = [
            XmpVertex2d { pos: [20.0, 20.0], uv: [0.0, 0.0], rgba_u32: 0xFF20_1010 },
            XmpVertex2d { pos: [120.0, 20.0], uv: [1.0, 0.0], rgba_u32: 0xFF20_1010 },
            XmpVertex2d { pos: [120.0, 80.0], uv: [1.0, 1.0], rgba_u32: 0xFF20_1010 },
            XmpVertex2d { pos: [20.0, 80.0], uv: [0.0, 1.0], rgba_u32: 0xFF20_1010 },
        ];
        let idx = [0u32, 1, 2, 0, 2, 3];
        let cmd1 = [XmpDrawCmd {
            elem_count: 6,
            idx_offset: 0,
            vtx_offset: 0,
            clip_rect: [0.0, 0.0, 1920.0, 1080.0],
            texture_id: XMP_OVERLAY_TEX_WHITE,
        }];
        unsafe {
            assert_eq!(
                submit_draw_list_c(
                    (&raw mut collector).cast(),
                    v1.as_ptr(),
                    4,
                    idx.as_ptr(),
                    6,
                    cmd1.as_ptr(),
                    1
                ),
                XMP_OK
            );
        }

        // Panel 2: top-right textured pill [1700..1800, 20..50].
        let v2 = [
            XmpVertex2d { pos: [1700.0, 20.0], uv: [0.0, 0.0], rgba_u32: 0x8000_FF00 },
            XmpVertex2d { pos: [1800.0, 20.0], uv: [0.25, 0.0], rgba_u32: 0x8000_FF00 },
            XmpVertex2d { pos: [1800.0, 50.0], uv: [0.25, 1.0], rgba_u32: 0x8000_FF00 },
            XmpVertex2d { pos: [1700.0, 50.0], uv: [0.0, 1.0], rgba_u32: 0x8000_FF00 },
        ];
        let cmd2 = [XmpDrawCmd {
            elem_count: 6,
            idx_offset: 0,
            vtx_offset: 0,
            clip_rect: [0.0, 0.0, 1920.0, 1080.0],
            texture_id: tex_id,
        }];
        unsafe {
            assert_eq!(
                submit_draw_list_c(
                    (&raw mut collector).cast(),
                    v2.as_ptr(),
                    4,
                    idx.as_ptr(),
                    6,
                    cmd2.as_ptr(),
                    1
                ),
                XMP_OK
            );
        }

        let panels = state.rasterize_batches(1920, 1080, &collector.into_batches());
        assert_eq!(panels.len(), 2, "disjoint regions must stay split rather than full-screen");
        assert_eq!((panels[0].x, panels[0].y, panels[0].width, panels[0].height), (20, 20, 100, 60));
        assert_eq!((panels[1].x, panels[1].y, panels[1].width, panels[1].height), (1700, 20, 100, 30));
        assert_eq!(panels[0].pixels[0], 0xFF20_1010);
        assert_ne!(panels[1].pixels[0] & 0x0000_FF00, 0);
    }
}
