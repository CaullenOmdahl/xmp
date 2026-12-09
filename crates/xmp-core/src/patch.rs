//! Declarative `patches/*.toml` parser, AOB pattern matcher, and interval conflict detector.
//!
//! # Ownership, Threading, and Dataflow
//! [`PatchFile`] and [`PatchInterval`] own their parsed byte vectors and metadata strings
//! (`Clone + Send + Sync + 'static`). Static RVA intervals or image-resolved AOB intervals
//! flow into [`detect_interval_conflicts`] to identify overlapping memory writes across
//! multiple packages before guest execution begins.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{Result, XmpError};

/// Parsed declarative patch TOML document (`patches/*.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchFile {
    /// Ordered list of declarative binary patches.
    pub patches: Vec<PatchEntry>,
}

/// Single `[[patches]]` rule inside a [`PatchFile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchEntry {
    /// Human-readable patch identifier unique within the file.
    pub name: String,
    /// Array-of-bytes hex signature with `??` byte wildcards (mutually exclusive with `rva`).
    #[serde(default)]
    pub pattern: Option<String>,
    /// Static relative virtual address from image base (mutually exclusive with `pattern`).
    #[serde(default)]
    pub rva: Option<usize>,
    /// Signed byte displacement added to the matched pattern address or `rva`.
    #[serde(default)]
    pub offset: isize,
    /// Optional hex bytes expected at the target address prior to writing.
    #[serde(default)]
    pub expect: Option<String>,
    /// Hex bytes written at the resolved target address.
    pub write: String,
}

/// Concrete `[start, end)` half-open RVA write range resolved from a [`PatchEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchInterval {
    /// Package ID owning this patch.
    pub plugin_id: String,
    /// Declarative patch rule name.
    pub patch_name: String,
    /// Inclusive start RVA (`>= 0`).
    pub start: usize,
    /// Exclusive end RVA (`start + write_bytes.len()`).
    pub end: usize,
    /// Optional expected pre-patch bytes.
    pub expect_bytes: Option<Vec<u8>>,
    /// Replacement bytes written to `[start, end)`.
    pub write_bytes: Vec<u8>,
}

/// Overlap detected between two [`PatchInterval`] ranges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchConflict {
    /// First package ID involved in the overlap.
    pub first_plugin_id: String,
    /// First patch rule name.
    pub first_patch_name: String,
    /// Second package ID involved in the overlap.
    pub second_plugin_id: String,
    /// Second patch rule name.
    pub second_patch_name: String,
    /// Inclusive start RVA of the overlapping region.
    pub overlap_start: usize,
    /// Exclusive end RVA of the overlapping region.
    pub overlap_end: usize,
    /// True when both patches write identical byte values across `[overlap_start, overlap_end)`.
    pub identical_bytes: bool,
}

impl PatchFile {
    /// Parses and validates a declarative `patches/*.toml` document from UTF-8 text.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let file: Self = toml::from_str(input).map_err(|err| XmpError::TomlParse {
            context: "patch.toml".to_string(),
            message: err.to_string(),
        })?;
        file.validate()?;
        Ok(file)
    }

    /// Reads, parses, and validates a declarative patch TOML file from disk.
    pub fn from_path(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path).map_err(|err| XmpError::io(path, err))?;
        Self::from_toml_str(&content)
    }

    /// Validates every [`PatchEntry`] in this file.
    pub fn validate(&self) -> Result<()> {
        if self.patches.is_empty() {
            return Err(XmpError::InvalidPatch {
                context: "patches".to_string(),
                reason: "patch file must contain at least one [[patches]] entry".to_string(),
            });
        }
        let mut names = std::collections::BTreeSet::new();
        for entry in &self.patches {
            entry.validate()?;
            if !names.insert(entry.name.as_str()) {
                return Err(XmpError::InvalidPatch {
                    context: entry.name.clone(),
                    reason: "duplicate patch name in patch file".to_string(),
                });
            }
        }
        Ok(())
    }

    /// Resolves all determinable [`PatchInterval`]s for `plugin_id`.
    ///
    /// When `image` is `None`, only static `rva`-based patches yield intervals; when `image`
    /// is `Some`, AOB `pattern` patches are also scanned and `expect` bytes are verified.
    pub fn resolve_intervals(
        &self,
        plugin_id: &str,
        image: Option<&[u8]>,
    ) -> Result<Vec<PatchInterval>> {
        let mut out = Vec::new();
        for entry in &self.patches {
            if let Some(interval) = entry.resolve_interval(plugin_id, image)? {
                out.push(interval);
            }
        }
        Ok(out)
    }
}

impl PatchEntry {
    /// Validates syntax, addressing mode exclusivity, hex encoding, and non-negative RVA offset.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            return Err(XmpError::InvalidPatch {
                context: "<unnamed>".to_string(),
                reason: "patch name must not be empty".to_string(),
            });
        }

        match (&self.pattern, self.rva) {
            (Some(_), Some(_)) => {
                return Err(XmpError::InvalidPatch {
                    context: self.name.clone(),
                    reason: "cannot specify both 'pattern' and 'rva' on the same patch".to_string(),
                });
            }
            (None, None) => {
                return Err(XmpError::InvalidPatch {
                    context: self.name.clone(),
                    reason: "patch must specify either 'pattern' or 'rva'".to_string(),
                });
            }
            (Some(pattern), None) => {
                let parsed = parse_aob_pattern(pattern).map_err(|reason| XmpError::InvalidPatch {
                    context: self.name.clone(),
                    reason,
                })?;
                if parsed.iter().all(Option::is_none) {
                    return Err(XmpError::InvalidPatch {
                        context: self.name.clone(),
                        reason: "AOB pattern must contain at least one concrete byte".to_string(),
                    });
                }
            }
            (None, Some(base_rva)) => {
                checked_apply_offset(base_rva, self.offset, &self.name)?;
            }
        }

        let write_bytes =
            parse_hex_bytes(&self.write).map_err(|reason| XmpError::InvalidPatch {
                context: self.name.clone(),
                reason: format!("invalid 'write' hex: {reason}"),
            })?;
        if write_bytes.is_empty() {
            return Err(XmpError::InvalidPatch {
                context: self.name.clone(),
                reason: "'write' byte sequence must not be empty".to_string(),
            });
        }

        if let Some(ref expect) = self.expect {
            let expect_bytes = parse_hex_bytes(expect).map_err(|reason| XmpError::InvalidPatch {
                context: self.name.clone(),
                reason: format!("invalid 'expect' hex: {reason}"),
            })?;
            if expect_bytes.is_empty() {
                return Err(XmpError::InvalidPatch {
                    context: self.name.clone(),
                    reason: "'expect' byte sequence must not be empty when present".to_string(),
                });
            }
        }

        Ok(())
    }

    /// Resolves this patch into a concrete [`PatchInterval`], optionally scanning `image`.
    pub fn resolve_interval(
        &self,
        plugin_id: &str,
        image: Option<&[u8]>,
    ) -> Result<Option<PatchInterval>> {
        self.validate()?;
        let write_bytes =
            parse_hex_bytes(&self.write).map_err(|reason| XmpError::InvalidPatch {
                context: self.name.clone(),
                reason,
            })?;
        let expect_bytes = match self.expect.as_deref() {
            Some(hex) => Some(
                parse_hex_bytes(hex).map_err(|reason| XmpError::InvalidPatch {
                    context: self.name.clone(),
                    reason,
                })?,
            ),
            None => None,
        };

        let base_addr = match (&self.pattern, self.rva) {
            (None, Some(rva)) => rva,
            (Some(pattern_str), None) => {
                let Some(img) = image else {
                    return Ok(None);
                };
                let pat =
                    parse_aob_pattern(pattern_str).map_err(|reason| XmpError::InvalidPatch {
                        context: self.name.clone(),
                        reason,
                    })?;
                let matches = scan_aob(img, &pat);
                match matches.as_slice() {
                    [] => {
                        return Err(XmpError::InvalidPatch {
                            context: self.name.clone(),
                            reason: "AOB pattern matched 0 locations in target image".to_string(),
                        });
                    }
                    [single] => *single,
                    many => {
                        return Err(XmpError::InvalidPatch {
                            context: self.name.clone(),
                            reason: format!(
                                "AOB pattern matched {} ambiguous locations in target image",
                                many.len()
                            ),
                        });
                    }
                }
            }
            _ => unreachable!("validated exclusivity"),
        };

        let start = checked_apply_offset(base_addr, self.offset, &self.name)?;
        let end = start
            .checked_add(write_bytes.len())
            .ok_or_else(|| XmpError::InvalidPatch {
                context: self.name.clone(),
                reason: "resolved patch end address overflowed usize".to_string(),
            })?;

        if let Some(img) = image {
            if end > img.len() {
                return Err(XmpError::InvalidPatch {
                    context: self.name.clone(),
                    reason: format!(
                        "patch write range [0x{start:x}, 0x{end:x}) exceeds image size 0x{:x}",
                        img.len()
                    ),
                });
            }
            if let Some(ref exp) = expect_bytes {
                let exp_end = start.saturating_add(exp.len());
                if exp_end > img.len() || &img[start..exp_end] != exp.as_slice() {
                    return Err(XmpError::InvalidPatch {
                        context: self.name.clone(),
                        reason: format!(
                            "expected bytes at 0x{start:x} did not match target image contents"
                        ),
                    });
                }
            }
        }

        Ok(Some(PatchInterval {
            plugin_id: plugin_id.to_string(),
            patch_name: self.name.clone(),
            start,
            end,
            expect_bytes,
            write_bytes,
        }))
    }
}

fn checked_apply_offset(base: usize, offset: isize, name: &str) -> Result<usize> {
    let base_i128 = base as i128;
    let resolved = base_i128 + (offset as i128);
    if resolved < 0 || resolved > (usize::MAX as i128) {
        return Err(XmpError::InvalidPatch {
            context: name.to_string(),
            reason: format!("resolved address ({base} + {offset}) is out of valid RVA bounds"),
        });
    }
    Ok(resolved as usize)
}

/// Parses a hex byte string (whitespace-separated or contiguous) into raw bytes.
pub fn parse_hex_bytes(input: &str) -> std::result::Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("hex string is empty".to_string());
    }

    if trimmed.contains(char::is_whitespace) {
        let mut out = Vec::new();
        for token in trimmed.split_whitespace() {
            let clean = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"))
                .unwrap_or(token);
            if clean.len() != 2 {
                return Err(format!(
                    "expected 2-digit hex byte token, found '{token}'"
                ));
            }
            let byte = u8::from_str_radix(clean, 16)
                .map_err(|_| format!("invalid hex byte token '{token}'"))?;
            out.push(byte);
        }
        Ok(out)
    } else {
        let clean = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        if !clean.len().is_multiple_of(2) {
            return Err("contiguous hex string must have an even number of digits".to_string());
        }
        let mut out = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().as_chunks::<2>().0 {
            let pair = std::str::from_utf8(chunk).map_err(|_| "non-ASCII hex digit".to_string())?;
            let byte = u8::from_str_radix(pair, 16)
                .map_err(|_| format!("invalid hex byte '{pair}'"))?;
            out.push(byte);
        }
        Ok(out)
    }
}

/// Parses an AOB hex signature string supporting `??` (or `?` in whitespace mode) byte wildcards.
pub fn parse_aob_pattern(input: &str) -> std::result::Result<Vec<Option<u8>>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("AOB pattern is empty".to_string());
    }

    if trimmed.contains(char::is_whitespace) {
        let mut out = Vec::new();
        for token in trimmed.split_whitespace() {
            if token == "??" || token == "?" {
                out.push(None);
                continue;
            }
            if token.len() != 2 {
                return Err(format!(
                    "expected 2-digit hex byte or '??' wildcard, found '{token}'"
                ));
            }
            let byte = u8::from_str_radix(token, 16)
                .map_err(|_| format!("invalid AOB hex token '{token}'"))?;
            out.push(Some(byte));
        }
        Ok(out)
    } else {
        if !trimmed.len().is_multiple_of(2) {
            return Err("contiguous AOB pattern must have an even length".to_string());
        }
        let mut out = Vec::with_capacity(trimmed.len() / 2);
        for chunk in trimmed.as_bytes().as_chunks::<2>().0 {
            if chunk == b"??" {
                out.push(None);
            } else {
                let pair = std::str::from_utf8(chunk)
                    .map_err(|_| "non-ASCII character in AOB pattern".to_string())?;
                let byte = u8::from_str_radix(pair, 16)
                    .map_err(|_| format!("invalid AOB hex pair '{pair}'"))?;
                out.push(Some(byte));
            }
        }
        Ok(out)
    }
}

/// Scans `haystack` for all byte offsets matching `pattern`.
pub fn scan_aob(haystack: &[u8], pattern: &[Option<u8>]) -> Vec<usize> {
    if pattern.is_empty() || pattern.len() > haystack.len() {
        return Vec::new();
    }
    let mut matches = Vec::new();
    'window: for (offset, window) in haystack.windows(pattern.len()).enumerate() {
        for (actual, expected) in window.iter().zip(pattern.iter()) {
            if let Some(exp) = expected {
                if actual != exp {
                    continue 'window;
                }
            }
        }
        matches.push(offset);
    }
    matches
}

/// Encodes raw bytes as uppercase continuous hexadecimal (for lockfiles and diagnostics).
pub fn encode_hex_upper(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Detects all pairwise overlapping write intervals across a slice of [`PatchInterval`]s.
pub fn detect_interval_conflicts(intervals: &[PatchInterval]) -> Vec<PatchConflict> {
    let mut sorted: Vec<&PatchInterval> = intervals
        .iter()
        .filter(|iv| iv.start < iv.end)
        .collect();
    sorted.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| a.end.cmp(&b.end))
            .then_with(|| a.plugin_id.cmp(&b.plugin_id))
            .then_with(|| a.patch_name.cmp(&b.patch_name))
    });

    let mut conflicts = Vec::new();
    for i in 0..sorted.len() {
        let first = sorted[i];
        for second in &sorted[(i + 1)..] {
            if second.start >= first.end {
                break;
            }
            let overlap_start = first.start.max(second.start);
            let overlap_end = first.end.min(second.end);
            let first_slice =
                &first.write_bytes[(overlap_start - first.start)..(overlap_end - first.start)];
            let second_slice =
                &second.write_bytes[(overlap_start - second.start)..(overlap_end - second.start)];

            conflicts.push(PatchConflict {
                first_plugin_id: first.plugin_id.clone(),
                first_patch_name: first.patch_name.clone(),
                second_plugin_id: second.plugin_id.clone(),
                second_patch_name: second.patch_name.clone(),
                overlap_start,
                overlap_end,
                identical_bytes: first_slice == second_slice,
            });
        }
    }
    conflicts
}
