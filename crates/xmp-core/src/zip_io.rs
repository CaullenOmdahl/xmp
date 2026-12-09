//! Low-level deterministic ZIP Store/Deflate codec and path-safe Central Directory parser.
//!
//! # Ownership, Threading, and Dataflow
//! [`ZipWriter`] buffers owned entry payloads in a lexicographically sorted `BTreeMap` and
//! emits reproducible PKWARE ZIP32 bytes with fixed MS-DOS timestamps (`1980-01-01`).
//! [`parse_zip_central_directory`] and [`read_zip_entry`] parse immutable byte slices,
//! reject path traversal and Unix symlink attributes, decompress via `miniz_oxide`, and
//! verify CRC-32 checksums via `crc32fast`.

use std::collections::BTreeMap;

use crate::error::{Result, XmpError};
use crate::manifest::validate_safe_relative_path;

const LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const EOCD_SIG: u32 = 0x0605_4b50;

const METHOD_STORE: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

const ZIP_VERSION_20: u16 = 20;
const VERSION_MADE_BY_UNIX_20: u16 = (3 << 8) | ZIP_VERSION_20;
const FLAG_UTF8: u16 = 0x0800;
const DOS_FIXED_TIME: u16 = 0x0000;
const DOS_FIXED_DATE_1980_01_01: u16 = 0x0021;
const UNIX_REGULAR_FILE_ATTRS: u32 = 0o100644 << 16;
const UNIX_FILE_TYPE_MASK: u32 = 0o170000;
const UNIX_SYMLINK_MODE: u32 = 0o120000;

/// Compression strategy used by [`ZipWriter`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ZipCompression {
    /// Selects Deflate (method 8) when strictly smaller than Store, otherwise Store (method 0).
    #[default]
    Auto,
    /// Uncompressed ZIP Store (method 0).
    Store,
    /// RFC 1951 Deflate compression (method 8).
    Deflate,
}

/// Metadata for a single file entry inside an [`crate::archive::XmpArchive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntryMeta {
    /// Normalized relative forward-slash path inside the archive.
    pub path: String,
    /// ZIP compression method (`0` = Store, `8` = Deflate).
    pub compression_method: u16,
    /// Expected CRC-32 checksum of the uncompressed payload.
    pub crc32: u32,
    /// Compressed byte size inside the archive.
    pub compressed_size: usize,
    /// Uncompressed byte size.
    pub uncompressed_size: usize,
    /// Byte offset of the Local File Header inside the archive buffer.
    pub(crate) local_header_offset: usize,
}

/// Deterministic in-memory ZIP archive builder supporting Store (0) and Deflate (8).
#[derive(Debug, Default)]
pub struct ZipWriter {
    files: BTreeMap<String, (Vec<u8>, ZipCompression)>,
}

impl ZipWriter {
    /// Creates an empty [`ZipWriter`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces an entry at `path` after validating path-traversal safety.
    pub fn add_file(
        &mut self,
        path: impl Into<String>,
        data: Vec<u8>,
        compression: ZipCompression,
    ) -> Result<()> {
        let path = path.into();
        validate_safe_relative_path(&path)?;
        self.files.insert(path, (data, compression));
        Ok(())
    }

    /// Serializes all added entries in lexicographical path order into deterministic ZIP bytes.
    pub fn finish(self) -> Result<Vec<u8>> {
        if self.files.len() > usize::from(u16::MAX) {
            return Err(XmpError::InvalidArchive(
                "archive exceeds 65535 ZIP entry limit".to_string(),
            ));
        }

        let mut buf = Vec::new();
        let mut central_records = Vec::with_capacity(self.files.len());

        for (path, (uncompressed, strategy)) in self.files {
            let name_bytes = path.as_bytes();
            let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
                XmpError::InvalidArchive(format!("entry path '{path}' exceeds u16 length"))
            })?;
            let uncompressed_len = u32::try_from(uncompressed.len()).map_err(|_| {
                XmpError::InvalidArchive(format!("entry '{path}' exceeds 4 GiB ZIP32 limit"))
            })?;
            let crc32 = crc32fast::hash(&uncompressed);

            let (method, payload) = match strategy {
                ZipCompression::Store => (METHOD_STORE, uncompressed),
                ZipCompression::Deflate => {
                    let deflated = miniz_oxide::deflate::compress_to_vec(&uncompressed, 6);
                    (METHOD_DEFLATE, deflated)
                }
                ZipCompression::Auto => {
                    if uncompressed.is_empty() {
                        (METHOD_STORE, uncompressed)
                    } else {
                        let deflated = miniz_oxide::deflate::compress_to_vec(&uncompressed, 6);
                        if deflated.len() < uncompressed.len() {
                            (METHOD_DEFLATE, deflated)
                        } else {
                            (METHOD_STORE, uncompressed)
                        }
                    }
                }
            };

            let compressed_len = u32::try_from(payload.len()).map_err(|_| {
                XmpError::InvalidArchive(format!(
                    "compressed entry '{path}' exceeds 4 GiB ZIP32 limit"
                ))
            })?;
            let local_offset = u32::try_from(buf.len()).map_err(|_| {
                XmpError::InvalidArchive("archive offset exceeds 4 GiB ZIP32 limit".to_string())
            })?;

            buf.extend_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
            buf.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
            buf.extend_from_slice(&FLAG_UTF8.to_le_bytes());
            buf.extend_from_slice(&method.to_le_bytes());
            buf.extend_from_slice(&DOS_FIXED_TIME.to_le_bytes());
            buf.extend_from_slice(&DOS_FIXED_DATE_1980_01_01.to_le_bytes());
            buf.extend_from_slice(&crc32.to_le_bytes());
            buf.extend_from_slice(&compressed_len.to_le_bytes());
            buf.extend_from_slice(&uncompressed_len.to_le_bytes());
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(name_bytes);
            buf.extend_from_slice(&payload);

            central_records.push((
                path,
                method,
                crc32,
                compressed_len,
                uncompressed_len,
                local_offset,
            ));
        }

        let cd_offset = u32::try_from(buf.len()).map_err(|_| {
            XmpError::InvalidArchive(
                "central directory offset exceeds 4 GiB ZIP32 limit".to_string(),
            )
        })?;
        let cd_start_len = buf.len();
        let entry_count = central_records.len() as u16;

        for (path, method, crc32, compressed_len, uncompressed_len, local_offset) in central_records
        {
            let name_bytes = path.as_bytes();
            let name_len = name_bytes.len() as u16;

            buf.extend_from_slice(&CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            buf.extend_from_slice(&VERSION_MADE_BY_UNIX_20.to_le_bytes());
            buf.extend_from_slice(&ZIP_VERSION_20.to_le_bytes());
            buf.extend_from_slice(&FLAG_UTF8.to_le_bytes());
            buf.extend_from_slice(&method.to_le_bytes());
            buf.extend_from_slice(&DOS_FIXED_TIME.to_le_bytes());
            buf.extend_from_slice(&DOS_FIXED_DATE_1980_01_01.to_le_bytes());
            buf.extend_from_slice(&crc32.to_le_bytes());
            buf.extend_from_slice(&compressed_len.to_le_bytes());
            buf.extend_from_slice(&uncompressed_len.to_le_bytes());
            buf.extend_from_slice(&name_len.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&UNIX_REGULAR_FILE_ATTRS.to_le_bytes());
            buf.extend_from_slice(&local_offset.to_le_bytes());
            buf.extend_from_slice(name_bytes);
        }

        let cd_size = u32::try_from(buf.len() - cd_start_len).map_err(|_| {
            XmpError::InvalidArchive("central directory size exceeds 4 GiB".to_string())
        })?;

        buf.extend_from_slice(&EOCD_SIG.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&entry_count.to_le_bytes());
        buf.extend_from_slice(&entry_count.to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());

        Ok(buf)
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| XmpError::InvalidArchive("truncated ZIP header (u16)".to_string()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| XmpError::InvalidArchive("truncated ZIP header (u32)".to_string()))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn find_eocd_offset(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 22 {
        return Err(XmpError::InvalidArchive(
            "buffer too small to be a valid ZIP archive".to_string(),
        ));
    }
    let max_back = bytes.len().min(22 + usize::from(u16::MAX));
    let search_start = bytes.len() - max_back;
    for pos in (search_start..=bytes.len() - 22).rev() {
        if read_u32_le(bytes, pos)? == EOCD_SIG {
            let comment_len = usize::from(read_u16_le(bytes, pos + 20)?);
            if pos + 22 + comment_len == bytes.len() {
                return Ok(pos);
            }
        }
    }
    Err(XmpError::InvalidArchive(
        "ZIP End of Central Directory (EOCD) record not found".to_string(),
    ))
}

pub(crate) fn parse_zip_central_directory(
    bytes: &[u8],
) -> Result<BTreeMap<String, ArchiveEntryMeta>> {
    let eocd = find_eocd_offset(bytes)?;
    let disk_num = read_u16_le(bytes, eocd + 4)?;
    let cd_disk = read_u16_le(bytes, eocd + 6)?;
    if disk_num != 0 || cd_disk != 0 {
        return Err(XmpError::InvalidArchive(
            "multi-disk ZIP archives are not supported".to_string(),
        ));
    }

    let total_entries = usize::from(read_u16_le(bytes, eocd + 10)?);
    let cd_size = read_u32_le(bytes, eocd + 12)? as usize;
    let cd_offset = read_u32_le(bytes, eocd + 16)? as usize;
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| XmpError::InvalidArchive("central directory bounds overflow".to_string()))?;
    if cd_end > eocd {
        return Err(XmpError::InvalidArchive(
            "central directory overlaps EOCD record".to_string(),
        ));
    }

    let mut entries = BTreeMap::new();
    let mut cursor = cd_offset;

    for _ in 0..total_entries {
        if cursor + 46 > cd_end {
            return Err(XmpError::InvalidArchive(
                "truncated central directory header".to_string(),
            ));
        }
        let sig = read_u32_le(bytes, cursor)?;
        if sig != CENTRAL_DIR_HEADER_SIG {
            return Err(XmpError::InvalidArchive(format!(
                "invalid central directory header signature 0x{sig:08x}"
            )));
        }

        let version_made_by = read_u16_le(bytes, cursor + 4)?;
        let flags = read_u16_le(bytes, cursor + 8)?;
        if (flags & 0x0001) != 0 {
            return Err(XmpError::InvalidArchive(
                "encrypted ZIP entries are forbidden".to_string(),
            ));
        }
        let method = read_u16_le(bytes, cursor + 10)?;
        if method != METHOD_STORE && method != METHOD_DEFLATE {
            return Err(XmpError::InvalidArchive(format!(
                "unsupported ZIP compression method {method} (only Store=0 and Deflate=8 allowed)"
            )));
        }
        let crc32 = read_u32_le(bytes, cursor + 16)?;
        let compressed_size = read_u32_le(bytes, cursor + 20)? as usize;
        let uncompressed_size = read_u32_le(bytes, cursor + 24)? as usize;
        let name_len = usize::from(read_u16_le(bytes, cursor + 28)?);
        let extra_len = usize::from(read_u16_le(bytes, cursor + 30)?);
        let comment_len = usize::from(read_u16_le(bytes, cursor + 32)?);
        let external_attrs = read_u32_le(bytes, cursor + 38)?;
        let local_header_offset = read_u32_le(bytes, cursor + 42)? as usize;

        let name_end = cursor + 46 + name_len;
        let record_end = name_end + extra_len + comment_len;
        if record_end > cd_end {
            return Err(XmpError::InvalidArchive(
                "central directory entry variable fields exceed bounds".to_string(),
            ));
        }

        let raw_name = std::str::from_utf8(&bytes[cursor + 46..name_end]).map_err(|_| {
            XmpError::InvalidArchive("ZIP entry name is not valid UTF-8".to_string())
        })?;

        let host_os = version_made_by >> 8;
        if host_os == 3 {
            let unix_mode = (external_attrs >> 16) & UNIX_FILE_TYPE_MASK;
            if unix_mode == UNIX_SYMLINK_MODE {
                return Err(XmpError::UnsafePath {
                    path: raw_name.to_string(),
                    reason: "symbolic link entries are forbidden in XMP archives".to_string(),
                });
            }
        }

        if let Some(dir_trimmed) = raw_name.strip_suffix('/') {
            if !dir_trimmed.is_empty() {
                validate_safe_relative_path(dir_trimmed)?;
            }
            cursor = record_end;
            continue;
        }

        validate_safe_relative_path(raw_name)?;

        if entries.contains_key(raw_name) {
            return Err(XmpError::InvalidArchive(format!(
                "duplicate file entry '{raw_name}' in ZIP central directory"
            )));
        }

        entries.insert(
            raw_name.to_string(),
            ArchiveEntryMeta {
                path: raw_name.to_string(),
                compression_method: method,
                crc32,
                compressed_size,
                uncompressed_size,
                local_header_offset,
            },
        );
        cursor = record_end;
    }

    Ok(entries)
}

pub(crate) fn read_zip_entry(
    bytes: &[u8],
    entries: &BTreeMap<String, ArchiveEntryMeta>,
    path: &str,
) -> Result<Vec<u8>> {
    let meta = entries.get(path).ok_or_else(|| XmpError::MissingEntry {
        path: path.to_string(),
    })?;

    let lfh = meta.local_header_offset;
    if lfh + 30 > bytes.len() {
        return Err(XmpError::InvalidArchive(format!(
            "local file header for '{path}' is out of bounds"
        )));
    }
    let sig = read_u32_le(bytes, lfh)?;
    if sig != LOCAL_FILE_HEADER_SIG {
        return Err(XmpError::InvalidArchive(format!(
            "invalid local file header signature 0x{sig:08x} for '{path}'"
        )));
    }

    let local_method = read_u16_le(bytes, lfh + 8)?;
    if local_method != meta.compression_method {
        return Err(XmpError::InvalidArchive(format!(
            "compression method mismatch between local and central headers for '{path}'"
        )));
    }
    let local_name_len = usize::from(read_u16_le(bytes, lfh + 26)?);
    let local_extra_len = usize::from(read_u16_le(bytes, lfh + 28)?);

    let data_start = lfh
        .checked_add(30)
        .and_then(|v| v.checked_add(local_name_len))
        .and_then(|v| v.checked_add(local_extra_len))
        .ok_or_else(|| XmpError::InvalidArchive("local header offset overflow".to_string()))?;
    let data_end = data_start
        .checked_add(meta.compressed_size)
        .ok_or_else(|| XmpError::InvalidArchive("compressed payload bounds overflow".to_string()))?;
    if data_end > bytes.len() {
        return Err(XmpError::InvalidArchive(format!(
            "compressed payload for '{path}' exceeds archive size"
        )));
    }

    let compressed_slice = &bytes[data_start..data_end];
    let uncompressed = match meta.compression_method {
        METHOD_STORE => {
            if meta.compressed_size != meta.uncompressed_size {
                return Err(XmpError::InvalidArchive(format!(
                    "Store entry '{path}' compressed_size != uncompressed_size"
                )));
            }
            compressed_slice.to_vec()
        }
        METHOD_DEFLATE => miniz_oxide::inflate::decompress_to_vec_with_limit(
            compressed_slice,
            meta.uncompressed_size,
        )
        .map_err(|err| {
            XmpError::InvalidArchive(format!("Deflate decompression failed for '{path}': {err}"))
        })?,
        other => {
            return Err(XmpError::InvalidArchive(format!(
                "unsupported compression method {other} for '{path}'"
            )));
        }
    };

    if uncompressed.len() != meta.uncompressed_size {
        return Err(XmpError::InvalidArchive(format!(
            "uncompressed size mismatch for '{path}': expected {}, got {}",
            meta.uncompressed_size,
            uncompressed.len()
        )));
    }

    let actual_crc = crc32fast::hash(&uncompressed);
    if actual_crc != meta.crc32 {
        return Err(XmpError::InvalidArchive(format!(
            "CRC-32 mismatch for '{path}': expected 0x{:08x}, got 0x{:08x}",
            meta.crc32, actual_crc
        )));
    }

    Ok(uncompressed)
}
