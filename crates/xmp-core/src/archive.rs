//! Deterministic `.xmp` archive container, SHA-256 entrypoint verifier, and package loader.
//!
//! # Ownership, Threading, and Dataflow
//! [`XmpArchive`] owns the raw `.xmp` byte buffer, its parsed [`Manifest`], and an immutable
//! sorted `BTreeMap` index of Central Directory records (`Clone + Send + Sync + 'static`).
//! [`pack_directory`] scans a source folder deterministically, rejects symlinks and unsafe
//! relative paths, computes or verifies entrypoint SHA-256 digests, auto-populates missing
//! `sha256` fields inside the archived `manifest.toml`, and delegates ZIP encoding to
//! [`ZipWriter`].

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::error::{Result, XmpError};
use crate::manifest::{validate_safe_relative_path, EntrypointKind, Manifest};
use crate::patch::PatchFile;
use crate::zip_io::{parse_zip_central_directory, read_zip_entry};
pub use crate::zip_io::{ArchiveEntryMeta, ZipCompression, ZipWriter};

/// Verification report for a declared `[[entrypoints]]` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntrypoint {
    /// Effective slot name.
    pub slot: String,
    /// Relative path declared in `manifest.toml`.
    pub path: String,
    /// Computed 64-character lowercase hexadecimal SHA-256 digest.
    pub sha256: String,
    /// Uncompressed payload size in bytes.
    pub size_bytes: usize,
}

/// Summary returned after packing a directory into an `.xmp` archive.
#[derive(Debug, Clone, PartialEq)]
pub struct PackReport {
    /// Final manifest stored inside the `.xmp` (with all entrypoint `sha256` fields populated).
    pub manifest: Manifest,
    /// Total number of file entries written to the archive.
    pub entry_count: usize,
    /// Total size of the generated `.xmp` archive in bytes.
    pub archive_size_bytes: usize,
    /// Lowercase 64-character hex SHA-256 digest of the `.xmp` archive itself.
    pub archive_sha256: String,
}

/// Parsed, path-validated `.xmp` ZIP archive held in memory.
#[derive(Debug, Clone)]
pub struct XmpArchive {
    bytes: Vec<u8>,
    archive_sha256: String,
    entries: BTreeMap<String, ArchiveEntryMeta>,
    manifest: Manifest,
}

/// Unified read-only view over either an unpacked package directory or a `.xmp` archive.
#[derive(Debug, Clone)]
pub enum PackageSource {
    /// Unpacked package directory on the host filesystem.
    Directory {
        /// Canonical or provided root directory containing `manifest.toml`.
        root: PathBuf,
        /// Validated package manifest.
        manifest: Manifest,
        /// Sorted relative forward-slash file inventory under `root`.
        files: BTreeMap<String, PathBuf>,
        /// Deterministic tree SHA-256 representing the unpacked directory state.
        content_sha256: String,
    },
    /// Packed `.xmp` archive loaded from disk or memory.
    Archive {
        /// Optional source path on disk if opened from a file.
        origin: Option<PathBuf>,
        /// Parsed and verified archive container.
        archive: XmpArchive,
    },
}

/// Computes the lowercase 64-character hexadecimal SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    format_sha256(Sha256::digest(data).as_slice())
}

impl XmpArchive {
    /// Opens, parses, and validates an `.xmp` archive file from disk.
    pub fn open(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).map_err(|err| XmpError::io(path, err))?;
        Self::from_bytes(bytes)
    }

    /// Parses an `.xmp` ZIP archive from raw bytes, validating path safety and `manifest.toml`.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self> {
        let entries = parse_zip_central_directory(&bytes)?;
        let archive_sha256 = sha256_hex(&bytes);
        let manifest_bytes = read_zip_entry(&bytes, &entries, "manifest.toml")?;
        let manifest_str = std::str::from_utf8(&manifest_bytes).map_err(|_| {
            XmpError::InvalidArchive("manifest.toml is not valid UTF-8".to_string())
        })?;
        let manifest = Manifest::from_toml_str(manifest_str)?;

        let archive = Self {
            bytes,
            archive_sha256,
            entries,
            manifest,
        };
        archive.verify_entrypoints()?;
        Ok(archive)
    }

    /// Validated [`Manifest`] contained at the archive root.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Lowercase 64-character hex SHA-256 digest of the entire `.xmp` file.
    pub fn archive_sha256(&self) -> &str {
        &self.archive_sha256
    }

    /// Total compressed `.xmp` byte size.
    pub fn archive_size_bytes(&self) -> usize {
        self.bytes.len()
    }

    /// Ordered map of every file entry inside the archive.
    pub fn entries(&self) -> &BTreeMap<String, ArchiveEntryMeta> {
        &self.entries
    }

    /// Sorted list of relative entry paths inside the archive.
    pub fn entry_names(&self) -> Vec<&str> {
        self.entries.keys().map(String::as_str).collect()
    }

    /// Returns `true` if an exact file entry exists at `path`.
    pub fn has_entry(&self, path: &str) -> bool {
        self.entries.contains_key(path)
    }

    /// Decompresses, CRC-verifies, and returns the raw bytes of `path`.
    pub fn read_entry(&self, path: &str) -> Result<Vec<u8>> {
        read_zip_entry(&self.bytes, &self.entries, path)
    }

    /// Verifies existence and SHA-256 digests of every declared `[[entrypoints]]` item
    /// (requiring all packed entrypoints to carry matching `sha256` digests) and parses
    /// any `patch_toml` files.
    pub fn verify_entrypoints(&self) -> Result<Vec<VerifiedEntrypoint>> {
        let mut verified = Vec::with_capacity(self.manifest.entrypoints.len());
        for ep in &self.manifest.entrypoints {
            let (actual_sha256, size_bytes) = self.compute_entrypoint_digest(ep.kind, &ep.path)?;
            match ep.sha256.as_deref() {
                Some(expected) => {
                    if !actual_sha256.eq_ignore_ascii_case(expected) {
                        return Err(XmpError::HashMismatch {
                            path: ep.path.clone(),
                            expected: expected.to_ascii_lowercase(),
                            actual: actual_sha256,
                        });
                    }
                }
                None => {
                    return Err(XmpError::ManifestValidation(format!(
                        "packed archive entrypoint '{}' is missing required sha256 digest",
                        ep.path
                    )));
                }
            }

            if ep.kind == EntrypointKind::PatchToml {
                let raw = self.read_entry(&ep.path)?;
                let text = std::str::from_utf8(&raw).map_err(|_| XmpError::InvalidPatch {
                    context: ep.path.clone(),
                    reason: "patch TOML file is not valid UTF-8".to_string(),
                })?;
                PatchFile::from_toml_str(text)?;
            }

            verified.push(VerifiedEntrypoint {
                slot: ep.effective_slot().to_string(),
                path: ep.path.clone(),
                sha256: actual_sha256,
                size_bytes,
            });
        }

        if let Some(ref settings) = self.manifest.settings {
            if let Some(ref schema_path) = settings.schema {
                if !self.has_entry(schema_path) {
                    return Err(XmpError::MissingEntry {
                        path: schema_path.clone(),
                    });
                }
            }
        }

        Ok(verified)
    }

    /// Safely extracts all archive entries into `dest_dir`, verifying CRC-32 and entry digests.
    pub fn extract_to(&self, dest_dir: &Path) -> Result<()> {
        self.verify_entrypoints()?;
        fs::create_dir_all(dest_dir).map_err(|err| XmpError::io(dest_dir, err))?;

        for rel_path in self.entries.keys() {
            validate_safe_relative_path(rel_path)?;
            let data = self.read_entry(rel_path)?;
            let out_path = join_safe_relative(dest_dir, rel_path);
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent).map_err(|err| XmpError::io(parent, err))?;
            }
            fs::write(&out_path, &data).map_err(|err| XmpError::io(&out_path, err))?;
        }
        Ok(())
    }

    fn compute_entrypoint_digest(
        &self,
        kind: EntrypointKind,
        path: &str,
    ) -> Result<(String, usize)> {
        if self.has_entry(path) {
            let bytes = self.read_entry(path)?;
            return Ok((sha256_hex(&bytes), bytes.len()));
        }
        if kind == EntrypointKind::VfsOverlay {
            let prefix = format!("{}/", path.trim_end_matches('/'));
            let matching: Vec<&String> = self
                .entries
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .collect();
            if !matching.is_empty() {
                let mut hasher = Sha256::new();
                let mut total_size = 0usize;
                for key in matching {
                    let sub = &key[prefix.len()..];
                    let bytes = self.read_entry(key)?;
                    total_size += bytes.len();
                    hasher.update(sub.as_bytes());
                    hasher.update([0u8]);
                    hasher.update(Sha256::digest(&bytes));
                }
                return Ok((format_sha256(hasher.finalize().as_slice()), total_size));
            }
        }
        Err(XmpError::MissingEntry {
            path: path.to_string(),
        })
    }
}

/// Packs `source_dir` into a deterministic `.xmp` archive at `out_path`, auto-populating
/// any missing `sha256` fields on `[[entrypoints]]` inside the packed `manifest.toml`.
pub fn pack_directory(source_dir: &Path, out_path: &Path) -> Result<PackReport> {
    let (archive_bytes, manifest, entry_count) = pack_directory_to_bytes(source_dir)?;
    let archive_sha256 = sha256_hex(&archive_bytes);
    let archive_size_bytes = archive_bytes.len();

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| XmpError::io(parent, err))?;
        }
    }
    fs::write(out_path, &archive_bytes).map_err(|err| XmpError::io(out_path, err))?;

    Ok(PackReport {
        manifest,
        entry_count,
        archive_size_bytes,
        archive_sha256,
    })
}

/// Packs `source_dir` into deterministic `.xmp` archive bytes in memory.
pub fn pack_directory_to_bytes(source_dir: &Path) -> Result<(Vec<u8>, Manifest, usize)> {
    let files = scan_directory_safe(source_dir)?;
    let manifest_disk_path =
        files
            .get("manifest.toml")
            .ok_or_else(|| XmpError::MissingEntry {
                path: "manifest.toml".to_string(),
            })?;
    let mut manifest = Manifest::from_path(manifest_disk_path)?;

    for ep in &mut manifest.entrypoints {
        let (actual_sha256, _) = compute_disk_entrypoint_digest(&files, ep.kind, &ep.path)?;
        if let Some(ref declared) = ep.sha256 {
            if !actual_sha256.eq_ignore_ascii_case(declared) {
                return Err(XmpError::HashMismatch {
                    path: ep.path.clone(),
                    expected: declared.to_ascii_lowercase(),
                    actual: actual_sha256,
                });
            }
            ep.sha256 = Some(declared.to_ascii_lowercase());
        } else {
            ep.sha256 = Some(actual_sha256);
        }

        if ep.kind == EntrypointKind::PatchToml {
            let disk_path = files
                .get(&ep.path)
                .ok_or_else(|| XmpError::MissingEntry {
                    path: ep.path.clone(),
                })?;
            PatchFile::from_path(disk_path)?;
        }
    }

    if let Some(ref settings) = manifest.settings {
        if let Some(ref schema_path) = settings.schema {
            if !files.contains_key(schema_path) {
                return Err(XmpError::MissingEntry {
                    path: schema_path.clone(),
                });
            }
        }
    }

    let mut writer = ZipWriter::new();
    writer.add_file(
        "manifest.toml",
        manifest.to_toml_string()?.into_bytes(),
        ZipCompression::Auto,
    )?;

    for (rel_path, disk_path) in &files {
        if rel_path == "manifest.toml" {
            continue;
        }
        let data = fs::read(disk_path).map_err(|err| XmpError::io(disk_path, err))?;
        writer.add_file(rel_path.clone(), data, ZipCompression::Auto)?;
    }

    let entry_count = files.len();
    let archive_bytes = writer.finish()?;

    let verified_archive = XmpArchive::from_bytes(archive_bytes.clone())?;
    debug_assert_eq!(verified_archive.entries().len(), entry_count);

    Ok((archive_bytes, manifest, entry_count))
}

impl PackageSource {
    /// Loads and validates either an unpacked package directory or a `.xmp` archive file.
    pub fn open(path: &Path) -> Result<Self> {
        let meta = fs::symlink_metadata(path).map_err(|err| XmpError::io(path, err))?;
        if meta.file_type().is_symlink() {
            return Err(XmpError::UnsafePath {
                path: path.display().to_string(),
                reason: "symlinks are rejected as package roots".to_string(),
            });
        }

        if meta.is_dir() {
            let files = scan_directory_safe(path)?;
            let manifest_path =
                files
                    .get("manifest.toml")
                    .ok_or_else(|| XmpError::MissingEntry {
                        path: "manifest.toml".to_string(),
                    })?;
            let manifest = Manifest::from_path(manifest_path)?;

            for ep in &manifest.entrypoints {
                let (actual_sha256, _) =
                    compute_disk_entrypoint_digest(&files, ep.kind, &ep.path)?;
                if let Some(ref expected) = ep.sha256 {
                    if !actual_sha256.eq_ignore_ascii_case(expected) {
                        return Err(XmpError::HashMismatch {
                            path: ep.path.clone(),
                            expected: expected.to_ascii_lowercase(),
                            actual: actual_sha256,
                        });
                    }
                }
                if ep.kind == EntrypointKind::PatchToml {
                    let p = files.get(&ep.path).ok_or_else(|| XmpError::MissingEntry {
                        path: ep.path.clone(),
                    })?;
                    PatchFile::from_path(p)?;
                }
            }
            if let Some(ref settings) = manifest.settings {
                if let Some(ref schema_path) = settings.schema {
                    if !files.contains_key(schema_path) {
                        return Err(XmpError::MissingEntry {
                            path: schema_path.clone(),
                        });
                    }
                }
            }

            let mut tree_hasher = Sha256::new();
            for (rel, disk) in &files {
                let bytes = fs::read(disk).map_err(|err| XmpError::io(disk, err))?;
                tree_hasher.update(rel.as_bytes());
                tree_hasher.update([0u8]);
                tree_hasher.update(Sha256::digest(&bytes));
            }
            let content_sha256 = format_sha256(tree_hasher.finalize().as_slice());

            Ok(Self::Directory {
                root: path.to_path_buf(),
                manifest,
                files,
                content_sha256,
            })
        } else {
            let archive = XmpArchive::open(path)?;
            Ok(Self::Archive {
                origin: Some(path.to_path_buf()),
                archive,
            })
        }
    }

    /// Creates a [`PackageSource`] from an already-parsed [`XmpArchive`].
    pub fn from_archive(archive: XmpArchive) -> Self {
        Self::Archive {
            origin: None,
            archive,
        }
    }

    /// Package manifest.
    pub fn manifest(&self) -> &Manifest {
        match self {
            Self::Directory { manifest, .. } => manifest,
            Self::Archive { archive, .. } => archive.manifest(),
        }
    }

    /// SHA-256 digest representing the whole package archive or directory tree.
    pub fn package_sha256(&self) -> &str {
        match self {
            Self::Directory { content_sha256, .. } => content_sha256,
            Self::Archive { archive, .. } => archive.archive_sha256(),
        }
    }

    /// Origin filesystem path if loaded from disk.
    pub fn origin_path(&self) -> Option<&Path> {
        match self {
            Self::Directory { root, .. } => Some(root.as_path()),
            Self::Archive { origin, .. } => origin.as_deref(),
        }
    }

    /// Sorted list of relative forward-slash file paths inside this package.
    pub fn file_paths(&self) -> Vec<&str> {
        match self {
            Self::Directory { files, .. } => files.keys().map(String::as_str).collect(),
            Self::Archive { archive, .. } => archive.entry_names(),
        }
    }

    /// Returns `true` if an exact relative file exists inside the package.
    pub fn has_file(&self, rel_path: &str) -> bool {
        match self {
            Self::Directory { files, .. } => files.contains_key(rel_path),
            Self::Archive { archive, .. } => archive.has_entry(rel_path),
        }
    }

    /// Reads the raw bytes of a relative file inside the package.
    pub fn read_file(&self, rel_path: &str) -> Result<Vec<u8>> {
        match self {
            Self::Directory { files, .. } => {
                let disk_path = files.get(rel_path).ok_or_else(|| XmpError::MissingEntry {
                    path: rel_path.to_string(),
                })?;
                fs::read(disk_path).map_err(|err| XmpError::io(disk_path, err))
            }
            Self::Archive { archive, .. } => archive.read_entry(rel_path),
        }
    }

    /// Computes or returns the SHA-256 digest of a declared entrypoint.
    pub fn entrypoint_sha256(&self, kind: EntrypointKind, rel_path: &str) -> Result<String> {
        match self {
            Self::Directory { files, .. } => {
                let (digest, _) = compute_disk_entrypoint_digest(files, kind, rel_path)?;
                Ok(digest)
            }
            Self::Archive { archive, .. } => {
                let (digest, _) = archive.compute_entrypoint_digest(kind, rel_path)?;
                Ok(digest)
            }
        }
    }
}

fn scan_directory_safe(source_dir: &Path) -> Result<BTreeMap<String, PathBuf>> {
    let root_meta =
        fs::symlink_metadata(source_dir).map_err(|err| XmpError::io(source_dir, err))?;
    if root_meta.file_type().is_symlink() {
        return Err(XmpError::UnsafePath {
            path: source_dir.display().to_string(),
            reason: "source directory must not be a symlink".to_string(),
        });
    }
    if !root_meta.is_dir() {
        return Err(XmpError::InvalidArchive(format!(
            "'{}' is not a directory",
            source_dir.display()
        )));
    }

    let mut files = BTreeMap::new();
    for entry_res in WalkDir::new(source_dir).follow_links(false) {
        let entry = entry_res.map_err(|err| {
            let path = err
                .path()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| source_dir.to_path_buf());
            let io_err = err
                .into_io_error()
                .unwrap_or_else(|| std::io::Error::other("directory walk failed"));
            XmpError::io(path, io_err)
        })?;

        if entry.path() == source_dir {
            continue;
        }
        if entry.path_is_symlink() {
            return Err(XmpError::UnsafePath {
                path: entry.path().display().to_string(),
                reason: "symlinks are forbidden inside XMP packages".to_string(),
            });
        }
        if entry.file_type().is_dir() {
            continue;
        }
        if !entry.file_type().is_file() {
            return Err(XmpError::UnsafePath {
                path: entry.path().display().to_string(),
                reason: "special non-regular files are forbidden inside XMP packages".to_string(),
            });
        }

        let rel = entry.path().strip_prefix(source_dir).map_err(|_| {
            XmpError::UnsafePath {
                path: entry.path().display().to_string(),
                reason: "entry escaped source directory prefix".to_string(),
            }
        })?;

        let mut normalized = String::new();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(os) => {
                    let seg = os.to_str().ok_or_else(|| XmpError::UnsafePath {
                        path: entry.path().display().to_string(),
                        reason: "non-UTF-8 file names are forbidden".to_string(),
                    })?;
                    if !normalized.is_empty() {
                        normalized.push('/');
                    }
                    normalized.push_str(seg);
                }
                _ => {
                    return Err(XmpError::UnsafePath {
                        path: entry.path().display().to_string(),
                        reason: "unexpected non-normal path component".to_string(),
                    });
                }
            }
        }

        validate_safe_relative_path(&normalized)?;
        files.insert(normalized, entry.path().to_path_buf());
    }
    Ok(files)
}

fn compute_disk_entrypoint_digest(
    files: &BTreeMap<String, PathBuf>,
    kind: EntrypointKind,
    rel_path: &str,
) -> Result<(String, usize)> {
    if let Some(disk_path) = files.get(rel_path) {
        let bytes = fs::read(disk_path).map_err(|err| XmpError::io(disk_path, err))?;
        return Ok((sha256_hex(&bytes), bytes.len()));
    }
    if kind == EntrypointKind::VfsOverlay {
        let prefix = format!("{}/", rel_path.trim_end_matches('/'));
        let matching: Vec<(&String, &PathBuf)> = files
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .collect();
        if !matching.is_empty() {
            let mut hasher = Sha256::new();
            let mut total_size = 0usize;
            for (key, disk_path) in matching {
                let sub = &key[prefix.len()..];
                let bytes = fs::read(disk_path).map_err(|err| XmpError::io(disk_path, err))?;
                total_size += bytes.len();
                hasher.update(sub.as_bytes());
                hasher.update([0u8]);
                hasher.update(Sha256::digest(&bytes));
            }
            return Ok((format_sha256(hasher.finalize().as_slice()), total_size));
        }
    }
    Err(XmpError::MissingEntry {
        path: rel_path.to_string(),
    })
}

fn join_safe_relative(base: &Path, rel_forward_slash: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for segment in rel_forward_slash.split('/') {
        out.push(segment);
    }
    out
}

fn format_sha256(digest_bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in digest_bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
