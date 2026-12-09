//! Native PE/ELF binary and package linter powered by the `object` crate.
//!
//! # Ownership, Threading, and Dataflow
//! [`lint_package`] and [`lint_binary_bytes`] inspect immutable byte slices using zero-copy
//! `object::read` parsers (`PeFile64`, `PeFile32`, `ElfFile64`, `ElfFile32`), then emit
//! owned [`LintReport`] diagnostics (`Clone + Send + Sync + 'static`) without mutating
//! package files on disk.

use std::collections::BTreeSet;
use std::path::Path;

use object::pe::{ImageNtHeaders32, ImageNtHeaders64};
use object::read::elf::{ElfFile, ElfFile32, ElfFile64, FileHeader as ElfFileHeader};
use object::read::pe::{ImageNtHeaders, PeFile, PeFile32, PeFile64};
use object::{LittleEndian, Object, ObjectSymbol};
use serde::{Deserialize, Serialize};

use crate::archive::PackageSource;
use crate::error::{Result, XmpError};
use crate::manifest::{Entrypoint, EntrypointAbi, EntrypointKind};
use crate::patch::PatchFile;

const DEBUG_CRT_DLLS: &[&str] = &[
    "ucrtbased.dll",
    "msvcp140d.dll",
    "msvcp140_1d.dll",
    "msvcp140_2d.dll",
    "vcruntime140d.dll",
    "vcruntime140_1d.dll",
];

const UNBUNDLED_MINGW_DLLS: &[&str] = &[
    "libstdc++-6.dll",
    "libgcc_s_seh-1.dll",
    "libgcc_s_dw2-1.dll",
    "libwinpthread-1.dll",
];

/// Detected executable object container format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    /// 64-bit Portable Executable (`PE32+`).
    Pe64,
    /// 32-bit Portable Executable (`PE32`).
    Pe32,
    /// 64-bit Executable and Linkable Format (`ELF64`).
    Elf64,
    /// 32-bit Executable and Linkable Format (`ELF32`).
    Elf32,
}

/// Extracted symbol exports and dynamic library dependencies from a native binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryInspection {
    /// Detected binary container format.
    pub format: BinaryFormat,
    /// Exported symbol names discovered in the PE export directory or ELF dynamic table.
    pub exports: BTreeSet<String>,
    /// Imported shared library / DLL names (`IMAGE_IMPORT_DESCRIPTOR`, delay-load, `DT_NEEDED`).
    pub imported_libraries: BTreeSet<String>,
}

/// Diagnostic severity level emitted by the XMP linter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LintSeverity {
    /// Portability or manifest hygiene hazard that should be addressed before release.
    Warning,
    /// Hard ABI contract violation, debug CRT link, or corrupt binary payload.
    Error,
}

/// Single diagnostic item inside a [`LintReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintDiagnostic {
    /// Severity of the finding.
    pub severity: LintSeverity,
    /// Stable machine-readable lint rule identifier.
    pub code: String,
    /// Optional package-relative entrypoint path associated with this finding.
    pub entrypoint_path: Option<String>,
    /// Actionable human-readable explanation.
    pub message: String,
}

/// Aggregate lint report for an XMP package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintReport {
    /// Package identifier (`[package].id`).
    pub package_id: String,
    /// Package SemVer string.
    pub package_version: String,
    /// Ordered list of all warnings and errors discovered.
    pub diagnostics: Vec<LintDiagnostic>,
}

impl LintReport {
    /// Returns `true` if at least one [`LintSeverity::Error`] diagnostic is present.
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == LintSeverity::Error)
    }

    /// Returns `true` if at least one [`LintSeverity::Warning`] diagnostic is present.
    pub fn has_warnings(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|d| d.severity == LintSeverity::Warning)
    }

    /// Count of [`LintSeverity::Error`] findings.
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == LintSeverity::Error)
            .count()
    }

    /// Count of [`LintSeverity::Warning`] findings.
    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == LintSeverity::Warning)
            .count()
    }
}

/// Parses a PE64, PE32, ELF64, or ELF32 binary image and extracts its exports and imports.
pub fn inspect_binary(path_hint: &str, bytes: &[u8]) -> Result<BinaryInspection> {
    if let Ok(pe64) = PeFile64::parse(bytes) {
        return inspect_pe::<ImageNtHeaders64>(path_hint, &pe64, BinaryFormat::Pe64);
    }
    if let Ok(pe32) = PeFile32::parse(bytes) {
        return inspect_pe::<ImageNtHeaders32>(path_hint, &pe32, BinaryFormat::Pe32);
    }
    if let Ok(elf64) = ElfFile64::<LittleEndian>::parse(bytes) {
        return inspect_elf(path_hint, &elf64, BinaryFormat::Elf64);
    }
    if let Ok(elf32) = ElfFile32::<LittleEndian>::parse(bytes) {
        return inspect_elf(path_hint, &elf32, BinaryFormat::Elf32);
    }

    Err(XmpError::BinaryParse {
        path: path_hint.to_string(),
        reason: "unrecognized or malformed native binary (expected PE64/PE32 or little-endian ELF64/ELF32)".to_string(),
    })
}

fn inspect_pe<'data, Pe: ImageNtHeaders>(
    path_hint: &str,
    pe: &PeFile<'data, Pe>,
    format: BinaryFormat,
) -> Result<BinaryInspection> {
    let mut exports = BTreeSet::new();
    let export_table = pe.export_table().map_err(|err| XmpError::BinaryParse {
        path: path_hint.to_string(),
        reason: format!("malformed PE export table: {err}"),
    })?;
    if let Some(table) = export_table {
        let entries = table.exports().map_err(|err| XmpError::BinaryParse {
            path: path_hint.to_string(),
            reason: format!("failed reading PE exports: {err}"),
        })?;
        for exp in entries {
            if let Some(name_bytes) = exp.name {
                if let Ok(name) = std::str::from_utf8(name_bytes) {
                    exports.insert(name.to_string());
                }
            }
        }
    }

    let mut imported_libraries = BTreeSet::new();
    let import_table = pe.import_table().map_err(|err| XmpError::BinaryParse {
        path: path_hint.to_string(),
        reason: format!("malformed PE import table: {err}"),
    })?;
    if let Some(table) = import_table {
        let mut descriptors = table.descriptors().map_err(|err| XmpError::BinaryParse {
            path: path_hint.to_string(),
            reason: format!("failed iterating PE import descriptors: {err}"),
        })?;
        while let Some(desc) = descriptors.next().map_err(|err| XmpError::BinaryParse {
            path: path_hint.to_string(),
            reason: format!("corrupt PE import descriptor: {err}"),
        })? {
            let raw_name = table
                .name(desc.name.get(LittleEndian))
                .map_err(|err| XmpError::BinaryParse {
                    path: path_hint.to_string(),
                    reason: format!("corrupt PE imported DLL name: {err}"),
                })?;
            if let Ok(dll_name) = std::str::from_utf8(raw_name) {
                imported_libraries.insert(dll_name.to_string());
            }
        }
    }

    if let Ok(Some(delay_table)) = pe.delay_load_import_table() {
        if let Ok(mut descriptors) = delay_table.descriptors() {
            while let Ok(Some(desc)) = descriptors.next() {
                if let Ok(raw_name) = delay_table.name(desc.dll_name_rva.get(LittleEndian)) {
                    if let Ok(dll_name) = std::str::from_utf8(raw_name) {
                        imported_libraries.insert(dll_name.to_string());
                    }
                }
            }
        }
    }

    Ok(BinaryInspection {
        format,
        exports,
        imported_libraries,
    })
}

fn inspect_elf<'data, Elf: ElfFileHeader<Endian = LittleEndian>>(
    path_hint: &str,
    elf: &ElfFile<'data, Elf>,
    format: BinaryFormat,
) -> Result<BinaryInspection> {
    let mut exports = BTreeSet::new();
    let obj_exports = elf.exports().map_err(|err| XmpError::BinaryParse {
        path: path_hint.to_string(),
        reason: format!("failed reading ELF exports: {err}"),
    })?;
    for exp in obj_exports.flatten() {
        if let object::NameOrOrdinal::Name(raw_name) = exp.name() {
            if let Ok(name) = std::str::from_utf8(raw_name) {
                if !name.is_empty() {
                    exports.insert(name.to_string());
                }
            }
        }
    }
    for sym in elf.dynamic_symbols() {
        if sym.is_definition() && sym.is_global() {
            if let Ok(name) = sym.name() {
                if !name.is_empty() {
                    exports.insert(name.to_string());
                }
            }
        }
    }

    let mut imported_libraries = BTreeSet::new();
    if let Ok(dyn_table) = elf.elf_dynamic_table() {
        for entry in dyn_table.iter() {
            if entry.tag == object::elf::DT_NEEDED {
                if let Ok(raw_name) = dyn_table.string(entry) {
                    if let Ok(lib_name) = std::str::from_utf8(raw_name) {
                        imported_libraries.insert(lib_name.to_string());
                    }
                }
            }
        }
    }
    if let Ok(imports) = elf.imports() {
        for imp in imports.flatten() {
            if let Ok(lib_name) = std::str::from_utf8(imp.library()) {
                if !lib_name.is_empty() {
                    imported_libraries.insert(lib_name.to_string());
                }
            }
        }
    }

    Ok(BinaryInspection {
        format,
        exports,
        imported_libraries,
    })
}

/// Lints a single native binary entrypoint payload against its declared ABI, target, and
/// bundled package file inventory.
pub fn lint_binary_bytes(
    ep: &Entrypoint,
    bytes: &[u8],
    package_files: &BTreeSet<String>,
) -> Vec<LintDiagnostic> {
    let mut diagnostics = Vec::new();
    let inspection = match inspect_binary(&ep.path, bytes) {
        Ok(info) => info,
        Err(err) => {
            diagnostics.push(LintDiagnostic {
                severity: LintSeverity::Error,
                code: "invalid-binary".to_string(),
                entrypoint_path: Some(ep.path.clone()),
                message: err.to_string(),
            });
            return diagnostics;
        }
    };

    // Verify 64-bit / container alignment against declared targets.
    if matches!(inspection.format, BinaryFormat::Pe32 | BinaryFormat::Elf32) {
        diagnostics.push(LintDiagnostic {
            severity: LintSeverity::Error,
            code: "unsupported-32bit-binary".to_string(),
            entrypoint_path: Some(ep.path.clone()),
            message: format!(
                "entrypoint '{}' is a 32-bit {:?} image; XMP v1.0 requires 64-bit PE64 or ELF64",
                ep.path, inspection.format
            ),
        });
    } else if !ep.targets.iter().any(|t| t == "*") {
        let expects_pe = ep
            .targets
            .iter()
            .any(|t| t.contains("pe") || t.contains("windows"));
        let expects_elf = ep
            .targets
            .iter()
            .any(|t| t.contains("elf") || t.contains("linux"));
        if inspection.format == BinaryFormat::Pe64 && expects_elf && !expects_pe {
            diagnostics.push(LintDiagnostic {
                severity: LintSeverity::Error,
                code: "target-format-mismatch".to_string(),
                entrypoint_path: Some(ep.path.clone()),
                message: format!(
                    "entrypoint '{}' declares ELF target {:?} but payload is PE64",
                    ep.path, ep.targets
                ),
            });
        } else if inspection.format == BinaryFormat::Elf64 && expects_pe && !expects_elf {
            diagnostics.push(LintDiagnostic {
                severity: LintSeverity::Error,
                code: "target-format-mismatch".to_string(),
                entrypoint_path: Some(ep.path.clone()),
                message: format!(
                    "entrypoint '{}' declares PE target {:?} but payload is ELF64",
                    ep.path, ep.targets
                ),
            });
        }
    }

    // Verify required ABI initialization exports.
    match ep.abi {
        EntrypointAbi::XmpC11V1 => {
            if !inspection.exports.contains("xmp_plugin_init") {
                diagnostics.push(LintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "missing-abi-export".to_string(),
                    entrypoint_path: Some(ep.path.clone()),
                    message: format!(
                        "abi 'xmp-c11-v1' entrypoint '{}' does not export required symbol 'xmp_plugin_init'",
                        ep.path
                    ),
                });
            }
        }
        EntrypointAbi::ViseV1_1 => {
            if !inspection.exports.contains("vise_plugin_init") {
                diagnostics.push(LintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "missing-abi-export".to_string(),
                    entrypoint_path: Some(ep.path.clone()),
                    message: format!(
                        "abi 'vise-v1.1' entrypoint '{}' does not export required symbol 'vise_plugin_init'",
                        ep.path
                    ),
                });
            }
        }
        EntrypointAbi::RawPeDll => {
            if !matches!(inspection.format, BinaryFormat::Pe64 | BinaryFormat::Pe32) {
                diagnostics.push(LintDiagnostic {
                    severity: LintSeverity::Error,
                    code: "raw-pe-not-pe".to_string(),
                    entrypoint_path: Some(ep.path.clone()),
                    message: format!(
                        "abi 'raw-pe-dll' entrypoint '{}' is not a PE DLL image",
                        ep.path
                    ),
                });
            }
        }
        EntrypointAbi::ViseLuauV1 | EntrypointAbi::DeclarativeV1 => {}
    }

    // Check imported runtime libraries for debug MSVC CRTs and unbundled MinGW DLLs.
    let ep_parent_dir = ep.path.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");

    for imported in &inspection.imported_libraries {
        let lower = imported.to_ascii_lowercase();
        let basename = lower.rsplit(['/', '\\']).next().unwrap_or(lower.as_str());

        if DEBUG_CRT_DLLS.contains(&basename) {
            diagnostics.push(LintDiagnostic {
                severity: LintSeverity::Error,
                code: "debug-runtime-import".to_string(),
                entrypoint_path: Some(ep.path.clone()),
                message: format!(
                    "entrypoint '{}' imports non-redistributable debug runtime DLL '{imported}'; build in Release (/MD or /MT)",
                    ep.path
                ),
            });
        } else if UNBUNDLED_MINGW_DLLS.contains(&basename)
            && !is_dll_bundled(basename, ep_parent_dir, package_files)
        {
            diagnostics.push(LintDiagnostic {
                severity: LintSeverity::Warning,
                code: "unbundled-runtime-dll".to_string(),
                entrypoint_path: Some(ep.path.clone()),
                message: format!(
                    "entrypoint '{}' imports non-portable MinGW runtime '{imported}' without bundling it in the package; link statically (-static-libgcc -static-libstdc++) or bundle '{basename}'",
                    ep.path
                ),
            });
        }
    }

    diagnostics
}

fn is_dll_bundled(dll_lower: &str, ep_parent_dir: &str, package_files: &BTreeSet<String>) -> bool {
    let sibling_candidate = if ep_parent_dir.is_empty() {
        dll_lower.to_string()
    } else {
        format!("{ep_parent_dir}/{dll_lower}")
    };
    package_files.iter().any(|file| {
        file.eq_ignore_ascii_case(&sibling_candidate) || file.eq_ignore_ascii_case(dll_lower)
    })
}

/// Runs full manifest, permission, declarative patch, and native binary linting on a
/// directory or `.xmp` archive path.
pub fn lint_path(path: &Path) -> Result<LintReport> {
    let source = PackageSource::open(path)?;
    lint_package(&source)
}

/// Runs full linting across an opened [`PackageSource`].
pub fn lint_package(pkg: &PackageSource) -> Result<LintReport> {
    let manifest = pkg.manifest();
    let package_files: BTreeSet<String> =
        pkg.file_paths().into_iter().map(str::to_string).collect();
    let mut diagnostics = Vec::new();

    for ep in &manifest.entrypoints {
        match ep.kind {
            EntrypointKind::NativeGuest
            | EntrypointKind::ViseAsi
            | EntrypointKind::RawPeDll
            | EntrypointKind::ReshadeAddon => {
                let bytes = pkg.read_file(&ep.path)?;
                diagnostics.extend(lint_binary_bytes(ep, &bytes, &package_files));
            }
            EntrypointKind::PatchToml => {
                if !manifest.permissions.memory_patch {
                    diagnostics.push(LintDiagnostic {
                        severity: LintSeverity::Warning,
                        code: "undeclared-memory-patch-permission".to_string(),
                        entrypoint_path: Some(ep.path.clone()),
                        message: format!(
                            "patch_toml entrypoint '{}' is declared, but permissions.memory_patch is false",
                            ep.path
                        ),
                    });
                }
                let bytes = pkg.read_file(&ep.path)?;
                match std::str::from_utf8(&bytes) {
                    Ok(text) => {
                        if let Err(err) = PatchFile::from_toml_str(text) {
                            diagnostics.push(LintDiagnostic {
                                severity: LintSeverity::Error,
                                code: "invalid-patch-toml".to_string(),
                                entrypoint_path: Some(ep.path.clone()),
                                message: err.to_string(),
                            });
                        }
                    }
                    Err(_) => diagnostics.push(LintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "invalid-patch-toml".to_string(),
                        entrypoint_path: Some(ep.path.clone()),
                        message: format!("patch_toml '{}' is not valid UTF-8", ep.path),
                    }),
                }
            }
            EntrypointKind::VfsOverlay => {
                if !manifest.permissions.vfs_loose_file && !manifest.permissions.vfs_pack_entry {
                    diagnostics.push(LintDiagnostic {
                        severity: LintSeverity::Warning,
                        code: "undeclared-vfs-permission".to_string(),
                        entrypoint_path: Some(ep.path.clone()),
                        message: format!(
                            "vfs_overlay entrypoint '{}' is declared, but neither vfs_loose_file nor vfs_pack_entry permission is enabled",
                            ep.path
                        ),
                    });
                }
            }
            EntrypointKind::ScriptLuau => {
                let bytes = pkg.read_file(&ep.path)?;
                if std::str::from_utf8(&bytes).is_err() {
                    diagnostics.push(LintDiagnostic {
                        severity: LintSeverity::Error,
                        code: "invalid-luau-encoding".to_string(),
                        entrypoint_path: Some(ep.path.clone()),
                        message: format!("Luau script '{}' is not valid UTF-8", ep.path),
                    });
                } else if bytes.iter().all(|b| b.is_ascii_whitespace()) {
                    diagnostics.push(LintDiagnostic {
                        severity: LintSeverity::Warning,
                        code: "empty-luau-script".to_string(),
                        entrypoint_path: Some(ep.path.clone()),
                        message: format!("Luau script '{}' is empty", ep.path),
                    });
                }
            }
        }
    }

    Ok(LintReport {
        package_id: manifest.package.id.clone(),
        package_version: manifest.package.version.to_string(),
        diagnostics,
    })
}
