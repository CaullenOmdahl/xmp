//! Dependency, conflict, and stage-bucketed topological load-order graph solver.
//!
//! # Ownership, Threading, and Dataflow
//! [`validate_relationships`] and [`topological_sort_packages`] operate purely over
//! borrowed `BTreeMap<String, &PackageSource>` indices using deterministic `BTreeSet`
//! ready queues so tie-breaking is strictly lexicographical by `package.id`.

use std::collections::{BTreeMap, BTreeSet};

use semver::VersionReq;

use crate::archive::PackageSource;
use crate::error::{Result, XmpError};
use crate::manifest::LoadStage;

pub(crate) fn validate_relationships(by_id: &BTreeMap<String, &PackageSource>) -> Result<()> {
    for (id, pkg) in by_id {
        let manifest = pkg.manifest();
        for (dep_id, req_str) in &manifest.dependencies {
            let Some(dep_pkg) = by_id.get(dep_id) else {
                return Err(XmpError::MissingDependency {
                    plugin_id: id.clone(),
                    dependency_id: dep_id.clone(),
                    requirement: req_str.clone(),
                });
            };
            let req = VersionReq::parse(req_str).map_err(|err| {
                XmpError::ManifestValidation(format!("invalid VersionReq '{req_str}': {err}"))
            })?;
            let found = &dep_pkg.manifest().package.version;
            if !req.matches(found) {
                return Err(XmpError::DependencyVersionMismatch {
                    plugin_id: id.clone(),
                    dependency_id: dep_id.clone(),
                    requirement: req_str.clone(),
                    found_version: found.to_string(),
                });
            }
        }

        for (opt_id, req_str) in &manifest.optional_dependencies {
            if let Some(opt_pkg) = by_id.get(opt_id) {
                let req = VersionReq::parse(req_str).map_err(|err| {
                    XmpError::ManifestValidation(format!("invalid VersionReq '{req_str}': {err}"))
                })?;
                let found = &opt_pkg.manifest().package.version;
                if !req.matches(found) {
                    return Err(XmpError::DependencyVersionMismatch {
                        plugin_id: id.clone(),
                        dependency_id: opt_id.clone(),
                        requirement: req_str.clone(),
                        found_version: found.to_string(),
                    });
                }
            }
        }

        for (conflict_id, req_str) in &manifest.conflicts {
            if let Some(other_pkg) = by_id.get(conflict_id) {
                let req = VersionReq::parse(req_str).map_err(|err| {
                    XmpError::ManifestValidation(format!("invalid VersionReq '{req_str}': {err}"))
                })?;
                let found = &other_pkg.manifest().package.version;
                if req.matches(found) {
                    return Err(XmpError::PluginConflict {
                        plugin_id: id.clone(),
                        conflicting_id: conflict_id.clone(),
                        requirement: req_str.clone(),
                        found_version: found.to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn topological_sort_packages(
    by_id: &BTreeMap<String, &PackageSource>,
) -> Result<Vec<String>> {
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();
    for (id, pkg) in by_id {
        let manifest = pkg.manifest();
        for dep_id in manifest.dependencies.keys() {
            if by_id.contains_key(dep_id) {
                edges.insert((dep_id.clone(), id.clone()));
            }
        }
        for opt_id in manifest.optional_dependencies.keys() {
            if by_id.contains_key(opt_id) {
                edges.insert((opt_id.clone(), id.clone()));
            }
        }
        for after_id in &manifest.load_order.after {
            if by_id.contains_key(after_id) && after_id != id {
                edges.insert((after_id.clone(), id.clone()));
            }
        }
        for before_id in &manifest.load_order.before {
            if by_id.contains_key(before_id) && before_id != id {
                edges.insert((id.clone(), before_id.clone()));
            }
        }
    }

    for (pred, succ) in &edges {
        let pred_stage = by_id[pred].manifest().load_order.stage;
        let succ_stage = by_id[succ].manifest().load_order.stage;
        if pred_stage > succ_stage {
            return Err(XmpError::LoadOrderConflict(format!(
                "'{succ}' (stage {succ_stage}) requires '{pred}' (stage {pred_stage}) to load before it"
            )));
        }
    }

    let stages = [
        LoadStage::PreLoader,
        LoadStage::PostLoader,
        LoadStage::PostInit,
        LoadStage::Runtime,
    ];
    let mut final_order = Vec::with_capacity(by_id.len());

    for stage in stages {
        let stage_nodes: BTreeSet<String> = by_id
            .iter()
            .filter(|(_, pkg)| pkg.manifest().load_order.stage == stage)
            .map(|(id, _)| id.clone())
            .collect();
        if stage_nodes.is_empty() {
            continue;
        }

        let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut in_degree: BTreeMap<String, usize> = BTreeMap::new();
        for node in &stage_nodes {
            adj.insert(node.clone(), Vec::new());
            in_degree.insert(node.clone(), 0);
        }

        for (pred, succ) in &edges {
            if stage_nodes.contains(pred) && stage_nodes.contains(succ) {
                adj.get_mut(pred).expect("stage node").push(succ.clone());
                *in_degree.get_mut(succ).expect("stage node") += 1;
            }
        }

        let mut ready: BTreeSet<String> = in_degree
            .iter()
            .filter(|(_, &deg)| deg == 0)
            .map(|(id, _)| id.clone())
            .collect();

        let mut stage_emitted = 0usize;
        while let Some(next_id) = ready.pop_first() {
            final_order.push(next_id.clone());
            stage_emitted += 1;
            for neighbor in &adj[&next_id] {
                let deg = in_degree.get_mut(neighbor).expect("neighbor in stage");
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(neighbor.clone());
                }
            }
        }

        if stage_emitted != stage_nodes.len() {
            let stuck: Vec<String> = in_degree
                .into_iter()
                .filter(|(_, deg)| *deg > 0)
                .map(|(id, _)| id)
                .collect();
            return Err(XmpError::LoadOrderConflict(format!(
                "dependency/load_order cycle detected in stage '{stage}' involving: {}",
                stuck.join(", ")
            )));
        }
    }

    Ok(final_order)
}
