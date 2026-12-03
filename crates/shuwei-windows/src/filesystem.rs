use std::{
    collections::HashMap,
    fs,
    path::{Component, Path, PathBuf, Prefix},
};

use mxc_sdk::v1::FilesystemPolicy;
use same_file::Handle;
use shuwei_core::{Error, FileAccess, PathRule, Policy, Result};

pub(crate) fn resolve_policy(policy: &Policy) -> Result<Policy> {
    let mut rules = Vec::with_capacity(policy.rules().len());
    let mut identities = HashMap::new();
    for (path, access) in policy.rules() {
        let invalid = |reason| Error::InvalidPolicy {
            path: path.to_owned(),
            reason,
        };
        let resolved = resolve_local_path(path, invalid)?;
        if resolved.parent().is_none() {
            return Err(invalid(
                "volume-root rules cannot be applied recursively by MXC",
            ));
        }

        let metadata =
            fs::metadata(&resolved).map_err(|source| resolve_error(&resolved, source))?;
        if !metadata.is_dir() {
            if !metadata.is_file() {
                return Err(invalid("expected a file or directory"));
            }
            if access != FileAccess::Deny {
                return Err(Error::UnsupportedPolicy(format!(
                    "MXC grants require directories: {resolved:?}"
                )));
            }
        }

        let identity =
            Handle::from_path(&resolved).map_err(|source| resolve_error(&resolved, source))?;
        let previous = identities.entry(identity).or_insert(access);
        if *previous != access {
            return Err(invalid(
                "conflicting access rules for the same filesystem object",
            ));
        }
        rules.push(PathRule::new(resolved, access));
    }
    Policy::new(rules)
}

pub(crate) fn to_mxc(policy: &Policy) -> FilesystemPolicy {
    let mut filesystem = FilesystemPolicy::default();
    for (path, access) in policy.rules() {
        let destination = match access {
            FileAccess::ReadOnly => &mut filesystem.readonly_paths,
            FileAccess::ReadWrite => &mut filesystem.readwrite_paths,
            FileAccess::Deny => &mut filesystem.denied_paths,
        };
        destination.push(
            path.to_str()
                .expect("MXC paths are validated as UTF-8")
                .to_owned(),
        );
    }
    filesystem
}

pub(crate) fn resolve_command_path(path: &Path) -> Result<PathBuf> {
    resolve_local_path(path, |reason| {
        Error::InvalidCommand(format!("{path:?}: {reason}"))
    })
}

fn resolve_local_path(path: &Path, invalid: impl Fn(&'static str) -> Error) -> Result<PathBuf> {
    validate_local_path(path).map_err(&invalid)?;
    let resolved = fs::canonicalize(path).map_err(|source| resolve_error(path, source))?;
    let text = validate_local_path(&resolved).map_err(invalid)?;
    Ok(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text)))
}

fn resolve_error(path: &Path, source: std::io::Error) -> Error {
    Error::ResolvePath {
        path: path.to_owned(),
        source,
    }
}

fn validate_local_path(path: &Path) -> std::result::Result<&str, &'static str> {
    let Some(Component::Prefix(prefix)) = path.components().next() else {
        return Err("expected an absolute path on a local drive");
    };
    if !path.is_absolute() || !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
        return Err("expected an absolute path on a local drive");
    }
    let text = path.to_str().ok_or("MXC requires a Unicode path")?;
    if path.components().any(|part| match part {
        Component::ParentDir => true,
        Component::Normal(value) => value.to_str().is_none_or(|name| {
            name.ends_with([' ', '.']) || name.contains(['\0', ':', '"', '*', '?', '<', '>', '|'])
        }),
        _ => false,
    }) {
        return Err("unsupported path component");
    }
    Ok(text)
}
