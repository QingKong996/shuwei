use std::{
    collections::{BTreeMap, btree_map::Entry},
    path::{Component, Path, PathBuf},
};

use crate::{Error, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAccess {
    ReadOnly,
    ReadWrite,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRule {
    pub path: PathBuf,
    pub access: FileAccess,
}

impl PathRule {
    pub fn new(path: impl Into<PathBuf>, access: FileAccess) -> Self {
        Self {
            path: path.into(),
            access,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    rules: BTreeMap<PathBuf, FileAccess>,
}

impl Policy {
    pub fn new(rules: impl IntoIterator<Item = PathRule>) -> Result<Self> {
        let mut policy = Self::default();
        for rule in rules {
            if !is_absolute_rule_path(&rule.path) {
                return Err(Error::InvalidPolicy {
                    path: rule.path,
                    reason: "expected an absolute path without parent components or NUL bytes",
                });
            }

            let path: PathBuf = rule.path.components().collect();
            match policy.rules.entry(path) {
                Entry::Vacant(entry) => {
                    entry.insert(rule.access);
                }
                Entry::Occupied(entry) if *entry.get() != rule.access => {
                    return Err(Error::InvalidPolicy {
                        path: entry.key().clone(),
                        reason: "conflicting access rules for the same path",
                    });
                }
                Entry::Occupied(_) => {}
            }
        }
        Ok(policy)
    }

    pub fn rules(&self) -> impl ExactSizeIterator<Item = (&Path, FileAccess)> + '_ {
        self.rules
            .iter()
            .map(|(path, access)| (path.as_path(), *access))
    }

    pub fn explicit_access(&self, path: impl AsRef<Path>) -> Option<FileAccess> {
        let path = path.as_ref();
        if !is_absolute_rule_path(path) {
            return None;
        }
        path.ancestors()
            .find_map(|candidate| self.rules.get(candidate).copied())
    }
}

fn is_absolute_rule_path(path: &Path) -> bool {
    path.is_absolute()
        && !path.as_os_str().as_encoded_bytes().contains(&0)
        && !path.components().any(|part| part == Component::ParentDir)
}
