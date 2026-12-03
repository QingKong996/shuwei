use std::{io, path::PathBuf, sync::Arc};

use crate::{PolicyRevision, SandboxId};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("invalid file rule for {path:?}: {reason}")]
    InvalidPolicy { path: PathBuf, reason: &'static str },
    #[error("unsupported policy: {0}")]
    UnsupportedPolicy(String),
    #[error("sandbox backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("could not start sandboxed process: {0}")]
    LaunchFailed(String),
    #[error("invalid command: {0}")]
    InvalidCommand(String),
    #[error("could not resolve path {path:?}: {source}")]
    ResolvePath { path: PathBuf, source: io::Error },
    #[error("sandboxed process operation failed: {0}")]
    Process(#[source] Arc<io::Error>),
    #[error("expected policy revision {expected}, found {actual}")]
    RevisionConflict {
        expected: PolicyRevision,
        actual: PolicyRevision,
    },
    #[error("sandbox {0} was not found")]
    SandboxNotFound(SandboxId),
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Process(Arc::new(error))
    }
}
