use std::io::{self, Read, Write};

use crate::{CommandSpec, Error, ExitStatus, Policy, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct BackendCapabilities {
    pub supports_denied_paths: bool,
}

impl BackendCapabilities {
    pub fn new(supports_denied_paths: bool) -> Self {
        Self {
            supports_denied_paths,
        }
    }
}

pub struct LaunchRequest<'a> {
    pub policy: &'a Policy,
    pub command: &'a CommandSpec,
}

pub struct StartedRun {
    pub control: Box<dyn ProcessControl>,
    pub stdin: Option<Box<dyn Write + Send>>,
    pub stdout: Option<Box<dyn Read + Send>>,
    pub stderr: Option<Box<dyn Read + Send>>,
}

pub trait Backend: Send + Sync {
    fn probe(&self) -> Result<BackendCapabilities> {
        Err(Error::BackendUnavailable(
            "backend capability probing is not implemented".into(),
        ))
    }

    fn prepare_policy(&self, policy: &Policy) -> Result<Policy>;
    fn spawn(&self, request: LaunchRequest<'_>) -> Result<StartedRun>;
}

/// Drop must stop the execution and release native resources.
pub trait ProcessControl: Send {
    /// Checks foreground exit without blocking.
    fn has_exited(&mut self) -> io::Result<bool>;
    fn terminate(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}
