pub use shuwei_core::{
    BackendCapabilities, CommandSpec, Error, ExitStatus, FileAccess, Output, PathRule, Policy,
    PolicyRevision, Result, RunHandle, RunId, RunInfo, SandboxId, SandboxInfo, UpdateResult,
};

pub struct SandboxManager(shuwei_core::SandboxManager);

impl SandboxManager {
    pub fn new() -> Result<Self> {
        #[cfg(windows)]
        {
            Ok(Self(shuwei_core::SandboxManager::new(
                shuwei_windows::MxcBackend,
            )))
        }

        #[cfg(not(windows))]
        {
            Err(Error::BackendUnavailable(format!(
                "{} has no sandbox backend",
                std::env::consts::OS
            )))
        }
    }

    pub fn probe(&self) -> Result<BackendCapabilities> {
        self.0.probe()
    }

    pub fn create(&self, policy: Policy) -> Result<SandboxId> {
        self.0.create(policy)
    }

    pub fn spawn(&self, id: SandboxId, command: CommandSpec) -> Result<RunHandle> {
        self.0.spawn(id, command)
    }

    pub fn inspect(&self, id: SandboxId) -> Result<SandboxInfo> {
        self.0.inspect(id)
    }

    /// Active runs retain their launch policy.
    pub fn update_policy(
        &self,
        id: SandboxId,
        expected: PolicyRevision,
        policy: Policy,
    ) -> Result<UpdateResult> {
        self.0.update_policy(id, expected, policy)
    }

    pub fn close(&self, id: SandboxId) -> Result<()> {
        self.0.close(id)
    }
}
