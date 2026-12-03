use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::{
    BackendCapabilities, CommandSpec, Error, Policy, Result, RunHandle, RunId,
    backend::{Backend, LaunchRequest},
    run::RunControl,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SandboxId(u64);

impl fmt::Display for SandboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyRevision(u64);

impl PolicyRevision {
    pub fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PolicyRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunInfo {
    pub id: RunId,
    pub policy_revision: PolicyRevision,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxInfo {
    pub policy_revision: PolicyRevision,
    pub active_runs: Vec<RunInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateResult {
    pub policy_revision: PolicyRevision,
    pub active_runs: Vec<RunInfo>,
}

struct TrackedRun {
    info: RunInfo,
    control: Arc<RunControl>,
}

pub struct SandboxManager {
    backend: Box<dyn Backend>,
    sandboxes: Mutex<HashMap<SandboxId, Arc<Mutex<Sandbox>>>>,
}

impl SandboxManager {
    pub fn new(backend: impl Backend + 'static) -> Self {
        Self {
            backend: Box::new(backend),
            sandboxes: Mutex::new(HashMap::new()),
        }
    }

    pub fn probe(&self) -> Result<BackendCapabilities> {
        self.backend.probe()
    }

    pub fn create(&self, policy: Policy) -> Result<SandboxId> {
        static NEXT_SANDBOX_ID: AtomicU64 = AtomicU64::new(0);

        let policy = self.backend.prepare_policy(&policy)?;
        let id = SandboxId(NEXT_SANDBOX_ID.fetch_add(1, Ordering::Relaxed));
        let sandbox = Arc::new(Mutex::new(Sandbox::new(policy)));
        self.sandboxes.lock().unwrap().insert(id, sandbox);
        Ok(id)
    }

    pub fn spawn(&self, id: SandboxId, command: CommandSpec) -> Result<RunHandle> {
        let sandbox = self.get(id)?;
        sandbox
            .lock()
            .unwrap()
            .spawn(id, self.backend.as_ref(), command)
    }

    pub fn inspect(&self, id: SandboxId) -> Result<SandboxInfo> {
        let sandbox = self.get(id)?;
        let sandbox = sandbox.lock().unwrap();
        sandbox.ensure_open(id)?;
        Ok(sandbox.inspect())
    }

    pub fn update_policy(
        &self,
        id: SandboxId,
        expected: PolicyRevision,
        policy: Policy,
    ) -> Result<UpdateResult> {
        let sandbox = self.get(id)?;
        sandbox
            .lock()
            .unwrap()
            .update_policy(id, self.backend.as_ref(), expected, policy)
    }

    pub fn close(&self, id: SandboxId) -> Result<()> {
        let sandbox = self.get(id)?;
        let runs = {
            let mut sandbox = sandbox.lock().unwrap();
            sandbox.ensure_open(id)?;
            sandbox.closed = true;
            std::mem::take(&mut sandbox.runs)
        };

        self.sandboxes.lock().unwrap().remove(&id);
        for run in &runs {
            run.control.request_termination();
        }
        let mut result = Ok(());
        for run in runs {
            result = result.and(run.control.wait().map(|_| ()));
        }
        result
    }

    fn get(&self, id: SandboxId) -> Result<Arc<Mutex<Sandbox>>> {
        self.sandboxes
            .lock()
            .unwrap()
            .get(&id)
            .cloned()
            .ok_or(Error::SandboxNotFound(id))
    }
}

struct Sandbox {
    policy: Policy,
    policy_revision: PolicyRevision,
    next_run_id: u64,
    runs: Vec<TrackedRun>,
    closed: bool,
}

impl Sandbox {
    fn new(policy: Policy) -> Self {
        Self {
            policy,
            policy_revision: PolicyRevision(0),
            next_run_id: 0,
            runs: Vec::new(),
            closed: false,
        }
    }

    fn spawn(
        &mut self,
        sandbox_id: SandboxId,
        backend: &dyn Backend,
        command: CommandSpec,
    ) -> Result<RunHandle> {
        self.ensure_open(sandbox_id)?;
        self.runs.retain(|run| run.control.is_running());
        let started = backend.spawn(LaunchRequest {
            policy: &self.policy,
            command: &command,
        })?;

        let id = RunId(self.next_run_id);
        self.next_run_id += 1;
        let run = RunHandle::start(id, started, command.timeout)?;
        self.runs.push(TrackedRun {
            info: RunInfo {
                id,
                policy_revision: self.policy_revision,
            },
            control: Arc::clone(&run.control),
        });
        Ok(run)
    }

    fn inspect(&self) -> SandboxInfo {
        SandboxInfo {
            policy_revision: self.policy_revision,
            active_runs: self.active_runs(),
        }
    }

    fn update_policy(
        &mut self,
        id: SandboxId,
        backend: &dyn Backend,
        expected: PolicyRevision,
        policy: Policy,
    ) -> Result<UpdateResult> {
        self.ensure_open(id)?;
        if expected != self.policy_revision {
            return Err(Error::RevisionConflict {
                expected,
                actual: self.policy_revision,
            });
        }
        let policy = backend.prepare_policy(&policy)?;
        if self.policy != policy {
            self.policy = policy;
            self.policy_revision.0 += 1;
        }
        Ok(UpdateResult {
            policy_revision: self.policy_revision,
            active_runs: self.active_runs(),
        })
    }

    fn active_runs(&self) -> Vec<RunInfo> {
        self.runs
            .iter()
            .filter(|run| run.control.is_running())
            .map(|run| run.info)
            .collect()
    }

    fn ensure_open(&self, id: SandboxId) -> Result<()> {
        if self.closed {
            Err(Error::SandboxNotFound(id))
        } else {
            Ok(())
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        for run in &self.runs {
            run.control.request_termination();
        }
    }
}
