use std::{
    io::{self, Read, Write},
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, OnceLock, mpsc},
    thread,
    time::{Duration, Instant},
};

use crate::{
    Error, Result,
    backend::{ProcessControl, StartedRun},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RunId(pub(crate) u64);

impl RunId {
    pub fn get(self) -> u64 {
        self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    Exited(i32),
    TimedOut,
    Terminated,
}

#[derive(Debug)]
pub struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub struct RunHandle {
    id: RunId,
    pub(crate) control: Arc<RunControl>,
    stdin: Option<Box<dyn Write + Send>>,
    stdout: Option<Box<dyn Read + Send>>,
    stderr: Option<Box<dyn Read + Send>>,
}

impl RunHandle {
    pub(crate) fn start(id: RunId, started: StartedRun, timeout: Option<Duration>) -> Result<Self> {
        let StartedRun {
            control,
            stdin,
            stdout,
            stderr,
        } = started;

        Ok(Self {
            id,
            control: RunControl::start(control, timeout)?,
            stdin,
            stdout,
            stderr,
        })
    }

    pub fn id(&self) -> RunId {
        self.id
    }

    pub fn take_stdin(&mut self) -> Option<Box<dyn Write + Send>> {
        self.stdin.take()
    }

    pub fn take_stdout(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stdout.take()
    }

    pub fn take_stderr(&mut self) -> Option<Box<dyn Read + Send>> {
        self.stderr.take()
    }

    /// Drain any output streams you took while waiting.
    pub fn wait(&mut self) -> Result<ExitStatus> {
        let (status, _, _) = self.wait_with_streams(io::sink(), io::sink())?;
        Ok(status)
    }

    pub fn wait_with_output(mut self) -> Result<Output> {
        let (status, stdout, stderr) = self.wait_with_streams(Vec::new(), Vec::new())?;
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }

    pub fn terminate(&self) -> Result<ExitStatus> {
        self.control.request_termination();
        self.control.wait()
    }

    fn wait_with_streams<W: Write + Send>(
        &mut self,
        stdout_target: W,
        stderr_target: W,
    ) -> Result<(ExitStatus, W, W)> {
        self.stdin.take();
        thread::scope(|scope| {
            let stdout = self.stdout.take();
            let stderr = self.stderr.take();
            let stdout = scope.spawn(move || drain(stdout, stdout_target));
            let stderr = scope.spawn(move || drain(stderr, stderr_target));
            let status = self.control.wait();
            let stdout = stdout
                .join()
                .map_err(|_| io::Error::other("stdout reader panicked"))?;
            let stderr = stderr
                .join()
                .map_err(|_| io::Error::other("stderr reader panicked"))?;
            Ok((status?, stdout?, stderr?))
        })
    }
}

fn drain<W: Write>(reader: Option<Box<dyn Read + Send>>, mut target: W) -> io::Result<W> {
    if let Some(mut reader) = reader {
        io::copy(&mut reader, &mut target)?;
    }
    Ok(target)
}

pub(crate) struct RunControl {
    terminate: mpsc::Sender<()>,
    result: OnceLock<std::result::Result<ExitStatus, Arc<io::Error>>>,
}

impl RunControl {
    fn start(
        mut process: Box<dyn ProcessControl>,
        timeout: Option<Duration>,
    ) -> io::Result<Arc<Self>> {
        let (terminate, termination_requests) = mpsc::channel();
        let control = Arc::new(Self {
            terminate,
            result: OnceLock::new(),
        });
        let worker = Arc::clone(&control);
        let started_at = Instant::now();
        thread::Builder::new()
            .name("shuwei-run".into())
            .spawn(move || {
                let result = catch_unwind(AssertUnwindSafe(move || {
                    let result =
                        supervise(process.as_mut(), termination_requests, started_at, timeout);
                    drop(process);
                    result
                }))
                .unwrap_or_else(|_| Err(io::Error::other("sandbox process supervisor panicked")));
                let _ = worker.result.set(result.map_err(Arc::new));
            })?;
        Ok(control)
    }

    pub(crate) fn request_termination(&self) {
        let _ = self.terminate.send(());
    }

    pub(crate) fn is_running(&self) -> bool {
        self.result.get().is_none()
    }

    pub(crate) fn wait(&self) -> Result<ExitStatus> {
        self.result.wait().clone().map_err(Error::Process)
    }
}

fn supervise(
    process: &mut dyn ProcessControl,
    termination_requests: mpsc::Receiver<()>,
    started_at: Instant,
    timeout: Option<Duration>,
) -> io::Result<ExitStatus> {
    const POLL_INTERVAL: Duration = Duration::from_millis(20);

    let stopped = loop {
        if process.has_exited()? {
            return process.wait();
        }
        let interval = timeout.map_or(POLL_INTERVAL, |timeout| {
            timeout
                .saturating_sub(started_at.elapsed())
                .min(POLL_INTERVAL)
        });
        if interval.is_zero() {
            break ExitStatus::TimedOut;
        }
        if termination_requests.recv_timeout(interval).is_ok() {
            break ExitStatus::Terminated;
        }
    };

    process.terminate()?;
    process.wait()?;
    Ok(stopped)
}
