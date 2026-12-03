#![cfg(windows)]

mod command;
mod filesystem;

use std::io;

use mxc_sdk::v1::{
    self, ContainerRequest, Containment, ErrorCode, MxcProcess, NetworkAction, NetworkEgressPolicy,
    NetworkIngressPolicy, NetworkPolicy, ProbeOutput, WaitResult,
};
use shuwei_core::{
    BackendCapabilities, Error, ExitStatus, Policy, Result,
    backend::{Backend, LaunchRequest, ProcessControl, StartedRun},
};

#[derive(Debug, Default, Clone, Copy)]
pub struct MxcBackend;

impl Backend for MxcBackend {
    fn probe(&self) -> Result<BackendCapabilities> {
        let report = probe_mxc(None)?;
        if let Some(reason) = probe_rejection(&report) {
            return Err(Error::BackendUnavailable(reason));
        }

        Ok(BackendCapabilities::new(
            report.probes.base_container_supports_deny_paths,
        ))
    }

    fn prepare_policy(&self, policy: &Policy) -> Result<Policy> {
        let policy = filesystem::resolve_policy(policy)?;
        validate_request(&mxc_request(&policy, "shuwei-probe.exe".into()))?;
        Ok(policy)
    }

    fn spawn(&self, launch: LaunchRequest<'_>) -> Result<StartedRun> {
        let policy = filesystem::resolve_policy(launch.policy)?;
        if policy != *launch.policy {
            return Err(Error::UnsupportedPolicy(
                "a file rule resolved to a different path after the policy was accepted".into(),
            ));
        }

        let command::PreparedCommand {
            command_line,
            cwd,
            env,
        } = command::prepare_command(launch.command)?;
        let request = ContainerRequest {
            working_directory: cwd,
            environment: Some(env),
            ..mxc_request(&policy, command_line)
        };
        validate_request(&request)?;

        let mut child = v1::spawn(request, Default::default()).map_err(map_sdk_error)?;
        for warning in child.warnings() {
            tracing::warn!(%warning, "MXC launch warning");
        }
        Ok(StartedRun {
            stdin: child.take_stdin(),
            stdout: child.take_stdout(),
            stderr: child.take_stderr(),
            control: Box::new(MxcProcessControl(child)),
        })
    }
}

struct MxcProcessControl(MxcProcess);

impl ProcessControl for MxcProcessControl {
    fn has_exited(&mut self) -> io::Result<bool> {
        Ok(self.0.try_wait()?.is_some())
    }

    fn terminate(&mut self) -> io::Result<()> {
        self.0.kill()
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        Ok(match self.0.wait()? {
            WaitResult::Exited(code) => ExitStatus::Exited(code),
            WaitResult::TimedOut => ExitStatus::TimedOut,
        })
    }
}

fn mxc_request(policy: &Policy, command: String) -> ContainerRequest {
    ContainerRequest {
        filesystem: Some(filesystem::to_mxc(policy)),
        network: Some(NetworkPolicy {
            egress: Some(NetworkEgressPolicy {
                default: Some(NetworkAction::Deny),
                ..Default::default()
            }),
            ingress: Some(NetworkIngressPolicy {
                default: Some(NetworkAction::Deny),
                host_loopback: Some(NetworkAction::Deny),
            }),
            ..Default::default()
        }),
        containment: Containment::ProcessContainer(Default::default()),
        inherit_default_environment: Some(false),
        ..ContainerRequest::new(command)
    }
}

fn probe_mxc(request: Option<&ContainerRequest>) -> Result<ProbeOutput> {
    let report = v1::probe(request).map_err(map_sdk_error)?;
    for warning in &report.warnings {
        tracing::warn!(%warning, "MXC probe warning");
    }
    Ok(report)
}

fn validate_request(request: &ContainerRequest) -> Result<()> {
    let report = probe_mxc(Some(request))?;
    if let Some(reason) = probe_rejection(&report) {
        let error = if report.probes.base_container_api_present {
            Error::UnsupportedPolicy(reason)
        } else {
            Error::BackendUnavailable(reason)
        };
        return Err(error);
    }

    Ok(())
}

fn probe_rejection(report: &ProbeOutput) -> Option<String> {
    report.error.clone().or_else(|| {
        report
            .tier
            .is_none()
            .then(|| "no MXC ProcessContainer tier is available".into())
    })
}

fn map_sdk_error(error: v1::Error) -> Error {
    let message = error.to_string();
    match error.code {
        ErrorCode::UnsupportedContainment | ErrorCode::BackendUnavailable => {
            Error::BackendUnavailable(message)
        }
        ErrorCode::MalformedRequest | ErrorCode::PolicyValidation => {
            Error::UnsupportedPolicy(message)
        }
        _ => Error::LaunchFailed(message),
    }
}
