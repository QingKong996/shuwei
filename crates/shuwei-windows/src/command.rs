use std::{
    collections::{BTreeMap, btree_map::Entry},
    env,
    ffi::{OsStr, OsString},
};

use mxc_sdk::{
    mxc_common::cmdline::{CommandLineContext, cmdline_from_argv_for_context},
    process_container_common::launch_diagnostics::REQUIRED_CHILD_ENV_VARS,
};
use shuwei_core::{CommandSpec, Error, Result};

use crate::filesystem::resolve_command_path;

pub(crate) struct PreparedCommand {
    pub command_line: String,
    pub cwd: Option<String>,
    pub env: Vec<(String, String)>,
}

pub(crate) fn prepare_command(command: &CommandSpec) -> Result<PreparedCommand> {
    let program = resolve_command_path(&command.program)?;
    if !program.is_file() {
        return Err(Error::InvalidCommand(format!(
            "expected an executable file: {program:?}"
        )));
    }

    let mut argv = Vec::with_capacity(command.args.len() + 1);
    argv.push(mxc_text(program.as_os_str())?.to_owned());
    for arg in &command.args {
        argv.push(mxc_text(arg)?.to_owned());
    }
    let command_line =
        cmdline_from_argv_for_context(&argv, CommandLineContext::WindowsCreateProcess)
            .map_err(|error| Error::InvalidCommand(error.to_string()))?;

    let cwd = if let Some(path) = &command.cwd {
        let path = resolve_command_path(path)?;
        if !path.is_dir() {
            return Err(Error::InvalidCommand(format!(
                "working directory is not a directory: {path:?}"
            )));
        }
        Some(mxc_text(path.as_os_str())?.to_owned())
    } else {
        None
    };

    Ok(PreparedCommand {
        command_line,
        cwd,
        env: prepare_environment(&command.env)?,
    })
}

fn prepare_environment(entries: &BTreeMap<OsString, OsString>) -> Result<Vec<(String, String)>> {
    let mut env = BTreeMap::new();
    for (key, value) in entries {
        let key = mxc_text(key)?;
        let value = mxc_text(value)?;
        if key.is_empty() || key.contains('=') {
            return Err(Error::InvalidCommand(format!(
                "invalid environment name: {key:?}"
            )));
        }
        if env
            .insert(key.to_uppercase(), (key.to_owned(), value.to_owned()))
            .is_some()
        {
            return Err(Error::InvalidCommand(format!(
                "duplicate Windows environment name: {key:?}"
            )));
        }
    }
    for key in REQUIRED_CHILD_ENV_VARS {
        if let Entry::Vacant(entry) = env.entry(key.to_owned()) {
            let value = env::var(key).map_err(|error| {
                Error::InvalidCommand(format!("set the Windows environment entry {key}: {error}"))
            })?;
            entry.insert((key.to_owned(), value));
        }
    }

    Ok(env.into_values().collect())
}

fn mxc_text(value: &OsStr) -> Result<&str> {
    value
        .to_str()
        .filter(|text| !text.contains('\0'))
        .ok_or_else(|| {
            Error::InvalidCommand(
                "MXC requires Unicode command arguments and environment entries without NUL bytes"
                    .into(),
            )
        })
}
