use std::{
    ffi::{OsStr, OsString},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
};

use windows::Win32::{
    Foundation::{VARIANT_FALSE, VARIANT_TRUE},
    System::{
        Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        },
        TaskScheduler::{
            IExecAction, ILogonTrigger, ITaskDefinition, ITaskService, TaskScheduler,
            TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE, TASK_DONT_ADD_PRINCIPAL_ACE,
            TASK_INSTANCES_IGNORE_NEW, TASK_LOGON_INTERACTIVE_TOKEN, TASK_RUNLEVEL_HIGHEST,
            TASK_TRIGGER_LOGON,
        },
        Variant::VARIANT,
    },
};
use windows_core::{Interface, BSTR, HRESULT, PCWSTR};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, WAIT_OBJECT_0},
    Security::{
        Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY,
        TOKEN_USER,
    },
    System::Threading::{
        GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
    },
    UI::{
        Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
        WindowsAndMessaging::SW_HIDE,
    },
};
use winreg::{enums::HKEY_CURRENT_USER, RegKey};

use super::{is_elevated, wide, write_value};
use crate::{
    error::{Error, Result},
    models::AutostartMode,
};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "IceDesk";
const HELPER_ARGUMENT: &str = "--configure-admin-autostart=";
const HELPER_FAILED: i32 = 1;
const HELPER_ACCOUNT_MISMATCH: i32 = 2;

pub(super) fn set(previous: AutostartMode, next: AutostartMode) -> Result<()> {
    let needs_task = [previous, next].contains(&AutostartMode::Administrator);
    let result = if needs_task && !is_elevated() {
        request_elevation(next)
    } else {
        apply(next, needs_task)
    };
    result.map_err(|error| match error {
        Error::AutostartCancelled | Error::AutostartAccountMismatch => error,
        _ => Error::AutostartFailed,
    })
}

pub fn handle_autostart_command() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next()?;
    let next = match first.to_str()?.strip_prefix(HELPER_ARGUMENT)? {
        "off" => AutostartMode::Off,
        "standard" => AutostartMode::Standard,
        "administrator" => AutostartMode::Administrator,
        _ => return Some(HELPER_FAILED),
    };
    if !is_elevated() {
        return Some(HELPER_FAILED);
    }
    let Ok(account) = user_sid() else {
        return Some(HELPER_FAILED);
    };
    if args.next().as_deref() != Some(OsStr::new(&account)) || args.next().is_some() {
        return Some(HELPER_ACCOUNT_MISMATCH);
    }
    Some(if apply(next, true).is_ok() {
        0
    } else {
        HELPER_FAILED
    })
}

fn request_elevation(next: AutostartMode) -> Result<()> {
    let _apartment = ComApartment::initialize().map_err(|_| Error::AutostartFailed)?;
    let mode = match next {
        AutostartMode::Off => "off",
        AutostartMode::Standard => "standard",
        AutostartMode::Administrator => "administrator",
    };
    let account = user_sid()?;
    let args = wide(OsStr::new(&format!("{HELPER_ARGUMENT}{mode} {account}")));
    let exe = wide(std::env::current_exe()?.as_os_str());
    let verb = wide(OsStr::new("runas"));
    let mut launch = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: verb.as_ptr(),
        lpFile: exe.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    unsafe {
        if ShellExecuteExW(&mut launch) == 0 {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                Err(Error::AutostartCancelled)
            } else {
                Err(error.into())
            };
        }
        if launch.hProcess.is_null() {
            return Err(Error::AutostartFailed);
        }
        let mut code = 0;
        let finished = WaitForSingleObject(launch.hProcess, INFINITE) == WAIT_OBJECT_0
            && GetExitCodeProcess(launch.hProcess, &mut code) != 0;
        CloseHandle(launch.hProcess);
        match (finished, code as i32) {
            (true, 0) => Ok(()),
            (true, HELPER_ACCOUNT_MISMATCH) => Err(Error::AutostartAccountMismatch),
            _ => Err(Error::AutostartFailed),
        }
    }
}

pub(super) fn user_sid() -> Result<String> {
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let mut bytes = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut bytes);
        // TOKEN_USER and the accompanying SID must be pointer-aligned.
        let mut buffer = vec![0usize; (bytes as usize).div_ceil(std::mem::size_of::<usize>())];
        let result = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            bytes,
            &mut bytes,
        );
        CloseHandle(token);
        if result == 0 {
            return Err(Error::AutostartFailed);
        }
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut sid = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut sid) == 0 {
            return Err(io::Error::last_os_error().into());
        }
        let account = PCWSTR::from_raw(sid).to_string();
        LocalFree(sid.cast());
        account.map_err(|_| Error::AutostartFailed)
    }
}

fn apply(next: AutostartMode, configure_task: bool) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(RUN_KEY)?;
    let exe = std::env::current_exe()?;
    update_run_entry(&key, &exe, next, || {
        if configure_task {
            let sid = user_sid()?;
            set_task(&sid, &exe, next == AutostartMode::Administrator)
                .map_err(|_| Error::AutostartFailed)?;
        }
        Ok(())
    })
}

fn update_run_entry(
    key: &RegKey,
    exe: &Path,
    next: AutostartMode,
    update_task: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let old_run_value = match key.get_raw_value(RUN_VALUE) {
        Ok(value) => Some(value),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let command = (next == AutostartMode::Standard).then(|| {
        let mut command = OsString::from("\"");
        command.push(exe);
        command.push("\"");
        command
    });
    write_value(key, RUN_VALUE, command.as_ref())?;
    if let Err(error) = update_task() {
        if let Some(value) = old_run_value {
            key.set_raw_value(RUN_VALUE, &value)?;
        } else {
            write_value::<OsString>(key, RUN_VALUE, None)?;
        }
        return Err(error);
    }
    Ok(())
}

pub(super) struct ComApartment;

impl ComApartment {
    pub(super) fn initialize() -> windows_core::Result<Self> {
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()? };
        Ok(Self)
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

fn task_scheduler() -> windows_core::Result<ITaskService> {
    let empty = VARIANT::default();
    unsafe {
        let service: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        service.Connect(&empty, &empty, &empty, &empty)?;
        Ok(service)
    }
}

fn set_task(sid: &str, exe: &Path, enabled: bool) -> windows_core::Result<()> {
    let _apartment = ComApartment::initialize()?;
    let service = task_scheduler()?;
    let name = BSTR::from(format!("IceDesk-Logon-{sid}"));
    unsafe {
        let folder = service.GetFolder(&BSTR::from(r"\"))?;
        if !enabled {
            return match folder.DeleteTask(&name, 0) {
                Err(error) if error.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND) => Ok(()),
                result => result,
            };
        }

        let task = task_definition(&service, sid, exe)?;
        // Only SYSTEM and elevated administrators can modify the task.
        folder.RegisterTaskDefinition(
            &name,
            &task,
            TASK_CREATE_OR_UPDATE.0 | TASK_DONT_ADD_PRINCIPAL_ACE.0,
            &VARIANT::from(sid),
            &VARIANT::default(),
            TASK_LOGON_INTERACTIVE_TOKEN,
            &VARIANT::from("O:BAG:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)"),
        )?;
    }
    Ok(())
}

fn task_definition(
    service: &ITaskService,
    sid: &str,
    exe: &Path,
) -> windows_core::Result<ITaskDefinition> {
    let user = BSTR::from(sid);
    let path: Vec<_> = exe.as_os_str().encode_wide().collect();
    // Task Scheduler expands environment strings in action paths.
    if path.contains(&u16::from(b'%')) {
        return Err(windows_core::Error::from_hresult(
            windows::Win32::Foundation::E_INVALIDARG,
        ));
    }
    let executable = BSTR::from_wide(&path);
    let working_dir = exe.parent().unwrap_or(exe);
    let directory = BSTR::from_wide(&working_dir.as_os_str().encode_wide().collect::<Vec<_>>());
    unsafe {
        let task = service.NewTask(0)?;
        let principal = task.Principal()?;
        principal.SetUserId(&user)?;
        principal.SetLogonType(TASK_LOGON_INTERACTIVE_TOKEN)?;
        principal.SetRunLevel(TASK_RUNLEVEL_HIGHEST)?;
        let trigger: ILogonTrigger = task.Triggers()?.Create(TASK_TRIGGER_LOGON)?.cast()?;
        trigger.SetUserId(&user)?;
        let action: IExecAction = task.Actions()?.Create(TASK_ACTION_EXEC)?.cast()?;
        action.SetPath(&executable)?;
        action.SetWorkingDirectory(&directory)?;
        let settings = task.Settings()?;
        settings.SetEnabled(VARIANT_TRUE)?;
        settings.SetAllowDemandStart(VARIANT_FALSE)?;
        settings.SetMultipleInstances(TASK_INSTANCES_IGNORE_NEW)?;
        settings.SetDisallowStartIfOnBatteries(VARIANT_FALSE)?;
        settings.SetStopIfGoingOnBatteries(VARIANT_FALSE)?;
        settings.SetExecutionTimeLimit(&BSTR::from("PT0S"))?;
        Ok(task)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_task_update_restores_existing_run_entry() {
        let hive = RegKey::predef(HKEY_CURRENT_USER);
        let key_path = format!(r"Software\IceDeskAutostartTest-{}", crate::models::new_id());
        let (key, _) = hive.create_subkey(&key_path).unwrap();
        let exe = Path::new(r"C:\IceDesk Test\IceDesk.exe");
        update_run_entry(&key, exe, AutostartMode::Standard, || Ok(())).unwrap();
        let original: String = key.get_value(RUN_VALUE).unwrap();
        assert_eq!(original, r#""C:\IceDesk Test\IceDesk.exe""#);
        let result = update_run_entry(&key, exe, AutostartMode::Administrator, || {
            Err(Error::AutostartFailed)
        });
        assert!(matches!(result, Err(Error::AutostartFailed)));
        assert_eq!(key.get_value::<String, _>(RUN_VALUE).unwrap(), original);
        update_run_entry(&key, exe, AutostartMode::Administrator, || Ok(())).unwrap();
        assert_eq!(
            key.get_raw_value(RUN_VALUE).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        drop(key);
        hive.delete_subkey(key_path).unwrap();
    }

    #[test]
    fn administrator_task_uses_the_current_interactive_user() {
        let _apartment = ComApartment::initialize().unwrap();
        let service = task_scheduler().unwrap();
        let sid = user_sid().unwrap();
        let exe = Path::new(r"C:\IceDesk Test & Tools\IceDesk.exe");
        let task = task_definition(&service, &sid, exe).unwrap();
        let mut xml = BSTR::new();
        unsafe { task.XmlText(&mut xml).unwrap() };
        let xml = xml.to_string();
        assert_eq!(xml.matches(&format!("<UserId>{sid}</UserId>")).count(), 2);
        assert!(xml.contains("<LogonTrigger>"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(xml.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(xml.contains(r"<Command>C:\IceDesk Test &amp; Tools\IceDesk.exe</Command>"));
        assert!(xml.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(xml.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
    }
}
