use crate::{
    error::{Error, Result},
    models::AutostartMode,
    platform::{PlatformService, ProxyApply, UwpApp},
};
use std::{path::Path, process::Command};

pub struct Linux;

impl PlatformService for Linux {
    fn recover_proxy(&self) -> Result<bool> {
        Ok(false)
    }
    fn set_system_proxy(&self, _: &ProxyApply) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn clear_system_proxy(&self) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn is_elevated(&self) -> bool {
        false
    }
    fn restart_as_admin(&self, _: bool) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn list_uwp_apps(&self) -> Result<Vec<UwpApp>> {
        Ok(Vec::new())
    }
    fn set_uwp_exemptions(&self, _: &[String]) -> Result<()> {
        Err(Error::Unsupported)
    }
    fn open_directory(&self, path: &Path) -> Result<()> {
        Command::new("xdg-open").arg(path).spawn()?;
        Ok(())
    }
    fn set_autostart(&self, _: AutostartMode, _: AutostartMode) -> Result<()> {
        Err(Error::Unsupported)
    }
}
