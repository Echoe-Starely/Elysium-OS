//! A short-lived permit excludes configuration/package writers until reboot dispatch.
use super::*;
pub(crate) struct SystemRestartPermit {
    lock: Lock,
}
fn stable_record(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    }
    let record: PreparedUpdate = json_file(path)?;
    if record.schema_version != 1 || record.phase != "confirmed" {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "complete or cancel the pending update first",
        ));
    }
    Ok(())
}
pub(crate) fn prepare_system_restart() -> io::Result<SystemRestartPermit> {
    // An armed storage job needs this restart to reach the independent RAM kernel.
    let lock = Lock::for_maintenance()?;
    assert_network_quiescent()?;
    stable_record(&Path::new(STATE).join("prepared.json"))?;
    stable_record(&Path::new(STATE).join("pending.json"))?;
    let installed = status::snapshot(0)?;
    if !installed.available
        || !matches!(
            installed.phase,
            crate::system_update::Phase::Idle | crate::system_update::Phase::Confirmed
        )
    {
        return Err(refused("system restart requires a stable installed image"));
    }
    lock.validate()?;
    Ok(SystemRestartPermit { lock })
}
impl SystemRestartPermit {
    pub(crate) fn execute(self) -> io::Result<()> {
        self.execute_with(boot::dispatch_restart)
    }
    pub(crate) fn shutdown(self) -> io::Result<()> {
        self.execute_with(|| {
            let output = crate::package_command::capture(
                std::process::Command::new("/sbin/poweroff")
                    .env_clear()
                    .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
                4096,
                std::time::Duration::from_secs(5),
                false,
            )
            .map_err(|_| io::Error::other("system power dispatch unavailable"))?;
            if !output.status.success() {
                return Err(io::Error::other("system power dispatch refused"));
            }
            Ok(())
        })
    }
    fn execute_with(self, dispatch: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        self.lock.validate()?;
        assert_network_quiescent()?;
        dispatch()
    }
}
