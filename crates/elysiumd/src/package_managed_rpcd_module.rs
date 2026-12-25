//! Real service adapter for a standalone rpcd ucode module file transaction.
use super::*;

pub const MODULE_FILE_PACKAGE: &str = "rpcd-mod-ucode";
pub const MODULE_FILE_ROOT: &str = "/etc/elysium/package-file-publications";

/// The original rpcd executable stays selected while its native module changes.
pub struct ModuleFiles<'a> {
    rpcd: &'a mut NativeRpcd,
    activation: &'a Activation,
}

impl<'a> ModuleFiles<'a> {
    pub(super) fn new(rpcd: &'a mut NativeRpcd, activation: &'a Activation) -> Self {
        Self { rpcd, activation }
    }

    fn validate(&self) -> io::Result<()> {
        self.activation.validate_managed_rpcd_selection()?;
        if self.activation.active_release()? != ORIGINAL
            || self.activation.unfinished_transaction_id()?.is_some()
        {
            return Err(invalid(
                "module file upgrade requires the original managed rpcd executable",
            ));
        }
        ensure_no_stock_owner()
    }
}

impl Service for ModuleFiles<'_> {
    fn stop(&mut self) -> io::Result<()> {
        self.validate()?;
        self.rpcd.stop()
    }

    fn start(&mut self, _module_release: &str) -> io::Result<()> {
        self.validate()?;
        self.rpcd.start(ORIGINAL)
    }

    fn check_health(&mut self, _module_release: &str) -> io::Result<()> {
        self.validate()?;
        self.rpcd.check_health(ORIGINAL)
    }
}

/// Trusted callers use this while holding the original package preparation.
pub fn with_module_files<T>(
    operation: impl FnOnce(&mut ModuleFiles<'_>) -> io::Result<T>,
) -> io::Result<T> {
    let mut rpcd = NativeRpcd::open(false)?;
    let activation = Activation::open(Path::new(RELEASE_ROOT))?;
    let mut service = ModuleFiles::new(&mut rpcd, &activation);
    service.check_health(ORIGINAL)?;
    operation(&mut service)
}
