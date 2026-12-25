//! Rebind ephemeral device numbers only after comparing durable ext4 identities.
use super::*;

// Linux UAPI _IOR(0x15, 0, struct fsuuid2), with a one-byte length and 16 UUID bytes.
const FS_IOC_GETFSUUID: libc::c_ulong = 0x8011_1500;

fn uuid(root: &Root) -> io::Result<[u8; 16]> {
    root.validate()?;
    let mut result = [0u8; 17];
    if unsafe {
        libc::ioctl(
            root.file.as_raw_fd(),
            FS_IOC_GETFSUUID as _,
            result.as_mut_ptr(),
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let id: [u8; 16] = result[1..].try_into().unwrap();
    if result[0] != 16 || id == [0; 16] {
        return Err(invalid(
            "boot publication requires a persistent filesystem UUID",
        ));
    }
    Ok(id)
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Volumes {
    target: [u8; 16],
    journal: [u8; 16],
    journal_inode: u64,
    #[serde(default, skip_serializing_if = "no_flags")]
    journal_flags: u32,
}

impl Volumes {
    pub(super) fn capture(target: &Root, journal: &Root) -> io::Result<Self> {
        let target_uuid = uuid(target)?;
        let journal_uuid = uuid(journal)?;
        if (target.identity.device == journal.identity.device) != (target_uuid == journal_uuid) {
            return Err(invalid("boot publication filesystem UUID is ambiguous"));
        }
        Ok(Self {
            target: target_uuid,
            journal: journal_uuid,
            journal_inode: journal.identity.inode,
            journal_flags: journal.flags,
        })
    }

    pub(super) fn verify(&self, target: &Root, journal: &Root) -> io::Result<()> {
        if *self != Self::capture(target, journal)? {
            return Err(invalid(
                "boot publication filesystem or journal identity differs",
            ));
        }
        Ok(())
    }
}

impl Manifest {
    pub(super) fn rebind_boot_devices(
        &mut self,
        plan: &str,
        target: &Root,
        journal: &Root,
    ) -> io::Result<()> {
        self.validate(plan, self.target)?;
        let expected = self
            .boot_volumes
            .as_ref()
            .ok_or_else(|| invalid("boot publication volume binding missing"))?;
        expected.verify(target, journal)?;
        if self.target.inode != target.identity.inode
            || self.state_files[0].device != self.state_files[1].device
            || (self.target.device == self.state_files[0].device)
                != (expected.target == expected.journal)
        {
            return Err(invalid("boot publication filesystem or inode differs"));
        }
        self.target.device = target.identity.device;
        for member in &mut self.members {
            member.before.identity.device = target.identity.device;
            member.after.identity.device = target.identity.device;
        }
        for state in &mut self.state_files {
            state.device = journal.identity.device;
        }
        self.active_accounting
            .as_mut()
            .ok_or_else(|| invalid("boot APK binding missing"))?
            .rebind_devices(target.identity.device);
        Ok(())
    }
}
