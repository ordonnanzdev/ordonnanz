//! Change only DNS server addresses in the current macOS network location.
//! One locked preferences session stages every service update before committing.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{Boolean, CFType, CFTypeRef, TCFType};
use core_foundation::dictionary::{
    CFDictionary, CFDictionaryCreateMutableCopy, CFDictionaryRef, CFMutableDictionary,
};
use core_foundation::string::{CFString, CFStringRef};
use serde::{Deserialize, Serialize};

const TUN_DNS: [&str; 1] = ["127.0.0.1"];
const JOURNAL_DIR: &str = "/var/db/ordonnanz-tun";
const MAX_JOURNAL_BYTES: u64 = 1 << 20;
type Configuration = CFDictionary<CFString, CFType>;

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCError() -> i32;
    fn SCPreferencesCreate(allocator: CFTypeRef, name: CFStringRef, path: CFStringRef)
    -> CFTypeRef;
    fn SCPreferencesLock(prefs: CFTypeRef, wait: Boolean) -> Boolean;
    fn SCPreferencesUnlock(prefs: CFTypeRef) -> Boolean;
    fn SCPreferencesCommitChanges(prefs: CFTypeRef) -> Boolean;
    fn SCPreferencesApplyChanges(prefs: CFTypeRef) -> Boolean;
    fn SCNetworkSetCopyCurrent(prefs: CFTypeRef) -> CFTypeRef;
    fn SCNetworkSetCopyServices(set: CFTypeRef) -> core_foundation::array::CFArrayRef;
    fn SCNetworkServiceCopy(prefs: CFTypeRef, id: CFStringRef) -> CFTypeRef;
    fn SCNetworkServiceGetEnabled(service: CFTypeRef) -> Boolean;
    fn SCNetworkServiceGetServiceID(service: CFTypeRef) -> CFStringRef;
    fn SCNetworkServiceCopyProtocol(service: CFTypeRef, protocol_type: CFStringRef) -> CFTypeRef;
    fn SCNetworkServiceAddProtocolType(service: CFTypeRef, protocol_type: CFStringRef) -> Boolean;
    fn SCNetworkServiceRemoveProtocolType(
        service: CFTypeRef,
        protocol_type: CFStringRef,
    ) -> Boolean;
    fn SCNetworkProtocolGetConfiguration(protocol: CFTypeRef) -> CFDictionaryRef;
    fn SCNetworkProtocolSetConfiguration(
        protocol: CFTypeRef,
        configuration: CFDictionaryRef,
    ) -> Boolean;

    static kSCNetworkProtocolTypeDNS: CFStringRef;
    static kSCPropNetDNSServerAddresses: CFStringRef;
}

fn sc_error(operation: &str) -> io::Error {
    // SAFETY: SCError reads the last SystemConfiguration error for this thread.
    let status = unsafe { SCError() };
    io::Error::other(format!("{operation} (SystemConfiguration error {status})"))
}

fn checked(result: Boolean, operation: &str) -> io::Result<()> {
    if result == 0 {
        return Err(sc_error(operation));
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct DnsCapture {
    originals: BTreeMap<String, OriginalDns>,
    needs_apply: bool,
    journal: Option<Journal>,
}

#[derive(Clone, Deserialize, Serialize)]
struct OriginalDns {
    had_protocol: bool,
    addresses: Option<Vec<String>>,
}

impl DnsCapture {
    pub(super) fn install(&mut self) -> io::Result<()> {
        self.acquire()?;
        let prefs = Preferences::open()?;
        let changes = prefs.stage_capture()?;
        if !changes.is_empty() {
            // Staging omits services already pointing at our listener. Newly captured
            // values include any DNS changes since the previous installation.
            let mut originals = self.originals.clone();
            originals.extend(changes);
            self.journal
                .as_ref()
                .ok_or_else(|| io::Error::other("macOS DNS recovery ownership is unavailable"))?
                .save(&originals)?;
            self.originals = originals;
            self.needs_apply = true;
            prefs.commit()?;
        }
        self.apply_pending(&prefs)
    }

    pub(super) fn restore(&mut self) -> io::Result<()> {
        self.restore_owned()
    }

    pub(super) fn release(&mut self) {
        if self.originals.is_empty() && !self.needs_apply {
            self.journal.take();
        }
    }

    pub(super) fn acquire(&mut self) -> io::Result<()> {
        if self.journal.is_none() {
            let journal = Journal::open(Path::new(JOURNAL_DIR))?;
            let originals = journal.load()?;
            // A crash can also interrupt the notification after the restore commit.
            self.needs_apply = originals.is_some();
            self.originals = originals.unwrap_or_default();
            self.journal = Some(journal);
            if let Err(error) = self.restore_owned() {
                // Retry from disk on the next acquisition before allowing capture.
                self.journal.take();
                return Err(error);
            }
        }
        Ok(())
    }

    fn restore_owned(&mut self) -> io::Result<()> {
        if self.originals.is_empty() && !self.needs_apply {
            return Ok(());
        }
        let prefs = Preferences::open()?;
        if prefs.stage_restore(&self.originals)? {
            prefs.commit()?;
            self.needs_apply = true;
        }
        self.apply_pending(&prefs)?;
        if let Some(journal) = &self.journal {
            journal.clear()?;
        }
        self.originals.clear();
        Ok(())
    }

    fn apply_pending(&mut self, prefs: &Preferences) -> io::Result<()> {
        if self.needs_apply {
            // SAFETY: prefs owns the locked preferences session.
            let applied = unsafe { SCPreferencesApplyChanges(prefs.raw()) };
            checked(applied, "cannot apply DNS settings")?;
            self.needs_apply = false;
        }
        Ok(())
    }
}

struct Journal {
    directory: PathBuf,
    _lock: File,
}

impl Journal {
    fn open(directory: &Path) -> io::Result<Self> {
        match std::fs::DirBuilder::new().mode(0o700).create(directory) {
            Ok(()) => File::open(
                directory
                    .parent()
                    .ok_or_else(|| io::Error::other("DNS recovery directory has no parent"))?,
            )?
            .sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = std::fs::symlink_metadata(directory)?;
        // SAFETY: geteuid reads this process's effective UID.
        let uid = unsafe { libc::geteuid() };
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::other("unsafe macOS DNS recovery directory"));
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join("lock"))?;
        if !lock.metadata()?.is_file() {
            return Err(io::Error::other("invalid macOS DNS recovery lock"));
        }
        // SAFETY: lock owns a live file descriptor through the lifetime of this journal.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            directory: directory.to_owned(),
            _lock: lock,
        })
    }

    fn load(&self) -> io::Result<Option<BTreeMap<String, OriginalDns>>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join("dns.json"))
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("invalid macOS DNS recovery record"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL_BYTES + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(io::Error::other("macOS DNS recovery record is too large"));
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|_| io::Error::other("macOS DNS recovery record is invalid"))
    }

    fn save(&self, originals: &BTreeMap<String, OriginalDns>) -> io::Result<()> {
        let bytes = serde_json::to_vec(originals)
            .map_err(|_| io::Error::other("cannot encode macOS DNS recovery record"))?;
        if bytes.len() as u64 > MAX_JOURNAL_BYTES {
            return Err(io::Error::other("macOS DNS recovery record is too large"));
        }
        let temporary = self.directory.join("dns.new");
        remove_if_present(&temporary)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        io::Write::write_all(&mut file, &bytes)?;
        file.sync_all()?;
        std::fs::rename(temporary, self.directory.join("dns.json"))?;
        File::open(&self.directory)?.sync_all()
    }

    fn clear(&self) -> io::Result<()> {
        remove_if_present(&self.directory.join("dns.json"))?;
        File::open(&self.directory)?.sync_all()
    }
}

fn remove_if_present(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

struct Preferences {
    session: CFType,
    locked: bool,
}

impl Preferences {
    fn open() -> io::Result<Self> {
        let mut prefs = Self::create(None)?;
        // SAFETY: the session is live. A nonblocking lock lets an overlapping network
        // change fail cleanly rather than leave the privileged helper waiting indefinitely.
        let locked = unsafe { SCPreferencesLock(prefs.raw(), 0) };
        checked(locked, "network preferences are unavailable")?;
        prefs.locked = true;
        Ok(prefs)
    }

    fn create(path: Option<&CFString>) -> io::Result<Self> {
        let name = CFString::new("ordonnanz");
        // SAFETY: name and optional path live through the call. Create returns an owned
        // reference, or null on error. A null allocator selects the system allocator.
        let reference = unsafe {
            SCPreferencesCreate(
                ptr::null(),
                name.as_concrete_TypeRef(),
                path.map_or(ptr::null(), TCFType::as_concrete_TypeRef),
            )
        };
        if reference.is_null() {
            return Err(sc_error("cannot open network preferences"));
        }
        // SAFETY: reference is a nonnull, owned preferences object from Create.
        let session = unsafe { CFType::wrap_under_create_rule(reference) };
        Ok(Self {
            session,
            locked: false,
        })
    }

    fn raw(&self) -> CFTypeRef {
        self.session.as_CFTypeRef()
    }

    fn commit(&self) -> io::Result<()> {
        // SAFETY: this object owns a live, locked preferences session.
        checked(
            unsafe { SCPreferencesCommitChanges(self.raw()) },
            "cannot commit DNS settings",
        )
    }

    fn stage_capture(&self) -> io::Result<BTreeMap<String, OriginalDns>> {
        // SAFETY: this object owns the preferences session, and Copy returns owned refs.
        let services = unsafe {
            let set = SCNetworkSetCopyCurrent(self.raw());
            if set.is_null() {
                return Err(sc_error("cannot find the current network location"));
            }
            let set = CFType::wrap_under_create_rule(set);
            let services = SCNetworkSetCopyServices(set.as_CFTypeRef());
            if services.is_null() {
                return Err(sc_error("cannot list network services"));
            }
            CFArray::<CFType>::wrap_under_create_rule(services)
        };

        let mut originals = BTreeMap::new();
        for service in services.iter() {
            let service = service.as_CFTypeRef();
            // SAFETY: each array member is a live SCNetworkServiceRef, and its ID is
            // borrowed from it. Retain the ID before using the owned CFString wrapper.
            let id = unsafe {
                if SCNetworkServiceGetEnabled(service) == 0 {
                    continue;
                }
                let id = SCNetworkServiceGetServiceID(service);
                if id.is_null() {
                    return Err(sc_error("cannot identify network service"));
                }
                CFString::wrap_under_get_rule(id).to_string()
            };
            let existing = dns_protocol(service);
            let original = OriginalDns {
                had_protocol: existing.is_some(),
                addresses: existing
                    .as_ref()
                    .map(server_addresses)
                    .transpose()?
                    .flatten(),
            };
            if is_tunnel_dns(original.addresses.as_deref()) {
                continue;
            }
            let protocol = match existing {
                Some(protocol) => protocol,
                None => {
                    // SAFETY: service is live and the DNS protocol type is a CFString constant.
                    let added = unsafe {
                        SCNetworkServiceAddProtocolType(service, kSCNetworkProtocolTypeDNS)
                    };
                    checked(added, "cannot add DNS configuration")?;
                    dns_protocol(service)
                        .ok_or_else(|| sc_error("cannot open DNS configuration"))?
                }
            };
            let addresses = TUN_DNS.map(CFString::new);
            set_addresses(&protocol, Some(&addresses), !original.had_protocol)?;
            originals.insert(id, original);
        }
        Ok(originals)
    }

    fn stage_restore(&self, originals: &BTreeMap<String, OriginalDns>) -> io::Result<bool> {
        let mut changed = false;
        for (id, original) in originals {
            let id = CFString::new(id);
            // SAFETY: both the preferences session and id are live. Copy returns an owned
            // reference, or null when the service can no longer be found.
            let service = unsafe {
                let reference = SCNetworkServiceCopy(self.raw(), id.as_concrete_TypeRef());
                if reference.is_null() {
                    continue;
                }
                CFType::wrap_under_create_rule(reference)
            };
            let Some(protocol) = dns_protocol(service.as_CFTypeRef()) else {
                continue;
            };
            // Leave edits made by the system or user since capture in place.
            let Ok(current) = server_addresses(&protocol) else {
                continue;
            };
            if !is_tunnel_dns(current.as_deref()) {
                continue;
            }
            let previous = original.addresses.as_ref().map(|addresses| {
                addresses
                    .iter()
                    .map(|value| CFString::new(value))
                    .collect::<Vec<_>>()
            });
            let empty = set_addresses(&protocol, previous.as_deref(), false)?;
            if !original.had_protocol && empty {
                // SAFETY: service is live and the DNS protocol type is the framework constant.
                let removed = unsafe {
                    SCNetworkServiceRemoveProtocolType(
                        service.as_CFTypeRef(),
                        kSCNetworkProtocolTypeDNS,
                    )
                };
                checked(removed, "cannot remove temporary DNS configuration")?;
            }
            changed = true;
        }
        Ok(changed)
    }
}

impl Drop for Preferences {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: the session is still live and this object owns its lock.
            unsafe { SCPreferencesUnlock(self.raw()) };
        }
    }
}

fn is_tunnel_dns(addresses: Option<&[String]>) -> bool {
    addresses.is_some_and(|addresses| addresses == TUN_DNS)
}

fn dns_protocol(service: CFTypeRef) -> Option<CFType> {
    // SAFETY: callers pass a live SCNetworkServiceRef. Copy gives an owned result.
    unsafe {
        let reference = SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeDNS);
        (!reference.is_null()).then(|| CFType::wrap_under_create_rule(reference))
    }
}

fn configuration(protocol: &CFType) -> Option<Configuration> {
    // SAFETY: protocol is a live SCNetworkProtocolRef. Get returns a borrowed reference.
    unsafe {
        let configuration = SCNetworkProtocolGetConfiguration(protocol.as_CFTypeRef());
        (!configuration.is_null()).then(|| Configuration::wrap_under_get_rule(configuration))
    }
}

fn server_key() -> CFString {
    // SAFETY: this constant is a live CFString owned by the framework.
    unsafe { CFString::wrap_under_get_rule(kSCPropNetDNSServerAddresses) }
}

fn server_addresses(protocol: &CFType) -> io::Result<Option<Vec<String>>> {
    let Some(configuration) = configuration(protocol) else {
        return Ok(None);
    };
    let Some(addresses) = configuration.find(server_key()) else {
        return Ok(None);
    };
    let addresses = addresses
        .downcast::<CFArray>()
        .ok_or_else(|| io::Error::other("invalid DNS server address list"))?;
    // SAFETY: CFArray owns each CF object throughout the iteration. The untyped array
    // provides the object pointers, and downcast checks the type before conversion.
    let addresses = addresses.iter().map(|address| unsafe {
        CFType::wrap_under_get_rule(*address)
            .downcast::<CFString>()
            .map(|value| value.to_string())
            .ok_or_else(|| io::Error::other("invalid DNS server address"))
    });
    addresses.collect::<io::Result<Vec<_>>>().map(Some)
}

fn set_addresses(
    protocol: &CFType,
    addresses: Option<&[CFString]>,
    new_protocol: bool,
) -> io::Result<bool> {
    let existing = if new_protocol {
        None
    } else {
        configuration(protocol)
    };
    let mut updated = match existing {
        Some(existing) => {
            // SAFETY: existing is a live dictionary. CreateMutableCopy returns an owned,
            // mutable dictionary retaining the same entries.
            let copy = unsafe {
                CFDictionaryCreateMutableCopy(ptr::null(), 0, existing.as_concrete_TypeRef())
            };
            if copy.is_null() {
                return Err(io::Error::other("cannot copy DNS configuration"));
            }
            // SAFETY: copy is a nonnull owned dictionary with CFString keys and CF values.
            unsafe { CFMutableDictionary::<CFString, CFType>::wrap_under_create_rule(copy) }
        }
        None => CFMutableDictionary::with_capacity(1),
    };
    match addresses {
        Some(addresses) => updated.set(server_key(), CFArray::from_CFTypes(addresses).as_CFType()),
        None => updated.remove(server_key()),
    }
    let empty = updated.is_empty();
    let updated = updated.to_immutable();
    // SAFETY: protocol and the updated dictionary are live throughout the call.
    let staged = unsafe {
        SCNetworkProtocolSetConfiguration(protocol.as_CFTypeRef(), updated.as_concrete_TypeRef())
    };
    checked(staged, "cannot stage DNS settings")?;
    Ok(empty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let directory =
                std::env::temp_dir().join(format!("ordonnanz-dns-{}", std::process::id()));
            fs::create_dir(&directory).expect("fixture directory");
            let fixture = Self(directory);
            let mut services = String::new();
            let mut links = String::new();
            for service in 0..32 {
                let inactive = if service == 31 {
                    "<key>__INACTIVE__</key><true/>"
                } else {
                    ""
                };
                let original = if service == 0 {
                    "<key>ServerAddresses</key><array><string>192.0.2.53</string></array>"
                } else {
                    ""
                };
                let dns = if service == 30 {
                    String::new()
                } else {
                    format!(
                        "<key>DNS</key><dict>{original}
                        <key>SearchDomains</key><array><string>example.test</string></array>
                        </dict>"
                    )
                };
                services.push_str(&format!(
                    "<key>service-{service}</key><dict>{inactive}
                    <key>Interface</key><dict><key>DeviceName</key><string>en0</string>
                    <key>Hardware</key><string>Ethernet</string><key>Type</key><string>Ethernet</string></dict>
                    {dns}</dict>"
                ));
                links.push_str(&format!(
                    "<key>service-{service}</key><dict><key>__LINK__</key>
                    <string>/NetworkServices/service-{service}</string></dict>"
                ));
            }
            fs::write(
                fixture.0.join("preferences.plist"),
                format!(
                    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
                    <plist version=\"1.0\"><dict>
                    <key>CurrentSet</key><string>/Sets/synthetic</string>
                    <key>Sets</key><dict><key>synthetic</key><dict>
                    <key>Network</key><dict><key>Service</key><dict>{links}</dict></dict>
                    </dict></dict>
                    <key>NetworkServices</key><dict>{services}</dict>
                    </dict></plist>"
                ),
            )
            .expect("fixture preferences");
            fixture
        }

        fn open(&self) -> Preferences {
            let file = self.0.join("preferences.plist");
            Preferences::create(Some(&CFString::new(file.to_str().expect("UTF-8 path"))))
                .expect("open isolated preferences")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).expect("remove fixture");
        }
    }

    fn service_protocol(prefs: &Preferences, index: usize) -> Option<CFType> {
        let id = CFString::new(&format!("service-{index}"));
        // SAFETY: prefs and id are live and any nonnull Copy result is owned.
        let service = unsafe {
            let service = SCNetworkServiceCopy(prefs.raw(), id.as_concrete_TypeRef());
            assert!(!service.is_null());
            CFType::wrap_under_create_rule(service)
        };
        dns_protocol(service.as_CFTypeRef())
    }

    fn protocol(prefs: &Preferences, index: usize) -> CFType {
        service_protocol(prefs, index).expect("fixture DNS protocol")
    }

    #[test]
    fn stages_capture_and_restore_for_multiple_services_without_losing_other_edits() {
        let fixture = Fixture::new();
        let prefs = fixture.open();
        let originals = prefs.stage_capture().expect("stage capture");
        assert_eq!(originals.len(), 31);
        let directory = fixture.0.join("recovery");
        {
            let journal = Journal::open(&directory).expect("acquire recovery journal");
            journal.save(&originals).expect("record before commit");
            assert!(matches!(
                Journal::open(&directory),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock
            ));
        }
        // A new helper can acquire the file lock and recover the same service snapshots.
        let journal = Journal::open(&directory).expect("reopen after helper exit");
        let originals = journal
            .load()
            .expect("load journal")
            .expect("saved snapshots");
        assert!(prefs.stage_capture().expect("already captured").is_empty());
        for index in 0..30 {
            let protocol = protocol(&prefs, index);
            assert!(is_tunnel_dns(
                server_addresses(&protocol).unwrap().as_deref()
            ));
            let config = configuration(&protocol).expect("DNS configuration");
            let search = config
                .find(CFString::new("SearchDomains"))
                .expect("search domains");
            assert_eq!(
                search
                    .downcast::<CFArray>()
                    .expect("search domains array")
                    .len(),
                1
            );
        }
        assert!(is_tunnel_dns(
            server_addresses(&protocol(&prefs, 30)).unwrap().as_deref()
        ));
        assert_eq!(server_addresses(&protocol(&prefs, 31)).unwrap(), None);

        let on_disk = fixture.open();
        assert_eq!(
            server_addresses(&protocol(&on_disk, 0)).unwrap(),
            Some(vec!["192.0.2.53".to_string()])
        );
        assert_eq!(server_addresses(&protocol(&on_disk, 1)).unwrap(), None);

        set_addresses(
            &protocol(&prefs, 2),
            Some(&[CFString::new("192.0.2.99")]),
            false,
        )
        .expect("stage newer DNS setting");
        assert!(prefs.stage_restore(&originals).expect("stage restoration"));
        assert_eq!(
            server_addresses(&protocol(&prefs, 0)).unwrap(),
            Some(vec!["192.0.2.53".to_string()])
        );
        assert_eq!(server_addresses(&protocol(&prefs, 1)).unwrap(), None);
        assert!(service_protocol(&prefs, 30).is_none());
        assert_eq!(
            server_addresses(&protocol(&prefs, 2)).unwrap(),
            Some(vec!["192.0.2.99".to_string()])
        );
        assert!(
            !prefs
                .stage_restore(&originals)
                .expect("restore is idempotent")
        );
        journal.clear().expect("clear confirmed recovery");
        assert!(journal.load().expect("read cleared journal").is_none());
    }
}
