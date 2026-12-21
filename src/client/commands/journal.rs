//! The local caller supplies destinations. Never reconstruct them from a host reply.
use super::*;
use crate::client::{STATE, persist};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{
    io::Read,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const NAME: &str = "persistent-v1.json";
const MAX: u64 = 64 * 1024;
pub(super) struct Journal {
    directory: PathBuf,
    owner: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    owner: String,
    entries: Vec<Entry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    request: String,
    binding: String,
    command: Command,
    expires: u64,
    resume: bool,
}
fn now() -> Result<u64, &'static str> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| STATE)?
        .as_secs())
}
impl LocalRoutes {
    pub(crate) fn open(dir: &Path, management: &str, owner: String) -> Result<Self, &'static str> {
        // The IPC listener already owns the exclusive state directory lock.
        let journal = Journal {
            directory: dir.to_owned(),
            owner,
        };
        let mut routes = HashMap::new();
        #[cfg(unix)]
        let opened = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(NAME));
        #[cfg(not(unix))]
        let opened = crate::fs_private::open_private_file(&dir.join(NAME), false, false, false);
        match opened {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(STATE),
            Ok(file) => {
                let md = file.metadata().map_err(|_| STATE)?;
                #[cfg(unix)]
                if !md.is_file()
                    || md.mode() & 0o077 != 0
                    || Some(md.uid()) != crate::identity::effective_uid()
                    || md.len() > MAX
                {
                    return Err(STATE);
                }
                #[cfg(not(unix))]
                if !md.is_file() || md.len() > MAX {
                    return Err(STATE);
                }
                let mut bytes = Vec::new();
                file.take(MAX + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|_| STATE)?;
                if bytes.len() > MAX as usize {
                    return Err(STATE);
                }
                let saved: Snapshot = serde_json::from_slice(&bytes).map_err(|_| STATE)?;
                if saved.owner != journal.owner || saved.entries.len() > 64 {
                    return Err(STATE);
                }
                let current = now()?;
                for row in saved.entries {
                    if row.expires <= current {
                        continue;
                    }
                    let remaining = row.expires - current;
                    let id = RequestId::parse(&row.request).ok_or(STATE)?;
                    let mut route =
                        LocalRoute::new(&row.command, &row.request, &row.binding, management)
                            .ok_or(STATE)?;
                    if row.command.checked_private_ip() != Some(None)
                        || remaining > 3600
                        || !route.persistent
                        || routes.contains_key(&id)
                    {
                        return Err(STATE);
                    }
                    route.resume = row.resume;
                    route.until = Instant::now() + Duration::from_secs(remaining);
                    routes.insert(id, route);
                }
            }
        }
        Ok(Self(routes, Some(journal)))
    }
    pub(super) fn save(&self) -> Result<(), &'static str> {
        let journal = self.1.as_ref().ok_or(STATE)?;
        let current = now()?;
        let instant = Instant::now();
        let entries = self
            .0
            .iter()
            // A controller must re-check its own allowlist and discovery after
            // process restart. The connector journal only restores loopback.
            .filter(|(_, r)| {
                r.persistent && r.until > instant && r.source.checked_private_ip() == Some(None)
            })
            .map(|(id, r)| Entry {
                request: id.to_string(),
                command: r.source.clone(),
                binding: r.binding.clone(),
                expires: current + r.until.duration_since(instant).as_secs(),
                resume: r.resume,
            })
            .collect();
        let bytes = serde_json::to_vec(&Snapshot {
            owner: journal.owner.clone(),
            entries,
        })
        .map_err(|_| STATE)?;
        if bytes.len() > MAX as usize {
            return Err(STATE);
        }
        persist(&journal.directory, NAME, &bytes, true)
    }
}

#[cfg(unix)]
#[test]
fn journal_requires_matching_pairing_private_file_and_explicit_start() {
    use std::os::unix::fs::PermissionsExt;
    let mut random = [0; 16];
    getrandom::fill(&mut random).unwrap();
    let dir = std::env::temp_dir().join(crate::identity::hex(&random));
    std::fs::create_dir(&dir).unwrap();
    let management = "https://carrothole.example.test";
    let open = |owner: &str| LocalRoutes::open(&dir, management, owner.to_string());
    let mut saved = open("first").unwrap();
    let id = RequestId::from_bytes([1; 16]);
    for (id, persistent, private_ip) in [
        (id, true, None),
        (RequestId::from_bytes([2; 16]), false, None),
        (
            RequestId::from_bytes([3; 16]),
            true,
            Some("10.2.0.5".parse().unwrap()),
        ),
    ] {
        let command = Command::TcpV1 {
            private_ip,
            local: Port::new(3000).unwrap(),
            public: Port::new(31001),
            persistent,
            operation: "fixture".into(),
        };
        let route = LocalRoute::new(&command, &id.to_string(), "tcp/31001", management).unwrap();
        saved.0.insert(id, route);
    }
    saved.save().unwrap();
    assert!(open("replacement").is_err());
    let mut loaded = open("first").unwrap();
    assert_eq!(loaded.0.len(), 1);
    assert!(!loaded.0[&id].resume);
    loaded.0.get_mut(&id).unwrap().resume = true;
    loaded.save().unwrap();
    assert!(open("first").unwrap().0[&id].resume);
    loaded.0.remove(&id);
    loaded.save().unwrap();
    assert!(open("first").unwrap().0.is_empty());
    let path = dir.join(NAME);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(open("first").is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&path, b"{").unwrap();
    assert!(open("first").is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
