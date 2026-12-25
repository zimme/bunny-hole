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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    next_number: Option<u64>,
    entries: Vec<Entry>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    number: Option<u64>,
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
        let mut numbers = HashMap::new();
        let mut used_numbers = HashSet::new();
        let mut missing_numbers = Vec::new();
        let mut next_number = 1u64;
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
                if let Some(saved_next) = saved.next_number {
                    if saved_next == 0 {
                        return Err(STATE);
                    }
                    next_number = next_number.max(saved_next);
                }
                let current = now()?;
                for row in saved.entries {
                    if let Some(num) = row.number {
                        if num == 0 || !used_numbers.insert(num) {
                            return Err(STATE);
                        }
                        next_number = next_number.max(num.saturating_add(1));
                    }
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
                    if let Some(num) = row.number {
                        numbers.insert(id, num);
                    } else {
                        missing_numbers.push(id);
                    }
                }
                missing_numbers.sort_by_key(ToString::to_string);
                for id in missing_numbers {
                    numbers.insert(id, next_number);
                    next_number = next_number.saturating_add(1);
                }
            }
        }
        Ok(Self {
            routes,
            numbers,
            next_number,
            journal: Some(journal),
        })
    }
    pub(super) fn save(&self) -> Result<(), &'static str> {
        let journal = self.journal.as_ref().ok_or(STATE)?;
        let current = now()?;
        let instant = Instant::now();
        let entries = self
            .routes
            .iter()
            // A controller must re-check its own allowlist and discovery after
            // process restart. The connector journal only restores loopback.
            .filter(|(_, r)| {
                r.persistent && r.until > instant && r.source.checked_private_ip() == Some(None)
            })
            .map(|(id, r)| Entry {
                number: self.numbers.get(id).copied(),
                request: id.to_string(),
                command: r.source.clone(),
                binding: r.binding.clone(),
                expires: current + r.until.duration_since(instant).as_secs(),
                resume: r.resume,
            })
            .collect();
        let bytes = serde_json::to_vec(&Snapshot {
            owner: journal.owner.clone(),
            next_number: Some(self.next_number.max(1)),
            entries,
        })
        .map_err(|_| STATE)?;
        if bytes.len() > MAX as usize {
            return Err(STATE);
        }
        persist(&journal.directory, NAME, &bytes, true)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn journal_requires_matching_pairing_private_file_and_explicit_start() {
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
            let route =
                LocalRoute::new(&command, &id.to_string(), "tcp/31001", management).unwrap();
            saved.routes.insert(id, route);
        }
        let assigned = saved.assign_number(id);
        assert_eq!(assigned, 1);
        saved.save().unwrap();
        assert!(open("replacement").is_err());
        let mut loaded = open("first").unwrap();
        assert_eq!(loaded.routes.len(), 1);
        assert_eq!(loaded.number_of(&id), Some(1));
        assert!(!loaded.routes[&id].resume);
        loaded.routes.get_mut(&id).unwrap().resume = true;
        loaded.save().unwrap();
        let reopened = open("first").unwrap();
        assert!(reopened.routes[&id].resume);
        assert_eq!(reopened.number_of(&id), Some(1));
        let mut cleared = reopened;
        cleared.routes.remove(&id);
        cleared.forget_number(&id);
        cleared.save().unwrap();
        let after_delete = open("first").unwrap();
        assert!(after_delete.routes.is_empty());
        assert_eq!(after_delete.next_number, 2);
        let path = dir.join(NAME);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(open("first").is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&path, b"{").unwrap();
        assert!(open("first").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
