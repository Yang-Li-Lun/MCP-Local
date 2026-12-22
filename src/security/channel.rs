use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
#[cfg(any(feature = "desktop", test))]
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
#[cfg(any(feature = "desktop", test))]
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::{
    Foundation::{FILETIME, HANDLE},
    System::{
        Threading::{GetCurrentProcess, GetProcessTimes},
        WindowsProgramming::QueryUnbiasedInterruptTimePrecise,
    },
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    listing::hex,
    local_mapping::{LockError, Locked, Mapping},
};

use super::{audit::Event, policy::Policy, storage};

pub const ENV_NAME: &str = "MCP_LOCAL_RUST_SECURITY_CHANNEL";
pub const FRESH_MS: u64 = 3000;
const CHANNEL_VERSION: u8 = 4;
pub const EVENTS: usize = 128;
const SLOTS: usize = 9;
const SLOT_BYTES: usize = 64 * 1024;
const SIZE: usize = SLOTS * SLOT_BYTES;
const PREFIX: &str = r"Local\MCP-Local-Rust.Security.";
const INVALID: &str = "SECURITY_CHANNEL_FRAME：本機通訊資料無法驗證。";
pub const UNAVAILABLE: &str =
    "SECURITY_CHANNEL_UNCONFIRMED：本機安全通訊無法確認，請在安全中心檢查連線。";
pub(super) type Identity = [u8; 16];

#[derive(Debug)]
pub(super) struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SECURITY_CHANNEL_BUSY")
    }
}

impl std::error::Error for Busy {}

#[derive(Debug)]
pub(super) struct ExpiredHeartbeat;

impl std::fmt::Display for ExpiredHeartbeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SECURITY_CHANNEL_STALE")
    }
}

impl std::error::Error for ExpiredHeartbeat {}

#[cfg(any(feature = "desktop", test))]
pub(super) fn elapsed_ms() -> u64 {
    let elapsed = unsafe { GetTickCount64() };
    #[cfg(test)]
    let elapsed = elapsed + SUSPENDED_MS.get();
    elapsed
}

#[cfg(test)]
thread_local! {
    pub(super) static SUSPENDED_MS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

// Both processes stop sending heartbeats during system sleep.
pub(super) fn awake_ms() -> u64 {
    let mut ticks_100ns = 0;
    unsafe { QueryUnbiasedInterruptTimePrecise(&mut ticks_100ns) };
    ticks_100ns / 10_000
}

pub fn fresh(heartbeat_ms: u64, limit: u64) -> bool {
    awake_ms()
        .checked_sub(heartbeat_ms)
        .is_some_and(|age| age <= limit)
}

pub fn revision(policy: &Policy) -> Result<String> {
    Ok(storage::digest(&storage::encoded(policy)?))
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    ReadOnly,
    DeveloperControl,
    HostControl,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ack {
    pub identity: Identity,
    pub events: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Control {
    pub sequence: u64,
    pub heartbeat_ms: u64,
    pub policy: Policy,
    pub revision: String,
    pub mode: Mode,
    pub recovery: u64,
    pub healthy: bool,
    pub acks: Vec<Ack>,
}

impl Control {
    fn validate(&self, mode: Mode) -> Result<()> {
        self.policy.validate()?;
        ensure!(
            self.mode == mode
                && self.sequence != 0
                && self.revision == revision(&self.policy)?
                && self.acks.len() < SLOTS
                && self.acks.iter().all(|ack| ack.events.len() <= EVENTS),
            "{INVALID}"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Attaching,
    Ready,
    Fault,
    Closed,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub passed: u64,
    pub masked: u64,
    pub blocked: u64,
    pub disabled: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub identity: Identity,
    pub(super) process: ProcessIdentity,
    pub sequence: u64,
    pub heartbeat_ms: u64,
    pub mode: Mode,
    pub status: Status,
    pub revision: String,
    pub recovery: u64,
    pub counters: Counts,
    pub events: Vec<Event>,
    pub lost_events: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProcessIdentity {
    pid: u32,
    created: u64,
}

impl ProcessIdentity {
    fn creation_time(process: HANDLE) -> Result<u64> {
        let mut created = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        ensure!(
            unsafe { GetProcessTimes(process, &mut created, &mut exit, &mut kernel, &mut user) }
                != 0,
            "SECURITY_REPORT_PROCESS"
        );
        Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
    }

    #[cfg(any(feature = "desktop", test))]
    fn exited(self) -> bool {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::{
            Foundation::{ERROR_INVALID_PARAMETER, GetLastError, WAIT_OBJECT_0},
            System::Threading::{
                OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
                WaitForSingleObject,
            },
        };

        let process = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                self.pid,
            )
        };
        if process.is_null() {
            return unsafe { GetLastError() } == ERROR_INVALID_PARAMETER;
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        let handle = process.as_raw_handle();
        (unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0)
            || Self::creation_time(handle).is_ok_and(|created| created != self.created)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    version: u8,
    token: [u8; 32],
    public: [u8; 32],
    report: [u8; 32],
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        self.report.zeroize();
    }
}

struct Channel {
    memory: Mapping,
    report_key: Zeroizing<[u8; 32]>,
}

impl Channel {
    fn connect(descriptor: &Descriptor, create: bool) -> Result<Self> {
        let name = format!("{PREFIX}{}", hex(&descriptor.token));
        Ok(Self {
            memory: Mapping::connect(&name, SIZE, create)?,
            report_key: Zeroizing::new(descriptor.report),
        })
    }

    fn lock(&self) -> Result<Locked<'_>> {
        self.memory
            .lock_result(200, false)
            .map_err(|error| match error {
                LockError::Timeout => Busy.into(),
                LockError::Abandoned => anyhow::anyhow!("SECURITY_CHANNEL_ABANDONED"),
                LockError::Failed => anyhow::anyhow!(UNAVAILABLE),
            })
    }

    fn mac(&self, slot: usize, data: &[u8]) -> Hmac<Sha256> {
        let mut mac = Hmac::new_from_slice(&self.report_key[..]).expect("32-byte report key");
        mac.update(&[slot as u8]);
        mac.update(data);
        mac
    }

    fn report_at(&self, lock: &Locked<'_>, slot: usize) -> Result<Option<Report>> {
        let Some(bytes) = frame(lock, slot, 32)? else {
            return Ok(None);
        };
        let (mac, data) = bytes.split_at(32);
        self.mac(slot, data)
            .verify_slice(mac)
            .map_err(|_| anyhow::anyhow!("SECURITY_REPORT_SIGNATURE"))?;
        let report: Report = decode(data)?;
        ensure!(
            report.sequence != 0
                && report.process.pid != 0
                && report.process.created != 0
                && report.events.len() <= EVENTS
                && report.lost_events <= u32::MAX as u64,
            "{INVALID}"
        );
        Ok(Some(report))
    }

    fn write_report(&self, lock: &Locked<'_>, slot: usize, report: &Report) -> Result<()> {
        let data = storage::encoded(report)?;
        let mac = self.mac(slot, &data).finalize().into_bytes();
        write_frame(lock, slot, &mac, &data)
    }
}

fn decode<T: DeserializeOwned>(data: &[u8]) -> Result<T> {
    serde_json::from_slice(data).map_err(|_| anyhow::anyhow!(INVALID))
}

fn frame(lock: &Locked<'_>, slot: usize, auth_len: usize) -> Result<Option<Vec<u8>>> {
    let mut size = [0; 4];
    let start = slot * SLOT_BYTES;
    lock.read(start, &mut size);
    let size = u32::from_le_bytes(size) as usize;
    if size == 0 {
        return Ok(None);
    }
    ensure!(size > auth_len && size <= SLOT_BYTES - 4, "{INVALID}");
    let mut bytes = vec![0; size];
    lock.read(start + 4, &mut bytes);
    Ok(Some(bytes))
}

fn write_frame(lock: &Locked<'_>, slot: usize, auth: &[u8], data: &[u8]) -> Result<()> {
    let size = auth.len() + data.len();
    ensure!(size <= SLOT_BYTES - 4, "SECURITY_CHANNEL_LIMIT");
    let start = slot * SLOT_BYTES;
    lock.zero(start, SLOT_BYTES);
    lock.write(start + 4, auth);
    lock.write(start + 4 + auth.len(), data);
    lock.write(start, &(size as u32).to_le_bytes());
    Ok(())
}

#[cfg(any(feature = "desktop", test))]
pub struct Owner {
    descriptor: Descriptor,
    signer: SigningKey,
    channel: Channel,
    sequence: u64,
    published_ms: u64,
}

#[cfg(any(feature = "desktop", test))]
impl Owner {
    pub fn create() -> Result<Self> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(&mut seed[..])?;
        let signer = SigningKey::from_bytes(&seed);
        let mut descriptor = Descriptor {
            version: CHANNEL_VERSION,
            public: signer.verifying_key().to_bytes(),
            token: [0; 32],
            report: [0; 32],
        };
        getrandom::fill(&mut descriptor.token)?;
        getrandom::fill(&mut descriptor.report)?;
        let channel = Channel::connect(&descriptor, true)?;
        Ok(Self {
            descriptor,
            signer,
            channel,
            sequence: 0,
            published_ms: 0,
        })
    }

    pub fn descriptor(&self) -> Result<Zeroizing<String>> {
        let bytes = Zeroizing::new(serde_json::to_vec(&self.descriptor)?);
        Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(&bytes[..])))
    }

    pub fn publish(&mut self, value: &Control) -> Result<()> {
        let mut value = value.clone();
        value.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!(INVALID))?;
        value.heartbeat_ms = awake_ms();
        value.validate(value.mode)?;
        let data = storage::encoded(&value)?;
        let signature = self.signer.sign(&data).to_bytes();
        let lock = self.channel.lock()?;
        write_frame(&lock, 0, &signature, &data)?;
        self.sequence = value.sequence;
        self.published_ms = value.heartbeat_ms;
        Ok(())
    }

    pub fn heartbeat_is_fresh(&self) -> bool {
        self.sequence != 0 && fresh(self.published_ms, FRESH_MS)
    }

    pub fn reports(&self) -> Result<Vec<(usize, Report)>> {
        let lock = self.channel.lock()?;
        let mut reports = Vec::new();
        for slot in 1..SLOTS {
            if let Some(report) = self.channel.report_at(&lock, slot)? {
                reports.push((slot, report));
            }
        }
        Ok(reports)
    }

    pub fn retire(&self, slot: usize, report: &Report) -> Result<bool> {
        // A slow live worker still owns its slot and must be able to return.
        if report.status != Status::Closed && !report.process.exited() {
            return Ok(false);
        }
        let lock = self.channel.lock()?;
        if let Some(current) = self.channel.report_at(&lock, slot)?
            && current.identity == report.identity
            && current.sequence == report.sequence
        {
            lock.zero(slot * SLOT_BYTES, SLOT_BYTES);
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(any(feature = "desktop", test))]
impl Drop for Owner {
    fn drop(&mut self) {
        if let Ok(lock) = self.channel.lock() {
            lock.zero(0, SLOT_BYTES);
        }
    }
}

pub struct Client {
    pub identity: Identity,
    mode: Mode,
    slot: usize,
    sequence: u64,
    control_sequence: u64,
    channel: Channel,
    verifier: VerifyingKey,
    pub(super) process: ProcessIdentity,
    reported_ms: u64,
}

impl Client {
    pub fn attach(descriptor: &str, mode: Mode) -> Result<(Self, Control)> {
        ensure!(
            (1..=1024).contains(&descriptor.len()),
            "SECURITY_CHANNEL_DESCRIPTOR"
        );
        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(descriptor)
                .map_err(|_| anyhow::anyhow!("SECURITY_CHANNEL_DESCRIPTOR"))?,
        );
        let descriptor: Descriptor = decode(&bytes)?;
        ensure!(
            descriptor.version == CHANNEL_VERSION,
            "SECURITY_CHANNEL_DESCRIPTOR"
        );
        let verifier = VerifyingKey::from_bytes(&descriptor.public)
            .map_err(|_| anyhow::anyhow!("SECURITY_CHANNEL_DESCRIPTOR"))?;
        ensure!(!verifier.is_weak(), "SECURITY_CHANNEL_DESCRIPTOR");
        let channel = Channel::connect(&descriptor, false)?;
        let mut identity = [0; 16];
        getrandom::fill(&mut identity)?;
        let mut client = Self {
            identity,
            mode,
            slot: 0,
            sequence: 1,
            control_sequence: 0,
            channel,
            verifier,
            process: ProcessIdentity {
                pid: std::process::id(),
                created: ProcessIdentity::creation_time(unsafe { GetCurrentProcess() })?,
            },
            reported_ms: 0,
        };
        // Allow the desktop to resume publishing after a temporary startup delay.
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(FRESH_MS * 2);
        let control = loop {
            match client.read().and_then(|control| {
                ensure!(control.healthy, "{UNAVAILABLE}");
                client.register(&control)?;
                Ok(control)
            }) {
                Err(error)
                    if (error.is::<ExpiredHeartbeat>() || error.is::<Busy>())
                        && std::time::Instant::now() < deadline =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                result => break result?,
            }
        };
        Ok((client, control))
    }

    fn register(&mut self, control: &Control) -> Result<()> {
        let lock = self.channel.lock()?;
        if !fresh(control.heartbeat_ms, FRESH_MS) {
            return Err(ExpiredHeartbeat.into());
        }
        for slot in 1..SLOTS {
            if self.channel.report_at(&lock, slot)?.is_none() {
                let report = Report {
                    identity: self.identity,
                    process: self.process,
                    mode: self.mode,
                    sequence: 1,
                    heartbeat_ms: awake_ms(),
                    status: Status::Attaching,
                    revision: control.revision.clone(),
                    recovery: control.recovery,
                    counters: Counts::default(),
                    events: Vec::new(),
                    lost_events: 0,
                };
                self.channel.write_report(&lock, slot, &report)?;
                self.slot = slot;
                self.reported_ms = report.heartbeat_ms;
                return Ok(());
            }
        }
        anyhow::bail!("SECURITY_CHANNEL_CAPACITY")
    }

    pub fn read(&mut self) -> Result<Control> {
        let lock = self.channel.lock()?;
        let raw = frame(&lock, 0, 64)?.ok_or_else(|| anyhow::anyhow!(UNAVAILABLE))?;
        drop(lock);
        let (signature, data) = raw.split_at(64);
        let signature = Signature::from_slice(signature).map_err(|_| anyhow::anyhow!(INVALID))?;
        self.verifier
            .verify_strict(data, &signature)
            .map_err(|_| anyhow::anyhow!("SECURITY_CHANNEL_SIGNATURE"))?;
        let control: Control = decode(data)?;
        ensure!(
            control.sequence >= self.control_sequence,
            "SECURITY_CHANNEL_REPLAY"
        );
        control.validate(self.mode)?;
        let age = awake_ms()
            .checked_sub(control.heartbeat_ms)
            .ok_or_else(|| anyhow::anyhow!(INVALID))?;
        self.control_sequence = control.sequence;
        if age > FRESH_MS {
            ensure!(control.healthy, "SECURITY_AUTHORITY_UNHEALTHY");
            return Err(ExpiredHeartbeat.into());
        }
        Ok(control)
    }

    pub fn report(&mut self, report: &mut Report) -> Result<()> {
        let lock = self.channel.lock()?;
        let replaced = self
            .channel
            .report_at(&lock, self.slot)?
            .is_none_or(|old| old.identity != self.identity || old.sequence != self.sequence);
        ensure!(!replaced, "SECURITY_CHANNEL_REPLACED");
        report.identity = self.identity;
        report.process = self.process;
        report.mode = self.mode;
        report.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!(INVALID))?;
        report.heartbeat_ms = awake_ms();
        self.channel.write_report(&lock, self.slot, report)?;
        self.sequence = report.sequence;
        self.reported_ms = report.heartbeat_ms;
        Ok(())
    }

    pub(super) fn report_is_fresh(&self) -> bool {
        fresh(self.reported_ms, FRESH_MS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started_owner() -> (Owner, Control) {
        let mut owner = Owner::create().unwrap();
        let policy = Policy::default();
        let control = Control {
            sequence: 0,
            heartbeat_ms: 0,
            revision: revision(&policy).unwrap(),
            policy,
            mode: Mode::ReadOnly,
            recovery: 0,
            healthy: true,
            acks: Vec::new(),
        };
        owner.publish(&control).unwrap();
        (owner, control)
    }

    #[test]
    fn briefly_busy_channel_withholds_output_without_latching_a_fault() {
        use super::super::{BlockReason, Output, Runtime};

        let (mut owner, control) = started_owner();
        let descriptor = owner.descriptor().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let mut runtime =
            Runtime::attach(dir.path().to_owned(), &descriptor, Mode::ReadOnly).unwrap();
        let (held, ready) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let channel = &owner.channel;
            scope.spawn(move || {
                let _lock = channel.lock().unwrap();
                held.send(()).unwrap();
                let _ = wait.recv_timeout(std::time::Duration::from_secs(2));
            });
            ready.recv().unwrap();
            let output = runtime.protect(|| panic!("unconfirmed output must not be serialized"));
            release.send(()).unwrap();
            assert!(matches!(
                output,
                Output::Blocked(BlockReason::UnconfirmedChannel)
            ));
            assert!(!runtime.fault);
        });
        owner.publish(&control).unwrap();
        assert!(matches!(
            runtime.protect(|| Ok(serde_json::Value::Null)),
            Output::Unchanged
        ));
        assert!(owner.reports().unwrap()[0].1.events.is_empty());
    }

    #[test]
    fn worker_attaches_after_temporary_startup_contention() {
        let (owner, _) = started_owner();
        let descriptor = owner.descriptor().unwrap();
        std::thread::scope(|scope| {
            let (held, ready) = std::sync::mpsc::channel();
            let channel = &owner.channel;
            scope.spawn(move || {
                let _lock = channel.lock().unwrap();
                held.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(800));
            });
            ready.recv().unwrap();
            assert!(Client::attach(&descriptor, Mode::ReadOnly).is_ok());
        });
    }

    #[test]
    fn both_platforms_recover_after_contention_outlasts_the_heartbeat() {
        use super::super::{
            BlockReason, Output, Runtime,
            audit::{Audit, FaultCause, Kind},
            authority::{Authority, Effective},
        };

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_owned();
        let mut authority = Authority::new(path.clone());
        let chat = authority.begin(Mode::HostControl).unwrap();
        let gemini = authority.begin_gemini(Mode::HostControl).unwrap();
        let mut runtimes = [&chat, &gemini].map(|descriptor| {
            Runtime::attach(path.clone(), descriptor, Mode::HostControl).unwrap()
        });
        let channels = [&chat, &gemini].map(|descriptor| {
            let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(descriptor.as_bytes()).unwrap());
            Channel::connect(&decode(&bytes).unwrap(), false).unwrap()
        });
        let permits = runtimes
            .each_mut()
            .map(|runtime| runtime.prepare_host_action().unwrap());
        let sessions = runtimes.each_mut().map(|runtime| {
            let permit = runtime.prepare_host_action().unwrap();
            runtime.begin_host_session(permit).unwrap()
        });
        authority.tick();
        authority.tick_gemini();
        assert_eq!(authority.view().effective, Effective::Confirmed);

        std::thread::scope(|scope| {
            let (held, ready) = std::sync::mpsc::channel();
            let (release, wait) = std::sync::mpsc::channel();
            scope.spawn(move || {
                let _chat = channels[0].lock().unwrap();
                let _gemini = channels[1].lock().unwrap();
                held.send(()).unwrap();
                let _ = wait.recv_timeout(std::time::Duration::from_secs(15));
            });
            ready.recv().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(FRESH_MS + 50));
            authority.tick();
            authority.tick_gemini();
            let waiting = authority.view().effective;
            let denied = runtimes.each_mut().map(|runtime| {
                let no_permit = runtime.prepare_host_action().is_err();
                no_permit
                    && matches!(
                        runtime.protect(|| panic!("unconfirmed output must not be serialized")),
                        Output::Blocked(BlockReason::UnconfirmedChannel)
                    )
            });
            release.send(()).unwrap();
            assert_eq!(waiting, Effective::Waiting);
            assert_eq!(denied, [true, true]);
        });

        authority.tick();
        authority.tick_gemini();
        for ((runtime, permit), session) in runtimes.iter_mut().zip(permits).zip(sessions) {
            runtime.heartbeat();
            assert!(session.cancellation().is_cancelled());
            assert!(runtime.check_host_action(&permit).is_err());
            assert!(runtime.prepare_host_action().is_ok());
        }
        authority.tick();
        authority.tick_gemini();
        assert_eq!(authority.view().effective, Effective::Confirmed);
        let events = Audit(path).load().unwrap();
        assert_eq!(
            events
                .iter()
                .filter(|row| row.event.cause == Some(FaultCause::ChannelBusy))
                .count(),
            2
        );
        assert_eq!(
            events
                .iter()
                .filter(|row| row.event.kind == Kind::ChannelRecovered)
                .count(),
            2
        );
    }

    #[test]
    fn delayed_live_worker_keeps_its_report_slot() {
        let (owner, _) = started_owner();
        let (mut client, _) = Client::attach(&owner.descriptor().unwrap(), Mode::ReadOnly).unwrap();
        let (slot, mut delayed) = owner.reports().unwrap().pop().unwrap();
        delayed.heartbeat_ms = awake_ms().saturating_sub(FRESH_MS * 2 + 1);
        {
            let lock = owner.channel.lock().unwrap();
            owner.channel.write_report(&lock, slot, &delayed).unwrap();
        }
        assert!(!owner.retire(slot, &delayed).unwrap());
        delayed.status = Status::Ready;
        client.report(&mut delayed).unwrap();
        assert_eq!(owner.reports().unwrap()[0].1.status, Status::Ready);
        delayed.status = Status::Closed;
        client.report(&mut delayed).unwrap();
        assert!(owner.retire(slot, &delayed).unwrap());
        assert!(owner.reports().unwrap().is_empty());
    }

    #[test]
    fn authentic_frames_expire_and_signed_replays_and_tampering_are_rejected() {
        let (mut owner, mut control) = started_owner();
        let descriptor = owner.descriptor().unwrap();
        assert!(Client::attach(&descriptor, Mode::HostControl).is_err());
        let (mut client, first) = Client::attach(&descriptor, Mode::ReadOnly).unwrap();
        owner.publish(&control).unwrap();
        assert_eq!(client.read().unwrap().sequence, first.sequence + 1);

        let replace = |value: &Control, corrupt: bool| {
            let lock = owner.channel.lock().unwrap();
            let bytes = storage::encoded(value).unwrap();
            let mut signature = owner.signer.sign(&bytes).to_bytes();
            if corrupt {
                signature[0] ^= 1;
            }
            write_frame(&lock, 0, &signature, &bytes).unwrap();
        };
        replace(&first, false);
        assert_eq!(
            client.read().unwrap_err().to_string(),
            "SECURITY_CHANNEL_REPLAY"
        );
        control.sequence = first.sequence + 2;
        control.heartbeat_ms = awake_ms().saturating_sub(FRESH_MS + 1);
        replace(&control, false);
        assert!(client.read().unwrap_err().to_string().contains("STALE"));
        control.heartbeat_ms = awake_ms();
        replace(&control, true);
        assert!(client.read().unwrap_err().to_string().contains("SIGNATURE"));

        let lock = owner.channel.lock().unwrap();
        let slot = client.slot;
        let mut frame = frame(&lock, slot, 32).unwrap().unwrap();
        frame[31] ^= 1;
        write_frame(&lock, slot, &frame[..32], &frame[32..]).unwrap();
        drop(lock);
        assert!(
            owner
                .reports()
                .unwrap_err()
                .to_string()
                .contains("SIGNATURE")
        );
    }
}
