use std::sync::{Arc, Weak};

use anyhow::{Result, ensure};
use tokio_util::sync::CancellationToken;

use super::{
    Runtime,
    audit::Kind,
    channel::{Identity, Mode},
};

const CHANGED: &str = "HOST_AUTH_CHANGED：連線或政策已變更。";

#[derive(PartialEq, Eq)]
struct Stamp {
    identity: Identity,
    revision: String,
    recovery: u64,
    heartbeat_interruptions: u64,
}

/// Captured before a command is prepared or stdin is queued. Check it again at
/// the point of use. Only the in-process caller holds this connection snapshot.
pub struct Permit(Stamp);

pub struct SessionAuthority {
    grant: Stamp,
    cancel: CancellationToken,
}

impl SessionAuthority {
    pub fn cancellation(&self) -> &CancellationToken {
        &self.cancel
    }
}

#[derive(Default)]
pub(super) struct Sessions(Vec<Weak<SessionAuthority>>);

impl Sessions {
    fn track(&mut self, grant: Stamp) -> Arc<SessionAuthority> {
        let session = Arc::new(SessionAuthority {
            grant,
            cancel: CancellationToken::new(),
        });
        self.0.retain(|entry| entry.strong_count() != 0);
        self.0.push(Arc::downgrade(&session));
        session
    }

    pub(super) fn cancel_all(&mut self) {
        for session in self.0.drain(..).filter_map(|entry| entry.upgrade()) {
            session.cancel.cancel();
        }
    }
}

impl Runtime {
    fn host_stamp(&mut self) -> Result<Stamp> {
        self.require_mode(Mode::HostControl)?;
        let managed = self.managed.as_ref().expect("verified managed mode");
        Ok(Stamp {
            identity: managed.client.identity,
            revision: managed.control.revision.clone(),
            recovery: managed.control.recovery,
            heartbeat_interruptions: managed.heartbeat_interruptions,
        })
    }

    fn audit_host_denial<T>(&mut self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            if self.record(Kind::CommandDenied, &[]).is_ok() {
                self.report_for_output();
            } else {
                self.fail();
            }
        }
        result
    }

    pub fn prepare_host_action(&mut self) -> Result<Permit> {
        let result = self.host_stamp().map(Permit);
        self.audit_host_denial(result)
    }

    fn recheck_host_action(&mut self, permit: Permit) -> Result<Stamp> {
        let result = self.host_stamp().and_then(|current| {
            ensure!(current == permit.0, "{CHANGED}");
            Ok(current)
        });
        self.audit_host_denial(result)
    }

    pub fn check_host_action(&mut self, permit: &Permit) -> Result<()> {
        let result = self.host_stamp().and_then(|current| {
            ensure!(current == permit.0, "{CHANGED}");
            Ok(())
        });
        self.audit_host_denial(result)
    }

    pub fn begin_host_session(&mut self, permit: Permit) -> Result<Arc<SessionAuthority>> {
        let grant = self.recheck_host_action(permit)?;
        Ok(self.host_sessions.track(grant))
    }

    pub fn authorize_host_input(
        &mut self,
        permit: Permit,
        session: &SessionAuthority,
    ) -> Result<()> {
        let grant = self.recheck_host_action(permit)?;
        let result = (|| {
            ensure!(grant.identity == session.grant.identity, "{CHANGED}");
            ensure!(!session.cancel.is_cancelled(), "{CHANGED}");
            Ok(())
        })();
        self.audit_host_denial(result)
    }
}

#[cfg(test)]
mod tests;
