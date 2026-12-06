// SPDX-License-Identifier: AGPL-3.0-or-later
//! One bootstrap token per sidecar *start*, not per supervision.
//!
//! A process-scoped token binds to the first pid that presents it
//! (`kotton_session::service::tokens::PidClaim`), which is what makes it a
//! credential for one process. A supervisor that minted one token and then
//! restarted the sidecar under it would refuse every restart: `refusing a
//! process-scoped token presented from a different process`, three times, and
//! then supervision would give up.
//!
//! So each start mints its own, and the one before it is forgotten: a token
//! that was never presented is not a session anybody should be able to find.

//!
//! And a start's token ends with the start: the supervisor forgets it when it
//! reaps the child ([`SidecarToken::reaped`]), so a sidecar that exited leaves
//! no session behind it, and whatever that session held ends with it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};

use kotton_wire::ipc::Principal;

use crate::agent::sessions;

/// Where a sidecar's tokens are also listed, which says whom a session on one
/// is: a gateway's, which read as `Principal::Gateway`, or a carrier's, which
/// read as `Principal::Carrier`. A sidecar listed nowhere acts for the node.
pub(crate) enum Listed {
    Gateway(Arc<RwLock<HashSet<String>>>),
    Carrier(Arc<RwLock<HashMap<String, Principal>>>),
}

impl Listed {
    fn insert(&self, token: &str) {
        match self {
            Self::Gateway(g) => {
                g.write().unwrap().insert(token.to_string());
            }
            Self::Carrier(p) => {
                p.write().unwrap().insert(token.to_string(), Principal::Carrier);
            }
        }
    }

    fn remove(&self, token: &str) {
        match self {
            Self::Gateway(g) => {
                g.write().unwrap().remove(token);
            }
            Self::Carrier(p) => {
                p.write().unwrap().remove(token);
            }
        }
    }
}

pub(crate) struct SidecarToken {
    sessions: sessions::SessionMap,
    listed: Option<Listed>,
    user_id: String,
    last: Mutex<Option<String>>,
}

impl SidecarToken {
    pub(crate) fn new(sessions: sessions::SessionMap, listed: Option<Listed>, user_id: String) -> Arc<Self> {
        Arc::new(Self {
            sessions,
            listed,
            user_id,
            last: Mutex::new(None),
        })
    }

    /// A fresh process-scoped token for the start about to happen. The previous
    /// one is removed first, presented or not.
    pub(crate) fn mint(&self) -> String {
        let token = uuid::Uuid::new_v4().to_string();
        self.reaped();
        sessions::insert_process_scoped(&self.sessions, token.clone(), self.user_id.clone());
        if let Some(listed) = &self.listed {
            listed.insert(&token);
        }
        *self.last.lock().unwrap() = Some(token.clone());
        token
    }

    /// The start this token was minted for has ended: the supervisor reaped its
    /// child, or is about to start another. The token is removed, and its session
    /// with it, so nothing is left of a start that has ended.
    pub(crate) fn reaped(&self) {
        if let Some(old) = self.last.lock().unwrap().take() {
            self.sessions.write().unwrap().remove(&old);
            if let Some(listed) = &self.listed {
                listed.remove(&old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn each_start_gets_its_own_token_and_the_last_is_forgotten() {
        let sessions: sessions::SessionMap = Arc::new(RwLock::new(HashMap::new()));
        let gateway = Arc::new(RwLock::new(HashSet::new()));
        let t = SidecarToken::new(
            Arc::clone(&sessions),
            Some(Listed::Gateway(Arc::clone(&gateway))),
            "alice".into(),
        );
        let first = t.mint();
        assert!(sessions.read().unwrap().contains_key(&first));
        assert!(gateway.read().unwrap().contains(&first));
        let second = t.mint();
        assert_ne!(first, second);
        assert!(
            !sessions.read().unwrap().contains_key(&first),
            "the unpresented token is gone"
        );
        assert!(!gateway.read().unwrap().contains(&first));
        assert!(sessions.read().unwrap().contains_key(&second));
        assert_eq!(
            sessions.read().unwrap().get(&second).unwrap().user_id,
            "alice"
        );
    }

    /// **A start's token ends when the supervisor reaps it**: its session and its
    /// listing are gone, for a gateway and a carrier alike, and a carrier's token
    /// read as `Principal::Carrier` while it lived.
    #[test]
    fn a_starts_token_ends_when_it_is_reaped() {
        let sessions: sessions::SessionMap = Arc::new(RwLock::new(HashMap::new()));
        let principals = Arc::new(RwLock::new(HashMap::new()));
        let t = SidecarToken::new(Arc::clone(&sessions), Some(Listed::Carrier(Arc::clone(&principals))), "alice".into());
        let token = t.mint();
        assert_eq!(principals.read().unwrap().get(&token), Some(&Principal::Carrier));
        t.reaped();
        assert!(!sessions.read().unwrap().contains_key(&token), "the reaped start's session stayed");
        assert!(!principals.read().unwrap().contains_key(&token), "the reaped start's listing stayed");

        let gateway = Arc::new(RwLock::new(HashSet::new()));
        let t = SidecarToken::new(Arc::clone(&sessions), Some(Listed::Gateway(Arc::clone(&gateway))), "alice".into());
        let token = t.mint();
        t.reaped();
        assert!(!sessions.read().unwrap().contains_key(&token));
        assert!(!gateway.read().unwrap().contains(&token));
    }
}
