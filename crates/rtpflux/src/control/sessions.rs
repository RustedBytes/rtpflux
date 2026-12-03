//! The dialogs, by key, with what the control thread asks of them often
//! kept at hand: the dialogs of a `call-id`, and the keys removed lately.
//!
//! Without them, finding a call's dialogs, and the endpoints whose media
//! went away, meant reading every dialog, on every request: a relay's cost
//! per request grew with the calls it held. Every change goes through
//! these methods (the map underneath is reached only to read), so the
//! index cannot go stale.

use super::tracked::Tracked;
use super::{Session, SessionKey};
use std::collections::HashMap;
use std::collections::HashSet;
use std::ops::Deref;

/// Removed keys kept between two [`Sessions::take_removed`] at most; past
/// that the caller reads every dialog again.
const REMOVED_MAX: usize = 4096;

#[derive(Default)]
pub(super) struct Sessions {
    map: Tracked<SessionKey, Session>,
    /// `call-id` → the keys of its dialogs.
    by_call: HashMap<Vec<u8>, Vec<SessionKey>>,
    /// Dialogs removed so far.
    removals: u64,
    /// Keys removed since the last `take_removed`, unless too many were
    /// (`overflowed`).
    removed: Vec<SessionKey>,
    overflowed: bool,
}

impl Deref for Sessions {
    type Target = Tracked<SessionKey, Session>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

impl<'a> IntoIterator for &'a Sessions {
    type Item = (&'a SessionKey, &'a Session);
    type IntoIter = std::collections::hash_map::Iter<'a, SessionKey, Session>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl Sessions {
    pub(super) fn insert(&mut self, k: SessionKey, v: Session) -> Option<Session> {
        let old = self.map.insert(k.clone(), v);
        if old.is_none() {
            self.by_call.entry(k.0.clone()).or_default().push(k);
        }
        old
    }

    pub(super) fn remove(&mut self, k: &SessionKey) -> Option<Session> {
        let v = self.map.remove(k)?;
        if let Some(keys) = self.by_call.get_mut(&k.0) {
            keys.retain(|x| x != k);
            if keys.is_empty() {
                self.by_call.remove(&k.0);
            }
        }
        self.removals += 1;
        if self.removed.len() < REMOVED_MAX {
            self.removed.push(k.clone());
        } else {
            // Too many to say which: the caller reads them all.
            self.removed.clear();
            self.overflowed = true;
        }
        Some(v)
    }

    pub(super) fn get_mut(&mut self, k: &SessionKey) -> Option<&mut Session> {
        self.map.get_mut(k)
    }

    pub(super) fn take_changes(&mut self) -> HashSet<SessionKey> {
        self.map.take_changes()
    }

    pub(super) fn forget_changes(&mut self) {
        self.map.forget_changes();
    }

    /// The dialogs of `call_id`, in no particular order.
    pub(super) fn of_call<'a>(
        &'a self,
        call_id: &[u8],
    ) -> impl Iterator<Item = (&'a SessionKey, &'a Session)> + 'a {
        self.by_call
            .get(call_id)
            .into_iter()
            .flatten()
            .filter_map(|k| self.map.get_key_value(k))
    }

    /// How many dialogs were removed so far (it changes when one is).
    pub(super) fn removals(&self) -> u64 {
        self.removals
    }

    /// The keys removed since the last call; `None` when there were too
    /// many to keep (then every dialog has to be looked at).
    pub(super) fn take_removed(&mut self) -> Option<Vec<SessionKey>> {
        let removed = std::mem::take(&mut self.removed);
        (!std::mem::take(&mut self.overflowed)).then_some(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::InterfaceId;

    fn session() -> Session {
        Session::bare([InterfaceId::new(0); 2], Vec::new())
    }

    fn key(call: &str, tag: &str) -> SessionKey {
        (call.into(), tag.into())
    }

    fn tags(s: &Sessions, call: &str) -> Vec<Vec<u8>> {
        let mut t: Vec<_> = s
            .of_call(call.as_bytes())
            .map(|(k, _)| k.1.clone())
            .collect();
        t.sort();
        t
    }

    #[test]
    fn the_dialogs_of_a_call_and_the_removed_keys_are_kept() {
        let mut s = Sessions::default();
        s.insert(key("c1", "a"), session());
        s.insert(key("c1", "b"), session());
        s.insert(key("c1", "a"), session());
        s.insert(key("c2", "a"), session());
        assert_eq!(tags(&s, "c1"), [b"a".to_vec(), b"b".to_vec()]);
        assert_eq!(tags(&s, "c2"), [b"a".to_vec()]);
        assert_eq!(tags(&s, "none"), Vec::<Vec<u8>>::new());
        assert_eq!(s.take_removed(), Some(Vec::new()));

        assert!(s.remove(&key("c1", "a")).is_some());
        assert!(s.remove(&key("c1", "a")).is_none(), "already gone");
        assert!(s.remove(&key("c2", "a")).is_some());
        assert_eq!(tags(&s, "c1"), [b"b".to_vec()]);
        assert_eq!(tags(&s, "c2"), Vec::<Vec<u8>>::new());
        assert!(!s.by_call.contains_key(&b"c2"[..]), "no empty entry left");
        assert_eq!(s.removals(), 2);
        assert_eq!(s.take_removed(), Some(vec![key("c1", "a"), key("c2", "a")]));
        assert_eq!(s.take_removed(), Some(Vec::new()));
    }

    #[test]
    fn too_many_removals_ask_for_a_full_read() {
        let mut s = Sessions::default();
        for i in 0..=REMOVED_MAX {
            s.insert(key(&i.to_string(), "a"), session());
        }
        for i in 0..=REMOVED_MAX {
            s.remove(&key(&i.to_string(), "a"));
        }
        assert!(s.is_empty());
        assert!(s.by_call.is_empty());
        assert_eq!(s.take_removed(), None);
        assert_eq!(s.take_removed(), Some(Vec::new()), "once");
    }
}
