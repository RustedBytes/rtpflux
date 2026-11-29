//! A map that knows what changed: every way to change an entry (`get_mut`,
//! `insert`, `remove`, `entry`, `retain`, …) records its key, so the
//! state journal ([`super::journal`]) writes only what an operation
//! touched. Reading goes through `Deref` to the map itself and records
//! nothing.
//!
//! The compiler enforces it: the inner map is never handed out mutably,
//! so no change can be missed.

use std::borrow::Borrow;
use std::collections::HashSet;
use std::collections::hash_map::{Entry, HashMap};
use std::hash::Hash;
use std::ops::Deref;

#[derive(Debug, Clone)]
pub(super) struct Tracked<K, V> {
    map: HashMap<K, V>,
    dirty: HashSet<K>,
}

impl<K, V> Default for Tracked<K, V> {
    fn default() -> Self {
        Tracked {
            map: HashMap::new(),
            dirty: HashSet::new(),
        }
    }
}

impl<K, V> Deref for Tracked<K, V> {
    type Target = HashMap<K, V>;

    fn deref(&self) -> &HashMap<K, V> {
        &self.map
    }
}

impl<K: Eq + Hash + Clone, V> Tracked<K, V> {
    pub(super) fn get_mut<Q>(&mut self, k: &Q) -> Option<&mut V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let v = self.map.get_mut(k)?;
        self.dirty.insert(k.to_owned());
        Some(v)
    }

    pub(super) fn insert(&mut self, k: K, v: V) -> Option<V> {
        self.dirty.insert(k.clone());
        self.map.insert(k, v)
    }

    pub(super) fn remove<Q>(&mut self, k: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ToOwned<Owned = K> + ?Sized,
    {
        let v = self.map.remove(k)?;
        self.dirty.insert(k.to_owned());
        Some(v)
    }

    pub(super) fn entry(&mut self, k: K) -> Entry<'_, K, V> {
        self.dirty.insert(k.clone());
        self.map.entry(k)
    }

    /// The keys changed since the last call (and forget them).
    pub(super) fn take_changes(&mut self) -> HashSet<K> {
        std::mem::take(&mut self.dirty)
    }

    /// Forget what changed (it is all written).
    pub(super) fn forget_changes(&mut self) {
        self.dirty.clear();
    }
}

impl<'a, K, V> IntoIterator for &'a Tracked<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::collections::hash_map::Iter<'a, K, V>;

    fn into_iter(self) -> Self::IntoIter {
        self.map.iter()
    }
}

impl<K: Eq + Hash + Clone, V> FromIterator<(K, V)> for Tracked<K, V> {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        let map: HashMap<K, V> = iter.into_iter().collect();
        Tracked {
            dirty: map.keys().cloned().collect(),
            map,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_change_is_recorded() {
        let mut t: Tracked<String, u32> = Tracked::default();
        t.insert("a".into(), 1);
        t.insert("b".into(), 2);
        assert_eq!(t.take_changes().len(), 2);
        assert_eq!(t.get("a"), Some(&1), "reading records nothing");
        assert!(t.take_changes().is_empty());
        *t.get_mut("a").unwrap() = 5;
        assert!(t.get_mut("none").is_none());
        assert_eq!(t.take_changes().into_iter().collect::<Vec<_>>(), ["a"]);
        t.remove("b");
        t.remove("none");
        assert_eq!(t.take_changes().into_iter().collect::<Vec<_>>(), ["b"]);
        *t.entry("c".into()).or_default() += 1;
        assert!(t.take_changes().contains("c"));
    }
}
