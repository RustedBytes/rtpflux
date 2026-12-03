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

/// A list of distinct items that knows which were added or removed since
/// the journal last wrote it (like [`Tracked`], for a list without keys).
#[derive(Debug, Clone)]
pub(super) struct TrackedList<T> {
    list: Vec<T>,
    dirty: Vec<T>,
}

impl<T> Default for TrackedList<T> {
    fn default() -> Self {
        TrackedList {
            list: Vec::new(),
            dirty: Vec::new(),
        }
    }
}

impl<T> Deref for TrackedList<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.list
    }
}

impl<T: PartialEq + Clone> TrackedList<T> {
    fn touch(dirty: &mut Vec<T>, x: &T) {
        if !dirty.contains(x) {
            dirty.push(x.clone());
        }
    }

    pub(super) fn push(&mut self, x: T) {
        Self::touch(&mut self.dirty, &x);
        self.list.push(x);
    }

    pub(super) fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) {
        let dirty = &mut self.dirty;
        self.list.retain(|x| {
            let k = keep(x);
            if !k {
                Self::touch(dirty, x);
            }
            k
        });
    }

    /// The items changed since the last call, each with whether it is in
    /// the list now (and forget them).
    pub(super) fn take_changes(&mut self) -> Vec<(T, bool)> {
        std::mem::take(&mut self.dirty)
            .into_iter()
            .map(|x| {
                let present = self.list.contains(&x);
                (x, present)
            })
            .collect()
    }

    /// Forget what changed (it is all written).
    pub(super) fn forget_changes(&mut self) {
        self.dirty.clear();
    }
}

impl<'a, T> IntoIterator for &'a TrackedList<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.list.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_changes_are_recorded() {
        let mut l: TrackedList<u32> = TrackedList::default();
        l.push(1);
        l.push(2);
        l.push(3);
        let mut c = l.take_changes();
        c.sort_unstable();
        assert_eq!(c, [(1, true), (2, true), (3, true)]);
        l.retain(|&x| x != 2);
        assert_eq!(l.take_changes(), [(2, false)]);
        assert_eq!(l.take_changes(), []);
        // Added and removed again before a record: written as gone.
        l.push(4);
        l.retain(|&x| x != 4);
        l.retain(|_| true);
        assert_eq!(l.take_changes(), [(4, false)]);
        assert_eq!(&*l, [1, 3]);
    }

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
