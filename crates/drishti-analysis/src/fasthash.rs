//! A fast, non-cryptographic hasher for integer keys (the Fx hash used by
//! rustc), for the analysis' internal maps. `std`'s default SipHash resists
//! hash flooding, which matters for maps keyed by attacker-chosen *strings*;
//! these maps are keyed by register ids, value numbers and block indices
//! that the analysis itself assigns, and SipHash was a measurable share of
//! decompiling a large framework. No dependency: twenty lines.

use std::hash::{BuildHasherDefault, Hasher};

const K: u64 = 0x517c_c1b7_2722_0a95;

#[derive(Default, Clone, Copy)]
pub struct FxHasher {
    h: u64,
}

impl FxHasher {
    #[inline]
    fn add(&mut self, w: u64) {
        self.h = (self.h.rotate_left(5) ^ w).wrapping_mul(K);
    }
}

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rest) = bytes.as_chunks::<8>();
        for c in chunks {
            self.add(u64::from_le_bytes(*c));
        }
        for &b in rest {
            self.add(u64::from(b));
        }
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.add(u64::from(i));
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.add(i);
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.add(i as u64);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.h
    }
}

pub type FastMap<K, V> = std::collections::HashMap<K, V, BuildHasherDefault<FxHasher>>;
pub type FastSet<K> = std::collections::HashSet<K, BuildHasherDefault<FxHasher>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_work() {
        let mut m: FastMap<(u16, usize), u32> = FastMap::default();
        for i in 0..1000u16 {
            m.insert((i, usize::from(i) * 3), u32::from(i));
        }
        assert_eq!(m.len(), 1000);
        assert_eq!(m.get(&(7, 21)), Some(&7));
        let s: FastSet<u32> = (0..10).collect();
        assert!(s.contains(&9) && !s.contains(&10));
    }
}
