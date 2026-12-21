//! Reverse dependencies for one set of hybrid search rules. Include missing
//! and rejected parents: creating one can change eligibility and BM25 ranks.
use super::{HpqlError, SlotMask, VectorSnapshot};
use hpql_storage::Transaction;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;

const END: usize = usize::MAX;
const MAX_BYTES: usize = 8 << 20;
const MAX_PROBES: usize = 1 << 17;

struct Link {
    fingerprint: u64,
    next: usize,
}

/// One link per (slot, dependency) in projection order. Each bucket chains
/// its links by index. Only the reader builds the directory; writers follow
/// the chains for their staged primary keys without scanning vector blocks.
pub(super) struct Parents {
    hash: RandomState,
    revisions: Vec<u64>,
    heads: Vec<usize>,
    links: Vec<Link>,
    pub(super) bytes: usize,
}

impl Parents {
    #[allow(clippy::cast_possible_truncation)]
    fn bucket(&self, fingerprint: u64) -> usize {
        fingerprint as usize & (self.heads.len() - 1)
    }

    /// Build outside the cache lock. The caller only supplies an old index
    /// for the same database, schema, vector column and ordered dependencies.
    pub(super) fn build(
        previous: Option<&Arc<Self>>,
        idx: &VectorSnapshot,
        columns: &[usize],
        allowance: usize,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Option<Arc<Self>>, HpqlError> {
        if let Some(old) = previous.filter(|p| {
            idx.projection_blocks()
                .map(|(rev, _)| rev)
                .eq(p.revisions.iter().copied())
        }) {
            return Ok(Some(Arc::clone(old)));
        }
        let count = idx.projection_blocks().len();
        let links = idx.len().saturating_mul(columns.len());
        let limit = allowance.min(MAX_BYTES);
        if links > limit / size_of::<Link>() {
            return Ok(None);
        }
        let buckets = links.div_ceil(4).next_power_of_two();
        let bytes = size_of::<Self>()
            + 16
            + count * size_of::<u64>()
            + links * size_of::<Link>()
            + buckets * size_of::<usize>();
        if bytes > limit {
            return Ok(None);
        }
        let unchanged = |i: usize, rev| previous.filter(|p| p.revisions.get(i) == Some(&rev));
        let changed: usize = idx
            .projection_blocks()
            .enumerate()
            .filter(|(i, (rev, _))| unchanged(*i, *rev).is_none())
            .map(|(_, (_, range))| range.len() * columns.len())
            .sum();
        let work = count + links + changed;
        if !hpql_core::budget::try_charge_cache(bytes, work) {
            return Ok(None);
        }
        let mut index = Self {
            hash: previous.map(|p| p.hash.clone()).unwrap_or_default(),
            revisions: Vec::with_capacity(count),
            heads: vec![END; buckets],
            links: Vec::with_capacity(links),
            bytes,
        };
        for (i, (revision, slots)) in idx.projection_blocks().enumerate() {
            check()?;
            index.revisions.push(revision);
            let reuse = unchanged(i, revision);
            for slot in slots {
                for (source, &column) in columns.iter().enumerate() {
                    let pos = index.links.len();
                    let fingerprint = if let Some(old) = reuse {
                        old.links[pos].fingerprint
                    } else {
                        let Some(value) = idx.field(slot, column) else {
                            return Ok(None);
                        };
                        let key = crate::eval::encode_key_value(value);
                        index.hash.hash_one((source, key.as_slice()))
                    };
                    let bucket = index.bucket(fingerprint);
                    let next = std::mem::replace(&mut index.heads[bucket], pos);
                    index.links.push(Link { fingerprint, next });
                }
            }
        }
        Ok(Some(Arc::new(index)))
    }

    /// A collision can only invalidate extra slots. Bound work under the
    /// publication mutex and discard the whole proof on a large change.
    pub(super) fn invalidate(
        &self,
        tx: &Transaction,
        sources: &[String],
        mask: &mut SlotMask,
    ) -> Option<bool> {
        let mut probes = MAX_PROBES;
        let mut affected = false;
        for (source, table) in sources.iter().enumerate() {
            for key in tx.modified_keys(table) {
                probes = probes.checked_sub(1 + key.len() / 64)?;
                let target = self.hash.hash_one((source, key));
                let mut pos = self.heads[self.bucket(target)];
                while pos != END {
                    probes = probes.checked_sub(1)?;
                    let link = &self.links[pos];
                    if link.fingerprint == target {
                        mask.remove(pos / sources.len());
                        affected = true;
                    }
                    pos = link.next;
                }
            }
        }
        Some(affected)
    }
}
