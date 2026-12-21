//! Immutable positional postings. Each term stores gaps between absolute
//! token offsets in one segment. Document ends recover local positions.
//! Eligibility and BM25 statistics belong to the reader, never the segment.
use super::{Candidate, Doc, HashMap, HpqlError, Lexical, Value, charge, invalid, offer};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, hash_map::Entry};
use std::sync::Arc;

fn tokens(text: &str, keep: bool) -> impl Iterator<Item = String> + '_ {
    text.split(move |c: char| {
        if keep {
            c.is_whitespace()
        } else {
            !c.is_alphanumeric()
        }
    })
    .filter(|s| !s.is_empty())
    .map(str::to_lowercase)
}

#[derive(Default)]
struct List {
    bytes: Vec<u8>,
    documents: usize,
    last_position: usize,
}

fn encode(dst: &mut Vec<u8>, mut n: usize) {
    while n >= 128 {
        dst.push(u8::try_from(n & 127).expect("seven bits") | 128);
        n >>= 7;
    }
    dst.push(u8::try_from(n).expect("seven bits"));
}

fn decode(bytes: &mut &[u8]) -> usize {
    let mut value = 0;
    let mut shift = 0;
    loop {
        let b = bytes[0];
        *bytes = &bytes[1..];
        value |= usize::from(b & 127) << shift;
        if b < 128 {
            return value;
        }
        shift += 7;
    }
}

#[derive(Default)]
pub(super) struct Segment {
    pub(super) key: String,
    postings: HashMap<String, List>,
    pub(super) revisions: Vec<u64>,
    ends: Vec<usize>,
    pub(super) bytes: usize,
}

impl Segment {
    pub(super) fn new(key: String) -> Self {
        Self {
            key,
            ..Self::default()
        }
    }

    fn start(&self, doc: usize) -> usize {
        if doc == 0 { 0 } else { self.ends[doc - 1] }
    }

    pub(super) fn append(
        &mut self,
        revision: u64,
        text: &str,
        keep: bool,
    ) -> Result<(), HpqlError> {
        hpql_core::budget::temporary(|| charge(text.len().saturating_mul(4), text.len()))?;
        let start = self.ends.last().copied().unwrap_or_default();
        let mut position = start;
        for term in tokens(text, keep) {
            position += 1;
            let list = match self.postings.entry(term) {
                Entry::Vacant(slot) => {
                    charge(256 + slot.key().capacity(), 0)?;
                    slot.insert(List::default())
                }
                Entry::Occupied(slot) => slot.into_mut(),
            };
            if list.last_position <= start {
                list.documents += 1;
            }
            let old = list.bytes.capacity();
            encode(&mut list.bytes, position - list.last_position);
            list.last_position = position;
            if list.bytes.capacity() > old {
                charge(list.bytes.capacity() - old, 0)?;
            }
        }
        charge(32, position - start)?;
        self.revisions.push(revision);
        self.ends.push(position);
        Ok(())
    }

    fn compact(mut self) -> Self {
        self.bytes = 256
            + self.key.capacity()
            + self.ends.capacity() * size_of::<usize>()
            + self.revisions.capacity() * size_of::<u64>()
            + self.postings.capacity() * 2 * size_of::<(String, List)>();
        for (term, list) in &mut self.postings {
            list.bytes.shrink_to_fit();
            self.bytes += term.capacity() + list.bytes.capacity();
        }
        self
    }
}

const EXCLUDED: usize = usize::MAX;

struct Part {
    segment: Arc<Segment>,
    // Segment-local document -> row in this verified snapshot.
    rows: Vec<usize>,
    full: bool,
}

impl Part {
    fn cursor<'a>(&'a self, list: &'a List) -> Cursor<'a> {
        Cursor {
            part: self,
            remaining: &list.bytes,
            position: 0,
            doc: 0,
        }
    }

    fn frequency(
        &self,
        list: &List,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<usize, HpqlError> {
        if self.full {
            return Ok(list.documents);
        }
        charge(0, list.bytes.len())?;
        let mut cursor = self.cursor(list);
        let mut previous = None;
        let mut count = 0;
        while let Some(doc) = cursor.advance() {
            if previous != Some(doc) {
                if count % 128 == 0 {
                    check()?;
                }
                count += 1;
                previous = Some(doc);
            }
        }
        Ok(count)
    }
}

struct Cursor<'a> {
    part: &'a Part,
    remaining: &'a [u8],
    position: usize,
    doc: usize,
}

impl Cursor<'_> {
    fn advance(&mut self) -> Option<usize> {
        let ends = &self.part.segment.ends;
        while !self.remaining.is_empty() {
            self.position += decode(&mut self.remaining);
            if self.position > ends[self.doc] {
                self.doc += 1;
                if self.position > ends[self.doc] {
                    self.doc += ends[self.doc..].partition_point(|&end| end < self.position);
                }
            }
            if self.part.rows[self.doc] != EXCLUDED {
                return Some(self.doc);
            }
        }
        None
    }
}

#[derive(Default)]
pub(super) struct Inverted {
    parts: Vec<Part>,
    total: usize,
    pub(super) documents: usize,
    pub(super) mapping_bytes: usize,
    pub(super) posting_bytes: usize,
}

impl Inverted {
    pub(super) fn segments(&self) -> impl Iterator<Item = &Arc<Segment>> {
        self.parts.iter().map(|p| &p.segment)
    }

    fn add(&mut self, segment: Arc<Segment>, rows: Vec<usize>) {
        let mut full = true;
        for (i, &row) in rows.iter().enumerate() {
            if row == EXCLUDED {
                full = false;
            } else {
                self.documents += 1;
                self.total += segment.ends[i] - segment.start(i);
            }
        }
        self.mapping_bytes += rows.capacity() * size_of::<usize>() + 2 * size_of::<Part>();
        self.posting_bytes += segment.bytes;
        self.parts.push(Part {
            segment,
            rows,
            full,
        });
    }

    /// Intersect immutable postings with already-authorized revisions. A
    /// racing builder may have indexed the same document. Bind it only once.
    pub(super) fn reuse(
        &mut self,
        segments: Vec<Arc<Segment>>,
        revisions: &mut [u64],
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<usize, HpqlError> {
        if segments.is_empty() || revisions.is_empty() {
            return Ok(0);
        }
        let reused = hpql_core::budget::temporary(|| {
            charge(revisions.len() * 48, revisions.len())?;
            let mut wanted: HashMap<_, _> = revisions
                .iter()
                .copied()
                .enumerate()
                .filter_map(|(i, r)| (r != 0).then_some((r, i)))
                .collect();
            let n = wanted.len();
            for segment in segments {
                if wanted.is_empty() {
                    break;
                }
                check()?;
                charge(0, segment.revisions.len())?;
                let mut rows = Vec::new();
                for (i, revision) in segment.revisions.iter().enumerate() {
                    if let Some(row) = wanted.remove(revision) {
                        if rows.is_empty() {
                            charge(
                                segment.revisions.len() * size_of::<usize>()
                                    + 2 * size_of::<Part>(),
                                0,
                            )?;
                            rows.resize(segment.revisions.len(), EXCLUDED);
                        }
                        rows[i] = row;
                        revisions[row] = 0;
                    }
                }
                if !rows.is_empty() {
                    self.add(segment, rows);
                }
            }
            Ok(n - wanted.len())
        })?;
        charge(self.mapping_bytes, 0)?;
        Ok(reused)
    }

    /// Bound temporary hash table and posting-list growth to one segment.
    /// The compact allocations still count against statement memory.
    pub(super) fn extend(
        &mut self,
        build: impl FnOnce() -> Result<(Segment, Vec<usize>), HpqlError>,
    ) -> Result<(), HpqlError> {
        let (segment, rows) = hpql_core::budget::temporary(|| {
            let (segment, rows) = build()?;
            Ok((segment.compact(), rows))
        })?;
        charge(
            segment.bytes + rows.capacity() * size_of::<usize>() + 2 * size_of::<Part>(),
            0,
        )?;
        self.add(Arc::new(segment), rows);
        Ok(())
    }

    pub(super) fn build(
        docs: &[Doc],
        spec: &Lexical,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Self, HpqlError> {
        let mut index = Self::default();
        index.extend(|| {
            let mut segment = Segment::default();
            for (i, doc) in docs.iter().enumerate() {
                if i.is_multiple_of(128) {
                    check()?;
                }
                let text = match doc.row.get(&spec.column) {
                    Some(Value::Str(t)) => t.as_str(),
                    None | Some(Value::Null) => "",
                    _ => return Err(invalid("lexical column must be text")),
                };
                segment.append(0, text, spec.keep_punctuation)?;
            }
            Ok((segment, (0..docs.len()).collect()))
        })?;
        Ok(index)
    }

    /// Compute one IDF per query term over all eligible documents, including
    /// empty documents in N. Never merge independently normalized BM25 lists.
    #[allow(clippy::cast_precision_loss)]
    fn query_terms(
        &self,
        text: &str,
        spec: &Lexical,
        n: f64,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Vec<(String, f64)>, HpqlError> {
        let mut terms = Vec::new();
        charge(0, text.len())?;
        for term in tokens(text, spec.keep_punctuation) {
            let mut frequency = 0;
            charge(0, self.parts.len())?;
            for part in &self.parts {
                if let Some(list) = part.segment.postings.get(&term) {
                    frequency += part.frequency(list, check)?;
                }
            }
            if frequency == 0 {
                if spec.phrase {
                    return Ok(Vec::new());
                }
                continue;
            }
            charge(256 + term.capacity(), 0)?;
            terms.push((term, ((n + 1.0) / (frequency as f64 + 0.5)).ln()));
        }
        Ok(terms)
    }

    #[allow(clippy::cast_precision_loss)]
    pub(super) fn rank(
        &self,
        text: &str,
        spec: &Lexical,
        docs: &[Doc],
        depth: usize,
        check: &impl Fn() -> Result<(), HpqlError>,
    ) -> Result<Vec<Candidate>, HpqlError> {
        let n = docs.len() as f64;
        let terms = self.query_terms(text, spec, n, check)?;
        if terms.is_empty() {
            return Ok(Vec::new());
        }
        let mut best = Vec::new();
        let mut starts = Vec::new();
        for part in &self.parts {
            check()?;
            let mut heap = BinaryHeap::new();
            let mut cursors = Vec::new();
            for (term, idf) in &terms {
                let Some(list) = part.segment.postings.get(term) else {
                    continue;
                };
                charge(0, list.documents.saturating_add(list.bytes.len()))?;
                let mut cursor = part.cursor(list);
                if let Some(doc) = cursor.advance() {
                    heap.push(Reverse((doc, cursors.len())));
                    cursors.push((cursor, *idf));
                }
            }
            if spec.phrase && cursors.len() != terms.len() {
                continue;
            }
            let mut visited = 0usize;
            while let Some(&Reverse((doc, _))) = heap.peek() {
                if visited.is_multiple_of(128) {
                    check()?;
                }
                visited += 1;
                let start = part.segment.start(doc);
                let norm = (part.segment.ends[doc] - start) as f64 * n / self.total as f64;
                let mut score = 0.0;
                let mut seen = 0;
                starts.clear();
                while heap.peek().is_some_and(|Reverse((id, _))| *id == doc) {
                    let Reverse((_, term)) = heap.pop().expect("peeked entry");
                    let (cursor, idf) = &mut cursors[term];
                    let mut tf = 0;
                    let mut matched = 0;
                    let mut next_start = 0;
                    loop {
                        tf += 1;
                        let pos = cursor.position - start;
                        if spec.phrase {
                            if term == 0 {
                                if starts.len() == starts.capacity() {
                                    charge(starts.capacity().max(4) * size_of::<usize>(), 0)?;
                                }
                                starts.push(pos);
                            } else if pos > term {
                                let target = pos - term;
                                while starts.get(next_start).is_some_and(|&p| p < target) {
                                    next_start += 1;
                                }
                                if starts.get(next_start) == Some(&target) {
                                    starts[matched] = target;
                                    matched += 1;
                                    next_start += 1;
                                }
                            }
                        }
                        match cursor.advance() {
                            Some(d) if d == doc => continue,
                            Some(d) => heap.push(Reverse((d, term))),
                            None => (),
                        }
                        break;
                    }
                    if term > 0 {
                        starts.truncate(matched);
                    }
                    seen += 1;
                    let freq = f64::from(tf);
                    score += *idf * freq * 2.2 / (freq + 1.2 * (0.25 + 0.75 * norm));
                }
                if spec.phrase && (starts.is_empty() || seen != cursors.len()) {
                    continue;
                }
                let mut item = Candidate::new(part.rows[doc], None);
                item.score = Some(score);
                offer(&mut best, item, docs, depth, depth);
            }
        }
        Ok(best)
    }
}
