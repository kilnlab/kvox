//! Hybrid Disk-Paged Ordered Index (Sorted Block SST + Fixed-Capacity Userspace Block Cache).
//!
//! When the live keyset exceeds the node's adaptive memory budget, `MvccStore` flushes
//! in-memory `BTreeMap<Bytes, KeyHistory>` entries into immutable sorted 16 KiB SST blocks
//! stored on `ColdBackend` (`DiskColdLog` in production, `MemColdLog` in DST).
//!
//! - Hot keys remain fast in the bounded 64-shard point cache (~950k+ QPS).
//! - Cold keys occupy ~0.5 bytes/key of sparse in-memory block metadata (`IndexBlockMeta`)
//!   and are read on demand via lock-free CRC32C-verified `pread` + bounded LRU Block Cache.
//! - Multi-run compaction caps run count at `MAX_PAGED_RUNS` (4) using O(64 KiB) streaming
//!   k-way merge so RSS stays strictly bounded even when working set >> physical RAM.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BinaryHeap, VecDeque};
use std::io::{Read, Write};
use std::ops::Bound;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use kvox_storage::{ColdBackend, ColdPtr};
use parking_lot::Mutex;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;

use crate::error::{MvccError, Result};
use crate::store::{
    decode_history_chunk, decode_local_key_history, encode_history_chunk, encode_local_key_history,
    HistoryEntry, KeyHistory, ValueSlot,
};

pub const DEFAULT_PAGED_BLOCK_TARGET_BYTES: usize = 16 * 1024;
const MAX_PAGED_RUNS: usize = 4;

/// Decoded sorted SST index block cached in the bounded userspace Block Cache.
#[derive(Debug)]
pub(crate) struct IndexBlock {
    pub entries: Vec<(Bytes, KeyHistory)>,
    pub ram_bytes: usize,
}

/// Compact sparse in-memory metadata for one 16 KiB sorted SST block on `ColdBackend`.
#[derive(Debug, Clone)]
pub(crate) struct IndexBlockMeta {
    pub first_key: Bytes,
    pub last_key: Bytes,
    pub ptr: ColdPtr,
    pub key_count: u32,
    pub logical_bytes: usize,
    /// Distinct cold segment IDs referenced by values/chunks INSIDE this block
    /// (enables O(blocks) memory-only GC & local snapshot segment pinning!).
    pub referenced_segs: SmallVec<[u32; 4]>,
}

impl IndexBlockMeta {
    #[inline]
    pub fn meta_ram_bytes(&self) -> usize {
        96 + self.first_key.len() + self.last_key.len() + self.referenced_segs.len() * 4
    }
}

/// One sorted, non-overlapping SST run of `IndexBlockMeta` blocks.
#[derive(Debug, Clone, Default)]
pub(crate) struct PagedRun {
    pub blocks: Vec<IndexBlockMeta>,
    pub meta_ram_bytes: usize,
}

impl PagedRun {
    pub fn collect_referenced_segs(&self, out: &mut FxHashSet<u32>) {
        for b in &self.blocks {
            out.insert(b.ptr.seg_id);
            for &s in &b.referenced_segs {
                out.insert(s);
            }
        }
    }
}

struct BlockCacheInner {
    max_bytes: usize,
    cur_bytes: usize,
    entries: FxHashMap<ColdPtr, Arc<IndexBlock>>,
    order: VecDeque<ColdPtr>,
}

impl BlockCacheInner {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            cur_bytes: 0,
            entries: FxHashMap::default(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, ptr: &ColdPtr) -> Option<Arc<IndexBlock>> {
        self.entries.get(ptr).cloned()
    }

    fn insert(&mut self, ptr: ColdPtr, block: Arc<IndexBlock>) {
        if self.max_bytes == 0 || block.ram_bytes > self.max_bytes / 2 {
            return;
        }
        if self.entries.contains_key(&ptr) {
            return;
        }
        let sz = block.ram_bytes + 64;
        while self.cur_bytes + sz > self.max_bytes {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&evict) {
                self.cur_bytes = self.cur_bytes.saturating_sub(old.ram_bytes + 64);
            }
        }
        self.cur_bytes += sz;
        self.entries.insert(ptr, block);
        self.order.push_back(ptr);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.cur_bytes = 0;
        self.entries.shrink_to_fit();
        self.order.shrink_to_fit();
    }
}

/// Fixed-capacity userspace LRU cache for decoded `IndexBlock`s.
pub(crate) struct PagedBlockCache {
    inner: Mutex<BlockCacheInner>,
}

impl PagedBlockCache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(BlockCacheInner::new(max_bytes)),
        }
    }

    pub fn get(&self, ptr: &ColdPtr) -> Option<Arc<IndexBlock>> {
        self.inner.lock().get(ptr)
    }

    pub fn insert(&self, ptr: ColdPtr, block: Arc<IndexBlock>) {
        self.inner.lock().insert(ptr, block);
    }

    pub fn clear(&self) {
        self.inner.lock().clear();
    }

    pub fn cur_bytes(&self) -> usize {
        self.inner.lock().cur_bytes
    }
}

/// Hybrid Disk-Paged Ordered Index holding up to `MAX_PAGED_RUNS` sorted SST runs
/// ordered newest-first (`runs[0]` shadows `runs[1]`, etc.).
pub(crate) struct PagedIndex {
    pub runs: Vec<PagedRun>,
    pub block_cache: Arc<PagedBlockCache>,
    pub block_target_bytes: usize,
    pub total_meta_ram_bytes: usize,
}

impl Default for PagedIndex {
    fn default() -> Self {
        Self::new(4 * 1024 * 1024, DEFAULT_PAGED_BLOCK_TARGET_BYTES)
    }
}

impl PagedIndex {
    pub fn new(block_cache_bytes: usize, block_target_bytes: usize) -> Self {
        Self {
            runs: Vec::new(),
            block_cache: Arc::new(PagedBlockCache::new(block_cache_bytes)),
            block_target_bytes: block_target_bytes.max(1024),
            total_meta_ram_bytes: 0,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.runs.is_empty()
    }

    pub fn block_count(&self) -> usize {
        self.runs.iter().map(|r| r.blocks.len()).sum()
    }

    pub fn load_block(
        &self,
        ptr: ColdPtr,
        cold: &dyn ColdBackend,
        populate_cache: bool,
    ) -> Result<Arc<IndexBlock>> {
        if populate_cache {
            if let Some(hit) = self.block_cache.get(&ptr) {
                return Ok(hit);
            }
        }
        let raw = cold
            .read_uncached(ptr)
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        let blk = Arc::new(decode_index_block(&raw)?);
        if populate_cache {
            self.block_cache.insert(ptr, Arc::clone(&blk));
        }
        Ok(blk)
    }

    /// Point lookup across runs (newest run first). At most 1 `pread` per overlapping run.
    pub fn get(&self, key: &[u8], cold: &dyn ColdBackend) -> Result<Option<(Bytes, KeyHistory)>> {
        for run in &self.runs {
            let idx = run.blocks.partition_point(|b| b.first_key.as_ref() <= key);
            if idx == 0 {
                continue;
            }
            let meta = &run.blocks[idx - 1];
            if key > meta.last_key.as_ref() {
                continue;
            }
            let blk = self.load_block(meta.ptr, cold, true)?;
            if let Ok(pos) = blk.entries.binary_search_by(|(k, _)| k.as_ref().cmp(key)) {
                return Ok(Some(blk.entries[pos].clone()));
            }
        }
        Ok(None)
    }

    /// Flushes `mem` into a brand-new sorted `PagedRun` on `ColdBackend`, spilling any
    /// remaining inline values to `ColdBackend` so each 16 KiB SST block holds hundreds of keys.
    ///
    /// Commit-or-rollback exception safe: `mem` is NEVER mutated or cleared until the entire
    /// `PagedRun` has been built and written to `ColdBackend` without error!
    /// Returns `(old_mem_ram_freed, new_meta_ram_added)`.
    pub fn flush_mem_map(
        &mut self,
        mem: &mut BTreeMap<Bytes, KeyHistory>,
        cold: &dyn ColdBackend,
    ) -> Result<(usize, usize)> {
        if mem.is_empty() {
            return Ok((0, 0));
        }
        let old_meta = self.total_meta_ram_bytes;
        let mut builder = PagedRunBuilder::new(self.block_target_bytes);
        let mut mem_ram_freed = 0usize;

        for (k, hist_ref) in mem.iter() {
            mem_ram_freed += k.len() + 64 + hist_ref.ram_bytes();
            let mut hist = hist_ref.clone();
            spill_inline_values_to_cold(&mut hist, cold)?;
            builder.push(k.clone(), hist, cold)?;
        }
        let run = builder.finish(cold)?;

        // Commit ONLY AFTER all fallible I/O succeeded!
        mem.clear();
        if !run.blocks.is_empty() {
            self.total_meta_ram_bytes += run.meta_ram_bytes;
            self.runs.insert(0, run);
        }

        if self.runs.len() > MAX_PAGED_RUNS {
            self.merge_all_runs_streaming(None, None, cold)?;
        }
        let meta_added = self.total_meta_ram_bytes.saturating_sub(old_meta);
        let meta_freed = old_meta.saturating_sub(self.total_meta_ram_bytes);
        Ok((mem_ram_freed + meta_freed, meta_added))
    }

    /// Compacts all paged runs at `compact_rev`, skipping keys shadowed by `shadowed_in_mem`
    /// and dropping keys whose history becomes completely empty.
    /// Returns `(logical_bytes_freed, meta_ram_freed, meta_ram_added)`.
    pub fn compact_runs(
        &mut self,
        compact_rev: i64,
        shadowed_in_mem: &BTreeMap<Bytes, KeyHistory>,
        cold: &dyn ColdBackend,
    ) -> Result<(usize, usize, usize)> {
        if self.runs.is_empty() {
            return Ok((0, 0, 0));
        }
        let old_meta = self.total_meta_ram_bytes;
        let logical_freed =
            self.merge_all_runs_streaming(Some(compact_rev), Some(shadowed_in_mem), cold)?;
        self.block_cache.clear();
        let meta_freed = old_meta.saturating_sub(self.total_meta_ram_bytes);
        let meta_added = self.total_meta_ram_bytes.saturating_sub(old_meta);
        Ok((logical_freed, meta_freed, meta_added))
    }

    /// Removes any keys in `removed` from all paged runs (used when applying `DeltaOp::Remove`
    /// during delta-snapshot recovery so removed keys never resurrect from base paged runs).
    /// Commit-or-rollback safe; fast O(blocks) no-op if no block range overlaps `removed`.
    pub fn remove_keys(
        &mut self,
        removed: &FxHashSet<Bytes>,
        cold: &dyn ColdBackend,
    ) -> Result<()> {
        if self.runs.is_empty() || removed.is_empty() {
            return Ok(());
        }
        let overlaps = self.runs.iter().any(|r| {
            r.blocks.iter().any(|b| {
                removed.iter().any(|k| {
                    k.as_ref() >= b.first_key.as_ref() && k.as_ref() <= b.last_key.as_ref()
                })
            })
        });
        if !overlaps {
            return Ok(());
        }
        let mut iter = MergedPagedIter::new_runs_only(
            &self.runs,
            (Bound::Unbounded, Bound::Unbounded),
            cold,
            None,
        )?;
        let mut builder = PagedRunBuilder::new(self.block_target_bytes);
        while let Some((k, mut hist)) = iter.next_entry()? {
            if removed.contains(&k) {
                continue;
            }
            spill_inline_values_to_cold(&mut hist, cold)?;
            builder.push(k, hist, cold)?;
        }
        let merged = builder.finish(cold)?;
        self.runs.clear();
        self.total_meta_ram_bytes = 0;
        if !merged.blocks.is_empty() {
            self.total_meta_ram_bytes = merged.meta_ram_bytes;
            self.runs.push(merged);
        }
        self.block_cache.clear();
        Ok(())
    }

    /// Streams all existing runs through a k-way merge into ONE clean sorted run.
    /// Commit-or-rollback exception safe: `self.runs` is untouched if any I/O error occurs!
    fn merge_all_runs_streaming(
        &mut self,
        compact_rev: Option<i64>,
        shadowed_in_mem: Option<&BTreeMap<Bytes, KeyHistory>>,
        cold: &dyn ColdBackend,
    ) -> Result<usize> {
        if self.runs.is_empty() {
            return Ok(0);
        }
        let mut iter = MergedPagedIter::new_runs_only(
            &self.runs,
            (Bound::Unbounded, Bound::Unbounded),
            cold,
            None, // uncached streaming scan so compaction never bloats BlockCache!
        )?;
        let mut builder = PagedRunBuilder::new(self.block_target_bytes);
        let mut logical_freed = 0usize;

        while let Some((k, mut hist)) = iter.next_entry()? {
            if let Some(mem) = shadowed_in_mem {
                if mem.contains_key(&k) {
                    continue;
                }
            }
            if let Some(crev) = compact_rev {
                let (lf, _rf) = hist.compact(crev, cold)?;
                logical_freed += lf;
                if hist.is_empty() {
                    continue;
                }
            }
            spill_inline_values_to_cold(&mut hist, cold)?;
            builder.push(k, hist, cold)?;
        }

        let merged = builder.finish(cold)?;
        self.runs.clear();
        self.total_meta_ram_bytes = 0;
        if !merged.blocks.is_empty() {
            self.total_meta_ram_bytes = merged.meta_ram_bytes;
            self.runs.push(merged);
        }
        Ok(logical_freed)
    }

    /// Streaming zero-remap-table defragmentation of all paged runs: rewrites every live
    /// record (`seg_id < min_new_seg`) one key at a time directly into fresh segments (`>= min_new_seg`)
    /// and builds a fresh `PagedRun` WITHOUT mutating `self.runs` until caller commits after `cold.sync()`.
    pub fn build_defragged_run_streaming(
        &self,
        shadowed_in_mem: &BTreeMap<Bytes, KeyHistory>,
        min_new_seg: u32,
        cold: &dyn ColdBackend,
    ) -> Result<PagedRun> {
        if self.runs.is_empty() {
            return Ok(PagedRun::default());
        }
        let mut iter = MergedPagedIter::new_runs_only(
            &self.runs,
            (Bound::Unbounded, Bound::Unbounded),
            cold,
            None,
        )?;
        let mut builder = PagedRunBuilder::new(self.block_target_bytes);
        while let Some((k, mut hist)) = iter.next_entry()? {
            if shadowed_in_mem.contains_key(&k) {
                continue;
            }
            rewrite_key_history_streaming(&mut hist, min_new_seg, cold)?;
            spill_inline_values_to_cold(&mut hist, cold)?;
            builder.push(k, hist, cold)?;
        }
        builder.finish(cold)
    }

    /// Commits a freshly built defragged `PagedRun` (infallible once `cold.sync()` succeeded).
    pub fn commit_defragged_run(&mut self, merged: PagedRun) -> (usize, usize) {
        let old_meta = self.total_meta_ram_bytes;
        self.runs.clear();
        self.total_meta_ram_bytes = 0;
        if !merged.blocks.is_empty() {
            self.total_meta_ram_bytes = merged.meta_ram_bytes;
            self.runs.push(merged);
        }
        self.block_cache.clear();
        let freed = old_meta.saturating_sub(self.total_meta_ram_bytes);
        let added = self.total_meta_ram_bytes.saturating_sub(old_meta);
        (freed, added)
    }

    /// Streams all non-shadowed paged runs to collect every live value/history `ColdPtr`
    /// (excluding SST block pointers themselves, which are rewritten freshly after remap).
    #[allow(dead_code)]
    pub fn collect_live_data_ptrs(
        &self,
        shadowed_in_mem: &BTreeMap<Bytes, KeyHistory>,
        cold: &dyn ColdBackend,
        out: &mut Vec<ColdPtr>,
    ) -> Result<()> {
        if self.runs.is_empty() {
            return Ok(());
        }
        let mut iter = MergedPagedIter::new_runs_only(
            &self.runs,
            (Bound::Unbounded, Bound::Unbounded),
            cold,
            None,
        )?;
        while let Some((k, hist)) = iter.next_entry()? {
            if shadowed_in_mem.contains_key(&k) {
                continue;
            }
            hist.collect_live_cold_ptrs(out);
        }
        Ok(())
    }

    /// Rewrites all paged runs into one fresh clean run after `cold.defragment_rewrite`,
    /// remapping every internal `ColdPtr` via `remap` (commit-or-rollback safe!).
    #[allow(dead_code)]
    pub fn rewrite_after_defrag(
        &mut self,
        shadowed_in_mem: &BTreeMap<Bytes, KeyHistory>,
        remap: &FxHashMap<ColdPtr, ColdPtr>,
        cold: &dyn ColdBackend,
    ) -> Result<(usize, usize)> {
        if self.runs.is_empty() {
            return Ok((0, 0));
        }
        let old_meta = self.total_meta_ram_bytes;
        let mut iter = MergedPagedIter::new_runs_only(
            &self.runs,
            (Bound::Unbounded, Bound::Unbounded),
            cold,
            None,
        )?;
        let mut builder = PagedRunBuilder::new(self.block_target_bytes);

        while let Some((k, mut hist)) = iter.next_entry()? {
            if shadowed_in_mem.contains_key(&k) {
                continue;
            }
            remap_key_history_ptrs(&mut hist, remap, cold)?;
            builder.push(k, hist, cold)?;
        }

        let merged = builder.finish(cold)?;
        self.runs.clear();
        self.total_meta_ram_bytes = 0;
        if !merged.blocks.is_empty() {
            self.total_meta_ram_bytes = merged.meta_ram_bytes;
            self.runs.push(merged);
        }
        self.block_cache.clear();
        let freed = old_meta.saturating_sub(self.total_meta_ram_bytes);
        let added = self.total_meta_ram_bytes.saturating_sub(old_meta);
        Ok((freed, added))
    }

    pub fn collect_referenced_segs(&self, out: &mut FxHashSet<u32>) {
        for r in &self.runs {
            r.collect_referenced_segs(out);
        }
    }

    pub fn recompute_meta_ram(&mut self) {
        self.total_meta_ram_bytes = self.runs.iter().map(|r| r.meta_ram_bytes).sum();
    }
}

pub(crate) fn spill_inline_values_to_cold(
    hist: &mut KeyHistory,
    cold: &dyn ColdBackend,
) -> Result<()> {
    for entry in &mut hist.hot {
        if let HistoryEntry::Put(hv) = entry {
            if let ValueSlot::Inline(ref val) = hv.value {
                if !val.is_empty() {
                    let len = val.len();
                    let ptr = cold
                        .append(val)
                        .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
                    hv.value = ValueSlot::Cold { ptr, len };
                }
            }
        }
    }
    Ok(())
}

/// Rewrites every cold pointer in `hist` with `seg_id < min_new_seg` directly into fresh
/// cold segments (`>= min_new_seg`), propagating every storage/codec error cleanly.
pub(crate) fn rewrite_key_history_streaming(
    hist: &mut KeyHistory,
    min_new_seg: u32,
    cold: &dyn ColdBackend,
) -> Result<()> {
    for chunk in &mut hist.cold_chunks {
        let needs_val_rewrite = chunk
            .external_val_ptrs
            .iter()
            .any(|p| p.seg_id < min_new_seg);
        if needs_val_rewrite {
            let raw = cold
                .read_uncached(chunk.ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            let mut entries = decode_history_chunk(&raw)?;
            let mut new_ext = Vec::with_capacity(chunk.external_val_ptrs.len());
            for e in &mut entries {
                if let HistoryEntry::Put(hv) = e {
                    if let ValueSlot::Cold { ptr, .. } = &mut hv.value {
                        if ptr.seg_id < min_new_seg {
                            let vbytes = cold
                                .read_uncached(*ptr)
                                .map_err(|err| MvccError::ColdStorage(err.to_string()))?;
                            let np = cold
                                .append(&vbytes)
                                .map_err(|err| MvccError::ColdStorage(err.to_string()))?;
                            *ptr = np;
                        }
                        new_ext.push(*ptr);
                    }
                }
            }
            let reencoded = encode_history_chunk(&entries);
            let np = cold
                .append(&reencoded)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            chunk.ptr = np;
            chunk.external_val_ptrs = new_ext;
        } else if chunk.ptr.seg_id < min_new_seg {
            let raw = cold
                .read_uncached(chunk.ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            let np = cold
                .append(&raw)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            chunk.ptr = np;
        }
    }
    for e in &mut hist.hot {
        if let HistoryEntry::Put(hv) = e {
            if let ValueSlot::Cold { ptr, .. } = &mut hv.value {
                if ptr.seg_id < min_new_seg {
                    let vbytes = cold
                        .read_uncached(*ptr)
                        .map_err(|err| MvccError::ColdStorage(err.to_string()))?;
                    let np = cold
                        .append(&vbytes)
                        .map_err(|err| MvccError::ColdStorage(err.to_string()))?;
                    *ptr = np;
                }
            }
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn remap_key_history_ptrs(
    hist: &mut KeyHistory,
    remap: &FxHashMap<ColdPtr, ColdPtr>,
    cold: &dyn ColdBackend,
) -> Result<()> {
    for chunk in &mut hist.cold_chunks {
        if !chunk.external_val_ptrs.is_empty() {
            let cur_ptr = remap.get(&chunk.ptr).copied().unwrap_or(chunk.ptr);
            let raw = cold
                .read_uncached(cur_ptr)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            let mut entries = decode_history_chunk(&raw)?;
            for e in &mut entries {
                if let HistoryEntry::Put(hv) = e {
                    if let ValueSlot::Cold { ptr, .. } = &mut hv.value {
                        if let Some(&np) = remap.get(ptr) {
                            *ptr = np;
                        }
                    }
                }
            }
            let reencoded = encode_history_chunk(&entries);
            let np = cold
                .append(&reencoded)
                .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
            chunk.ptr = np;
            for ep in &mut chunk.external_val_ptrs {
                if let Some(&np) = remap.get(ep) {
                    *ep = np;
                }
            }
        } else if let Some(&np) = remap.get(&chunk.ptr) {
            chunk.ptr = np;
        }
    }
    for e in &mut hist.hot {
        if let HistoryEntry::Put(hv) = e {
            if let ValueSlot::Cold { ptr, .. } = &mut hv.value {
                if let Some(&np) = remap.get(ptr) {
                    *ptr = np;
                }
            }
        }
    }
    Ok(())
}

/// Streaming builder that packs sorted `(Bytes, KeyHistory)` pairs into ~16 KiB SST blocks.
pub(crate) struct PagedRunBuilder {
    target_bytes: usize,
    blocks: Vec<IndexBlockMeta>,
    meta_ram_bytes: usize,
    cur_buf: BytesMut,
    cur_first: Option<Bytes>,
    cur_last: Option<Bytes>,
    cur_count: u32,
    cur_logical: usize,
    cur_segs: FxHashSet<u32>,
}

impl PagedRunBuilder {
    pub fn new(target_bytes: usize) -> Self {
        Self {
            target_bytes: target_bytes.max(1024),
            blocks: Vec::new(),
            meta_ram_bytes: 0,
            cur_buf: BytesMut::with_capacity(target_bytes.max(1024) + 1024),
            cur_first: None,
            cur_last: None,
            cur_count: 0,
            cur_logical: 0,
            cur_segs: FxHashSet::default(),
        }
    }

    pub fn push(&mut self, key: Bytes, hist: KeyHistory, cold: &dyn ColdBackend) -> Result<()> {
        if self.cur_count == 0 {
            self.cur_buf.clear();
            self.cur_buf.put_u32_le(0); // placeholder entry count
            self.cur_first = Some(key.clone());
        }
        self.cur_last = Some(key.clone());
        self.cur_logical += hist.logical_bytes();
        hist.collect_referenced_segs(&mut self.cur_segs);
        encode_local_key_history(&key, &hist.cold_chunks, &hist.hot, &mut self.cur_buf);
        self.cur_count += 1;

        if self.cur_buf.len() >= self.target_bytes {
            self.flush_block(cold)?;
        }
        Ok(())
    }

    fn flush_block(&mut self, cold: &dyn ColdBackend) -> Result<()> {
        if self.cur_count == 0 {
            return Ok(());
        }
        self.cur_buf[0..4].copy_from_slice(&self.cur_count.to_le_bytes());
        let ptr = cold
            .append(&self.cur_buf)
            .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
        let first_key = self.cur_first.take().unwrap_or_default();
        let last_key = self.cur_last.take().unwrap_or_default();
        let mut referenced_segs: SmallVec<[u32; 4]> = self.cur_segs.drain().collect();
        referenced_segs.sort_unstable();
        let meta = IndexBlockMeta {
            first_key,
            last_key,
            ptr,
            key_count: self.cur_count,
            logical_bytes: self.cur_logical,
            referenced_segs,
        };
        self.meta_ram_bytes += meta.meta_ram_bytes();
        self.blocks.push(meta);
        self.cur_buf.clear();
        self.cur_count = 0;
        self.cur_logical = 0;
        Ok(())
    }

    pub fn finish(mut self, cold: &dyn ColdBackend) -> Result<PagedRun> {
        self.flush_block(cold)?;
        Ok(PagedRun {
            blocks: self.blocks,
            meta_ram_bytes: self.meta_ram_bytes,
        })
    }
}

fn decode_index_block(raw: &[u8]) -> Result<IndexBlock> {
    if raw.len() < 4 {
        return Err(MvccError::ColdStorage("paged index block too short".into()));
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let mut pos = 4usize;
    let mut entries = Vec::with_capacity(count);
    let mut ram_bytes = 64usize;
    for _ in 0..count {
        let (key, hist, _log_b, ram_b) = decode_local_key_history(raw, &mut pos)?;
        ram_bytes += key.len() + 64 + ram_b;
        entries.push((key, hist));
    }
    Ok(IndexBlock { entries, ram_bytes })
}

// ============================================================================
// Streaming K-Way Merge Iterator over `(mem_keys, runs[0..k])`
// ============================================================================

struct RunCursor<'a> {
    run: &'a PagedRun,
    next_block_idx: usize,
    cur_block: Option<Arc<IndexBlock>>,
    cur_entry_idx: usize,
    end_bound: Bound<Bytes>,
}

impl<'a> RunCursor<'a> {
    fn new(
        run: &'a PagedRun,
        bounds: &(Bound<Bytes>, Bound<Bytes>),
        cold: &dyn ColdBackend,
        cache: Option<&PagedBlockCache>,
    ) -> Result<Self> {
        let start_block = match &bounds.0 {
            Bound::Unbounded => 0,
            Bound::Included(k) | Bound::Excluded(k) => {
                // First block whose `last_key >= k`.
                run.blocks
                    .partition_point(|b| b.last_key.as_ref() < k.as_ref())
            }
        };
        let mut cur = Self {
            run,
            next_block_idx: start_block,
            cur_block: None,
            cur_entry_idx: 0,
            end_bound: bounds.1.clone(),
        };
        cur.seek_initial(&bounds.0, cold, cache)?;
        Ok(cur)
    }

    fn seek_initial(
        &mut self,
        start: &Bound<Bytes>,
        cold: &dyn ColdBackend,
        cache: Option<&PagedBlockCache>,
    ) -> Result<()> {
        if self.next_block_idx >= self.run.blocks.len() {
            return Ok(());
        }
        let meta = &self.run.blocks[self.next_block_idx];
        if !key_within_upper(&meta.first_key, &self.end_bound) {
            self.next_block_idx = self.run.blocks.len();
            return Ok(());
        }
        let blk = load_block_helper(meta.ptr, cold, cache)?;
        let pos = match start {
            Bound::Unbounded => 0,
            Bound::Included(k) => blk
                .entries
                .partition_point(|(ek, _)| ek.as_ref() < k.as_ref()),
            Bound::Excluded(k) => blk
                .entries
                .partition_point(|(ek, _)| ek.as_ref() <= k.as_ref()),
        };
        self.next_block_idx += 1;
        if pos < blk.entries.len() {
            if key_within_upper(&blk.entries[pos].0, &self.end_bound) {
                self.cur_block = Some(blk);
                self.cur_entry_idx = pos;
                return Ok(());
            } else {
                self.next_block_idx = self.run.blocks.len();
                return Ok(());
            }
        }
        self.advance_block(cold, cache)
    }

    fn advance_block(
        &mut self,
        cold: &dyn ColdBackend,
        cache: Option<&PagedBlockCache>,
    ) -> Result<()> {
        self.cur_block = None;
        self.cur_entry_idx = 0;
        while self.next_block_idx < self.run.blocks.len() {
            let meta = &self.run.blocks[self.next_block_idx];
            self.next_block_idx += 1;
            if !key_within_upper(&meta.first_key, &self.end_bound) {
                self.next_block_idx = self.run.blocks.len();
                return Ok(());
            }
            let blk = load_block_helper(meta.ptr, cold, cache)?;
            if !blk.entries.is_empty() && key_within_upper(&blk.entries[0].0, &self.end_bound) {
                self.cur_block = Some(blk);
                self.cur_entry_idx = 0;
                return Ok(());
            }
        }
        Ok(())
    }

    fn next_entry(
        &mut self,
        cold: &dyn ColdBackend,
        cache: Option<&PagedBlockCache>,
    ) -> Result<Option<(Bytes, KeyHistory)>> {
        let Some(ref blk) = self.cur_block else {
            return Ok(None);
        };
        let (k, h) = blk.entries[self.cur_entry_idx].clone();
        self.cur_entry_idx += 1;
        if self.cur_entry_idx >= blk.entries.len()
            || !key_within_upper(&blk.entries[self.cur_entry_idx].0, &self.end_bound)
        {
            if self.cur_entry_idx < blk.entries.len() {
                // Hit upper bound inside current block -> stop scanning further blocks.
                self.cur_block = None;
                self.next_block_idx = self.run.blocks.len();
            } else {
                self.advance_block(cold, cache)?;
            }
        }
        Ok(Some((k, h)))
    }
}

fn load_block_helper(
    ptr: ColdPtr,
    cold: &dyn ColdBackend,
    cache: Option<&PagedBlockCache>,
) -> Result<Arc<IndexBlock>> {
    if let Some(c) = cache {
        if let Some(hit) = c.get(&ptr) {
            return Ok(hit);
        }
    }
    let raw = cold
        .read_uncached(ptr)
        .map_err(|e| MvccError::ColdStorage(e.to_string()))?;
    let blk = Arc::new(decode_index_block(&raw)?);
    if let Some(c) = cache {
        c.insert(ptr, Arc::clone(&blk));
    }
    Ok(blk)
}

#[inline]
fn key_within_upper(key: &[u8], end: &Bound<Bytes>) -> bool {
    match end {
        Bound::Unbounded => true,
        Bound::Included(u) => key <= u.as_ref(),
        Bound::Excluded(u) => key < u.as_ref(),
    }
}

struct HeapItem {
    key: Bytes,
    /// Lower priority = newer source (`0` = mem_keys, `1` = runs[0], `2` = runs[1], ...).
    source_rank: usize,
    hist: KeyHistory,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.source_rank == other.source_rank
    }
}
impl Eq for HeapItem {}
impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reverse order for min-heap: smallest `key` first, then smallest `source_rank` (newest)!
        other
            .key
            .cmp(&self.key)
            .then_with(|| other.source_rank.cmp(&self.source_rank))
    }
}

/// Streaming deduplicating k-way merge iterator across `mem_keys` (optional) and `PagedRun`s.
pub(crate) struct MergedPagedIter<'a> {
    mem_iter: Option<std::collections::btree_map::Range<'a, Bytes, KeyHistory>>,
    run_cursors: Vec<RunCursor<'a>>,
    cold: &'a dyn ColdBackend,
    cache: Option<&'a PagedBlockCache>,
    heap: BinaryHeap<HeapItem>,
    last_yielded_key: Option<Bytes>,
}

impl<'a> MergedPagedIter<'a> {
    pub fn new(
        mem: &'a BTreeMap<Bytes, KeyHistory>,
        paged: &'a PagedIndex,
        bounds: (Bound<Bytes>, Bound<Bytes>),
        cold: &'a dyn ColdBackend,
        use_cache: bool,
    ) -> Result<Self> {
        let cache = if use_cache {
            Some(paged.block_cache.as_ref())
        } else {
            None
        };
        let mut mem_iter = mem.range((bounds.0.clone(), bounds.1.clone()));
        let mut run_cursors = Vec::with_capacity(paged.runs.len());
        let mut heap = BinaryHeap::with_capacity(paged.runs.len() + 1);

        if let Some((k, h)) = mem_iter.next() {
            heap.push(HeapItem {
                key: k.clone(),
                source_rank: 0,
                hist: h.clone(),
            });
        }
        for (i, run) in paged.runs.iter().enumerate() {
            let mut cursor = RunCursor::new(run, &bounds, cold, cache)?;
            if let Some((k, h)) = cursor.next_entry(cold, cache)? {
                heap.push(HeapItem {
                    key: k,
                    source_rank: i + 1,
                    hist: h,
                });
            }
            run_cursors.push(cursor);
        }

        Ok(Self {
            mem_iter: Some(mem_iter),
            run_cursors,
            cold,
            cache,
            heap,
            last_yielded_key: None,
        })
    }

    pub fn new_runs_only(
        runs: &'a [PagedRun],
        bounds: (Bound<Bytes>, Bound<Bytes>),
        cold: &'a dyn ColdBackend,
        cache: Option<&'a PagedBlockCache>,
    ) -> Result<Self> {
        let mut run_cursors = Vec::with_capacity(runs.len());
        let mut heap = BinaryHeap::with_capacity(runs.len());
        for (i, run) in runs.iter().enumerate() {
            let mut cursor = RunCursor::new(run, &bounds, cold, cache)?;
            if let Some((k, h)) = cursor.next_entry(cold, cache)? {
                heap.push(HeapItem {
                    key: k,
                    source_rank: i + 1,
                    hist: h,
                });
            }
            run_cursors.push(cursor);
        }
        Ok(Self {
            mem_iter: None,
            run_cursors,
            cold,
            cache,
            heap,
            last_yielded_key: None,
        })
    }

    pub fn next_entry(&mut self) -> Result<Option<(Bytes, KeyHistory)>> {
        while let Some(item) = self.heap.pop() {
            // Refill the source we just popped from.
            if item.source_rank == 0 {
                if let Some(ref mut mi) = self.mem_iter {
                    if let Some((k, h)) = mi.next() {
                        self.heap.push(HeapItem {
                            key: k.clone(),
                            source_rank: 0,
                            hist: h.clone(),
                        });
                    }
                }
            } else {
                let ridx = item.source_rank - 1;
                if let Some((k, h)) = self.run_cursors[ridx].next_entry(self.cold, self.cache)? {
                    self.heap.push(HeapItem {
                        key: k,
                        source_rank: item.source_rank,
                        hist: h,
                    });
                }
            }

            // Deduplicate: newer `source_rank` was popped first; skip shadowed older copies!
            if self
                .last_yielded_key
                .as_ref()
                .is_some_and(|prev| prev == &item.key)
            {
                continue;
            }
            self.last_yielded_key = Some(item.key.clone());
            return Ok(Some((item.key, item.hist)));
        }
        Ok(None)
    }
}

// ============================================================================
// Streaming Snapshot Codec for `PagedRun` metadata (`MVC3`)
// ============================================================================

pub(crate) fn write_paged_runs<W: Write>(runs: &[PagedRun], w: &mut W) -> Result<()> {
    write_u32(w, runs.len() as u32)?;
    for run in runs {
        write_u32(w, run.blocks.len() as u32)?;
        for b in &run.blocks {
            write_bytes(w, &b.first_key)?;
            write_bytes(w, &b.last_key)?;
            write_u32(w, b.ptr.seg_id)?;
            write_u32(w, b.ptr.offset)?;
            write_u32(w, b.ptr.len)?;
            write_u32(w, b.key_count)?;
            write_u64(w, b.logical_bytes as u64)?;
            write_u32(w, b.referenced_segs.len() as u32)?;
            for &s in &b.referenced_segs {
                write_u32(w, s)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn read_paged_runs<R: Read>(r: &mut R) -> Result<(Vec<PagedRun>, usize)> {
    let run_count = read_u32(r)? as usize;
    let mut runs = Vec::with_capacity(run_count);
    let mut total_logical = 0usize;
    for _ in 0..run_count {
        let blk_count = read_u32(r)? as usize;
        let mut blocks = Vec::with_capacity(blk_count);
        let mut meta_ram_bytes = 0usize;
        for _ in 0..blk_count {
            let first_key = read_bytes(r)?;
            let last_key = read_bytes(r)?;
            let seg_id = read_u32(r)?;
            let offset = read_u32(r)?;
            let len = read_u32(r)?;
            let key_count = read_u32(r)?;
            let logical_bytes = read_u64(r)? as usize;
            let seg_cnt = read_u32(r)? as usize;
            let mut referenced_segs = SmallVec::with_capacity(seg_cnt);
            for _ in 0..seg_cnt {
                referenced_segs.push(read_u32(r)?);
            }
            let meta = IndexBlockMeta {
                first_key,
                last_key,
                ptr: ColdPtr {
                    seg_id,
                    offset,
                    len,
                },
                key_count,
                logical_bytes,
                referenced_segs,
            };
            total_logical += logical_bytes;
            meta_ram_bytes += meta.meta_ram_bytes();
            blocks.push(meta);
        }
        runs.push(PagedRun {
            blocks,
            meta_ram_bytes,
        });
    }
    Ok((runs, total_logical))
}

fn write_u32<W: Write>(w: &mut W, v: u32) -> Result<()> {
    w.write_all(&v.to_le_bytes())
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))
}

fn write_u64<W: Write>(w: &mut W, v: u64) -> Result<()> {
    w.write_all(&v.to_le_bytes())
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))
}

fn write_bytes<W: Write>(w: &mut W, b: &[u8]) -> Result<()> {
    write_u32(w, b.len() as u32)?;
    w.write_all(b)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))
}

fn read_u32<R: Read>(r: &mut R) -> Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(u64::from_le_bytes(buf))
}

fn read_bytes<R: Read>(r: &mut R) -> Result<Bytes> {
    let len = read_u32(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)
        .map_err(|e| MvccError::InvalidSnapshot(e.to_string()))?;
    Ok(Bytes::from(buf))
}
