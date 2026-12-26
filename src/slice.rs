use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;

use serde::Serialize;

use crate::crypto::{decode_hex32, hex_encode, Hash32, PubKey32};
use crate::error::{DdpError, Result};
use crate::layer1::{
    blobs_dir_path, chain_db_path, export_sliced_bundle, open_readonly, read_blob_verified,
};
use crate::layer2::{parse_body_op, ParsedOp};
use crate::ops::load_verified_runtime_state;

#[derive(Debug, Clone, Serialize)]
pub struct SliceExportReport {
    pub export_mode: String,
    pub output: String,
    pub targets: Vec<String>,
    pub records: usize,
    pub spine: usize,
    pub blobs: usize,
}

/// Export a Spec 01 §3.2 causal slice closure C(T) as a self-contained static `.ddp` bundle.
/// Computes reverse BFS over all 6 structural dependency edges so Layer 2/3 replay succeeds offline.
pub fn export_causal_slice(
    project_root: &Path,
    target_coords: &[String],
    output_path: &Path,
) -> Result<SliceExportReport> {
    if target_coords.is_empty() {
        return Err(DdpError::InvalidInput(
            "causal slice export requires at least one --targets coordinate".into(),
        ));
    }
    let (state, records) = load_verified_runtime_state(project_root)?;
    let db = chain_db_path(project_root);
    let conn = open_readonly(&db)?;
    let blobs_dir = blobs_dir_path(project_root);

    let mut target_hashes = Vec::with_capacity(target_coords.len());
    let mut target_seqs = Vec::with_capacity(target_coords.len());
    let mut seen_targets: HashSet<Hash32> = HashSet::with_capacity(target_coords.len());
    for tc in target_coords {
        let h = state.resolve_coord(tc)?;
        let seq = *state.hash_to_seq.get(&h).ok_or_else(|| {
            DdpError::InvalidInput(format!("target coordinate '{tc}' not found in chain"))
        })?;
        if seen_targets.insert(h) {
            target_hashes.push(h);
            target_seqs.push(seq);
        }
    }

    // Parse all record ops once and build Spec 01 §3.2 dependency indices
    let mut ops_by_seq: HashMap<i64, ParsedOp> = HashMap::with_capacity(records.len());
    let mut rec_by_seq: HashMap<i64, &crate::layer1::RecordRow> =
        HashMap::with_capacity(records.len());
    let mut hash_to_seq: HashMap<Hash32, i64> = HashMap::with_capacity(records.len());

    // Rule 3: first submit introducing pk into roles, and all environment introductions
    let mut first_intro_of_pk: HashMap<PubKey32, i64> = HashMap::new();
    let mut env_intro_seqs: Vec<i64> = Vec::new();
    // Rule 4: first seq making coord visible to pk, and direct child deliver(c) for (parent_scope, delivered_coord)
    let mut first_visible_to: HashMap<(PubKey32, Hash32), i64> = HashMap::new();
    let mut child_deliver_of: HashMap<(Hash32, Hash32), Vec<i64>> = HashMap::new();
    // Rule 6: registers per scope (ordered by seq) and idempotency triples
    let mut registers_in_scope: HashMap<Hash32, Vec<i64>> = HashMap::new();
    let mut idemp_by_triple: HashMap<(Hash32, PubKey32, String), Vec<i64>> = HashMap::new();
    // Scope -> submit info (parent_scope, caller)
    let mut scope_parent: HashMap<Hash32, Option<Hash32>> = HashMap::new();
    let mut scope_caller: HashMap<Hash32, PubKey32> = HashMap::new();

    let mut genesis_hash: Option<Hash32> = None;

    for rec in &records {
        rec_by_seq.insert(rec.seq, rec);
        hash_to_seq.insert(rec.record_hash, rec.seq);
        let body_bytes = read_blob_verified(&conn, Some(&blobs_dir), &rec.body)?;
        let (_val, op) = parse_body_op(&body_bytes)?;

        if rec.seq == 1 {
            genesis_hash = Some(rec.record_hash);
            if let ParsedOp::Submit { to, meta, .. } = &op {
                first_intro_of_pk.entry(rec.writer).or_insert(1);
                first_intro_of_pk.entry(*to).or_insert(1);
                if let Some(bs) = meta.get("bootstrap") {
                    for k in ["host", "human"] {
                        if let Some(s) = bs.get(k).and_then(|v| v.as_str()) {
                            if let Ok(pk) = decode_hex32(s) {
                                first_intro_of_pk.entry(pk).or_insert(1);
                            }
                        }
                    }
                    if let Some(envs) = bs.get("environments").and_then(|v| v.as_array()) {
                        for env in envs {
                            if let Some(s) = env.get("pk").and_then(|v| v.as_str()) {
                                if let Ok(pk) = decode_hex32(s) {
                                    first_intro_of_pk.entry(pk).or_insert(1);
                                }
                            }
                        }
                    }
                }
                scope_parent.insert(rec.record_hash, None);
                scope_caller.insert(rec.record_hash, rec.writer);
            }
        } else {
            match &op {
                ParsedOp::Submit {
                    parent_scope,
                    to,
                    meta,
                    idempotency_key,
                    ..
                } => {
                    let is_env_role =
                        meta.get("to_role").and_then(|v| v.as_str()) == Some("environment");
                    if !first_intro_of_pk.contains_key(to) {
                        first_intro_of_pk.insert(*to, rec.seq);
                        if is_env_role {
                            env_intro_seqs.push(rec.seq);
                        }
                    }
                    let eff_parent = parent_scope.or(genesis_hash);
                    scope_parent.insert(rec.record_hash, eff_parent);
                    scope_caller.insert(rec.record_hash, rec.writer);
                    for r in &rec.refs {
                        first_visible_to.entry((*to, *r)).or_insert(rec.seq);
                    }
                    if let Some(k) = idempotency_key {
                        let norm = eff_parent.unwrap_or([0u8; 32]);
                        idemp_by_triple
                            .entry((norm, rec.writer, k.clone()))
                            .or_default()
                            .push(rec.seq);
                    }
                }
                ParsedOp::Register {
                    scope,
                    idempotency_key,
                    ..
                } => {
                    first_visible_to
                        .entry((rec.writer, rec.record_hash))
                        .or_insert(rec.seq);
                    registers_in_scope.entry(*scope).or_default().push(rec.seq);
                    if let Some(k) = idempotency_key {
                        idemp_by_triple
                            .entry((*scope, rec.writer, k.clone()))
                            .or_default()
                            .push(rec.seq);
                    }
                }
                ParsedOp::Deliver {
                    scope,
                    idempotency_key,
                    ..
                } => {
                    if let Some(caller) = scope_caller.get(scope).copied() {
                        for r in &rec.refs {
                            first_visible_to.entry((caller, *r)).or_insert(rec.seq);
                        }
                    }
                    if let Some(Some(parent)) = scope_parent.get(scope) {
                        for r in &rec.refs {
                            child_deliver_of
                                .entry((*parent, *r))
                                .or_default()
                                .push(rec.seq);
                        }
                    }
                    if let Some(k) = idempotency_key {
                        idemp_by_triple
                            .entry((*scope, rec.writer, k.clone()))
                            .or_default()
                            .push(rec.seq);
                    }
                }
            }
        }
        ops_by_seq.insert(rec.seq, op);
    }

    // Reverse BFS from T ∪ {#1}
    let mut keep_seqs: HashSet<i64> = HashSet::new();
    let mut queue: VecDeque<i64> = VecDeque::new();
    // Per-key watermarks keep all prefix scans strictly O(M) total across the entire BFS
    let mut reg_watermark: HashMap<Hash32, usize> = HashMap::new();
    let mut env_intro_watermark: usize = 0;
    let mut child_del_watermark: HashMap<(Hash32, Hash32), usize> = HashMap::new();
    let mut idemp_watermark: HashMap<(Hash32, PubKey32, String), usize> = HashMap::new();
    let enqueue = |seq: i64, keep: &mut HashSet<i64>, q: &mut VecDeque<i64>| {
        if keep.insert(seq) {
            q.push_back(seq);
        }
    };
    enqueue(1, &mut keep_seqs, &mut queue);
    for s in target_seqs {
        enqueue(s, &mut keep_seqs, &mut queue);
    }

    while let Some(cur_seq) = queue.pop_front() {
        let rec = rec_by_seq[&cur_seq];
        let op = &ops_by_seq[&cur_seq];

        // Edge 1: envelope refs
        for r in &rec.refs {
            if let Some(&rseq) = hash_to_seq.get(r) {
                enqueue(rseq, &mut keep_seqs, &mut queue);
            }
        }

        // Edge 3: first intro of writer
        if let Some(&iseq) = first_intro_of_pk.get(&rec.writer) {
            enqueue(iseq, &mut keep_seqs, &mut queue);
        }

        // Edge 4: first visibility of each ref to writer
        for r in &rec.refs {
            if let Some(&vseq) = first_visible_to.get(&(rec.writer, *r)) {
                enqueue(vseq, &mut keep_seqs, &mut queue);
            }
        }

        match op {
            ParsedOp::Submit {
                parent_scope,
                to,
                meta,
                idempotency_key,
                ..
            } => {
                // Edge 2 & 5: parent_scope (walks ancestor submit chain for rule_pins)
                let eff_parent = parent_scope.or(genesis_hash);
                if let Some(ps) = eff_parent {
                    if let Some(&pseq) = hash_to_seq.get(&ps) {
                        enqueue(pseq, &mut keep_seqs, &mut queue);
                    }
                    // Edge 4: direct child deliver(c) if any ref came from child of parent_scope
                    for r in &rec.refs {
                        if let Some(dseqs) = child_deliver_of.get(&(ps, *r)) {
                            let end = dseqs.partition_point(|&s| s < cur_seq);
                            let wm = child_del_watermark.entry((ps, *r)).or_insert(0);
                            if end > *wm {
                                for &dseq in &dseqs[*wm..end] {
                                    enqueue(dseq, &mut keep_seqs, &mut queue);
                                }
                                *wm = end;
                            }
                        }
                    }
                    // Edge 6: prior registers in parent_scope (for Layer 3a/3b slot_heads on submit)
                    if let Some(rseqs) = registers_in_scope.get(&ps) {
                        let end = rseqs.partition_point(|&s| s < cur_seq);
                        let wm = reg_watermark.entry(ps).or_insert(0);
                        if end > *wm {
                            for &rseq in &rseqs[*wm..end] {
                                enqueue(rseq, &mut keep_seqs, &mut queue);
                            }
                            *wm = end;
                        }
                    }
                }
                // Edge 3: first intro of `to`, plus prior env intros if introducing an environment
                if let Some(&tseq) = first_intro_of_pk.get(to) {
                    enqueue(tseq, &mut keep_seqs, &mut queue);
                }
                if meta.get("to_role").and_then(|v| v.as_str()) == Some("environment") {
                    let end = env_intro_seqs.partition_point(|&s| s < cur_seq);
                    if end > env_intro_watermark {
                        for &eseq in &env_intro_seqs[env_intro_watermark..end] {
                            enqueue(eseq, &mut keep_seqs, &mut queue);
                        }
                        env_intro_watermark = end;
                    }
                }
                // Edge 6: prior same idempotency triple
                if let Some(k) = idempotency_key {
                    let norm = eff_parent.unwrap_or([0u8; 32]);
                    let key = (norm, rec.writer, k.clone());
                    if let Some(tseqs) = idemp_by_triple.get(&key) {
                        let end = tseqs.partition_point(|&s| s < cur_seq);
                        let wm = idemp_watermark.entry(key).or_insert(0);
                        if end > *wm {
                            for &tseq in &tseqs[*wm..end] {
                                enqueue(tseq, &mut keep_seqs, &mut queue);
                            }
                            *wm = end;
                        }
                    }
                }
            }
            ParsedOp::Register {
                scope,
                idempotency_key,
                ..
            }
            | ParsedOp::Deliver {
                scope,
                idempotency_key,
                ..
            } => {
                // Edge 2: scope submit record
                if let Some(&sseq) = hash_to_seq.get(scope) {
                    enqueue(sseq, &mut keep_seqs, &mut queue);
                }
                // Edge 4: direct child deliver(c) supplying any ref in this scope
                for r in &rec.refs {
                    if let Some(dseqs) = child_deliver_of.get(&(*scope, *r)) {
                        let end = dseqs.partition_point(|&s| s < cur_seq);
                        let wm = child_del_watermark.entry((*scope, *r)).or_insert(0);
                        if end > *wm {
                            for &dseq in &dseqs[*wm..end] {
                                enqueue(dseq, &mut keep_seqs, &mut queue);
                            }
                            *wm = end;
                        }
                    }
                }
                // Edge 6: prior registers in same scope (for [[slots]] & Layer 3b slot_heads)
                if let Some(rseqs) = registers_in_scope.get(scope) {
                    let end = rseqs.partition_point(|&s| s < cur_seq);
                    let wm = reg_watermark.entry(*scope).or_insert(0);
                    if end > *wm {
                        for &rseq in &rseqs[*wm..end] {
                            enqueue(rseq, &mut keep_seqs, &mut queue);
                        }
                        *wm = end;
                    }
                }
                // Edge 6: prior same idempotency triple
                if let Some(k) = idempotency_key {
                    let key = (*scope, rec.writer, k.clone());
                    if let Some(tseqs) = idemp_by_triple.get(&key) {
                        let end = tseqs.partition_point(|&s| s < cur_seq);
                        let wm = idemp_watermark.entry(key).or_insert(0);
                        if end > *wm {
                            for &tseq in &tseqs[*wm..end] {
                                enqueue(tseq, &mut keep_seqs, &mut queue);
                            }
                            *wm = end;
                        }
                    }
                }
            }
        }
    }

    // Collect exact blob hashes needed by kept records (body + non-external item hashes)
    let mut keep_blob_hashes: HashSet<Hash32> = HashSet::new();
    for &seq in &keep_seqs {
        let rec = rec_by_seq[&seq];
        keep_blob_hashes.insert(rec.body);
        if let ParsedOp::Register { item, .. } = &ops_by_seq[&seq] {
            if item.external.is_none() {
                keep_blob_hashes.insert(decode_hex32(&item.hash)?);
            }
        }
    }

    let (kept_records, spine_records) = export_sliced_bundle(
        project_root,
        output_path,
        &keep_seqs,
        &keep_blob_hashes,
        &target_hashes,
    )?;

    Ok(SliceExportReport {
        export_mode: "slice".into(),
        output: output_path.display().to_string(),
        targets: target_hashes.iter().map(|h| hex_encode(h)).collect(),
        records: kept_records,
        spine: spine_records,
        blobs: keep_blob_hashes.len(),
    })
}
