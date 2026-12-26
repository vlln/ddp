use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use ddp::crypto::{generate_keypair, hex_encode, sha256, Hash32};
use ddp::layer1::export_delivery_bundle;
use ddp::layer2::DelegationStatus;
use ddp::ops::{append_record_locked, load_role_key, start_project, verify_target_path, ExtraBlob};
use ddp::slice::export_causal_slice;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

/// Deterministic xorshift64 PRNG (zero external dependencies).
#[derive(Clone, Debug)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1) ^ 0x9e37_79b9_7f4a_7c15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn gen_bool(&mut self, num: usize, den: usize) -> bool {
        self.range(den) < num
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.range(items.len())]
    }
}

#[derive(Clone, Debug)]
struct TargetMeta {
    seq: i64,
    hash: Hash32,
    tag: &'static str,
}

type RetryableOp = (SigningKey, Value, Vec<Hash32>, Vec<ExtraBlob>, i64, Hash32);

struct ChainBuilder {
    root: std::path::PathBuf,
    agent_sk: SigningKey,
    human_sk: SigningKey,
    env_sk: SigningKey,
    sub_agents: Vec<SigningKey>,
    rng: Rng,
    all_targets: Vec<TargetMeta>,
    early_targets: Vec<i64>,
    final_deliveries: Vec<i64>,
    /// Keep track of ops we can re-submit identically to test idempotency.
    retryable_ops: Vec<RetryableOp>,
    slot_names: Vec<&'static str>,
    op_counter: usize,
    idemp_retries_done: usize,
    exec_runs_done: usize,
    sub_delegations_done: usize,
    gates_approved: usize,
    gates_rejected: usize,
    noisy_branches: usize,
}

impl ChainBuilder {
    fn new(root: &Path, seed: u64, rng: &mut Rng) -> Self {
        let num_inputs = 1 + rng.range(2); // 1..=2 seed inputs
        let mut input_names = Vec::new();
        for i in 0..num_inputs {
            let name = format!("seed_{i}.txt");
            fs::write(
                root.join(&name),
                format!("seed={seed} input={i} val={}\n", rng.next_u64()),
            )
            .unwrap();
            input_names.push(name);
        }

        let summary = start_project(
            root,
            &input_names,
            &["ooda".to_string()],
            "default",
            Some(&format!("prop test seed={seed}")),
            None,
        )
        .unwrap_or_else(|e| panic!("seed={seed}: start_project failed: {e}"));

        let agent_sk = load_role_key(root, "agent", None).unwrap();
        let human_sk = load_role_key(root, "human", None).unwrap();
        let env_sk = load_role_key(root, "env_default", None).unwrap();

        let sub_agents = (0..2).map(|_| generate_keypair()).collect();

        let mut all_targets = Vec::new();
        let mut early_targets = Vec::new();
        for (seq, _name) in &summary.registered_inputs {
            all_targets.push(TargetMeta {
                seq: *seq,
                hash: [0u8; 32], // filled after verifying full chain or via resolve
                tag: "seed_input",
            });
            early_targets.push(*seq);
        }

        Self {
            root: root.to_path_buf(),
            agent_sk,
            human_sk,
            env_sk,
            sub_agents,
            rng: rng.clone(),
            all_targets,
            early_targets,
            final_deliveries: Vec::new(),
            retryable_ops: Vec::new(),
            slot_names: vec!["report.md", "summary.json", "analysis.txt", "metrics.json"],
            op_counter: 0,
            idemp_retries_done: 0,
            exec_runs_done: 0,
            sub_delegations_done: 0,
            gates_approved: 0,
            gates_rejected: 0,
            noisy_branches: 0,
        }
    }

    fn next_id(&mut self) -> usize {
        self.op_counter += 1;
        self.op_counter
    }

    fn make_blob(&mut self, label: &str, bytes_len: usize) -> (Hash32, u64, ExtraBlob) {
        let mut data = format!(
            "seed_op={} label={label} r={}\n",
            self.op_counter,
            self.rng.next_u64()
        )
        .into_bytes();
        if data.len() < bytes_len {
            let pad_byte = b'a' + (self.rng.range(26) as u8);
            data.resize(bytes_len, pad_byte);
        }
        let h = sha256(&data);
        let sz = data.len() as u64;
        (h, sz, ExtraBlob::Inline(h, data))
    }

    fn append(
        &mut self,
        sk: &SigningKey,
        body: &Value,
        refs: Vec<Hash32>,
        extra: Vec<ExtraBlob>,
        tag: &'static str,
        save_for_retry: bool,
    ) -> (i64, Hash32) {
        let (seq, hash, deduped) = append_record_locked(
            &self.root,
            sk,
            body,
            refs.clone(),
            extra.clone_extra(),
            false,
            false,
        )
        .unwrap_or_else(|e| panic!("append ({tag}) failed: {e}\nbody={body}"));
        assert!(!deduped, "fresh op ({tag}) unexpectedly deduped");
        self.all_targets.push(TargetMeta { seq, hash, tag });
        if save_for_retry {
            self.retryable_ops
                .push((sk.clone(), body.clone(), refs, extra, seq, hash));
        }
        (seq, hash)
    }

    fn register_ooda_step(
        &mut self,
        sk: &SigningKey,
        scope: Hash32,
        external_seed: Hash32,
        kind_file_name: &str,
        idemp_key: Option<String>,
        is_noise: bool,
    ) -> (Hash32, Hash32, Hash32) {
        // 1. orient referencing external_seed
        let (oh, osz, ob) = self.make_blob("orient", 32);
        let mut ometa = serde_json::Map::new();
        if let Some(ref k) = idemp_key {
            ometa.insert("idempotency_key".into(), json!(format!("{k}:o")));
        }
        let obody = json!({
            "op": "register",
            "scope": hex_encode(&scope),
            "kind": "orient",
            "item": {
                "name": format!("orient_{}.md", self.next_id()),
                "hash": hex_encode(&oh),
                "size": osz,
                "mime": "text/markdown",
                "external": null
            },
            "meta": ometa
        });
        let (_oseq, ohash) = self.append(
            sk,
            &obody,
            vec![external_seed],
            vec![ob],
            if is_noise { "noise_orient" } else { "orient" },
            idemp_key.is_some(),
        );

        // 2. decision referencing orient
        let (dh, dsz, db) = self.make_blob("decision", 32);
        let dbody = json!({
            "op": "register",
            "scope": hex_encode(&scope),
            "kind": "decision",
            "item": {
                "name": format!("decision_{}.md", self.next_id()),
                "hash": hex_encode(&dh),
                "size": dsz,
                "mime": "text/markdown",
                "external": null
            },
            "meta": {}
        });
        let (_dseq, dhash) = self.append(
            sk,
            &dbody,
            vec![ohash],
            vec![db],
            if is_noise {
                "noise_decision"
            } else {
                "decision"
            },
            false,
        );

        // 3. file referencing decision
        let flen = 64 + self.rng.range(128);
        let (fh, fsz, fb) = self.make_blob(kind_file_name, flen);
        let fbody = json!({
            "op": "register",
            "scope": hex_encode(&scope),
            "kind": "file",
            "item": {
                "name": kind_file_name,
                "hash": hex_encode(&fh),
                "size": fsz,
                "mime": "text/plain",
                "external": null
            },
            "meta": {}
        });
        let (fseq, fhash) = self.append(
            sk,
            &fbody,
            vec![dhash],
            vec![fb],
            if is_noise { "noise_file" } else { "file" },
            false,
        );
        if is_noise {
            self.noisy_branches += 1;
        }
        let _ = fseq;
        (ohash, dhash, fhash)
    }

    /// Simulates a fast `ddp_exec` child delegation signed with `env_sk` directly.
    fn run_env_exec(
        &mut self,
        parent_scope: Hash32,
        preds: Vec<Hash32>,
        out_name: &str,
        idemp_prefix: Option<String>,
        is_noise: bool,
    ) -> (Hash32, Hash32, Hash32) {
        let mut smeta = serde_json::Map::new();
        smeta.insert("argv".into(), json!(["python3", "-c", "pass"]));
        smeta.insert("env_profile".into(), json!("default"));
        if let Some(ref k) = idemp_prefix {
            smeta.insert("idempotency_key".into(), json!(format!("{k}:sub")));
        }
        let sbody = json!({
            "op": "submit",
            "parent_scope": hex_encode(&parent_scope),
            "to": hex_encode(self.env_sk.verifying_key().as_bytes()),
            "rule": ["execution"],
            "contract": {
                "outputs": ["**"],
                "required": ["stdout.log", "stderr.log"],
                "allow_passthrough": false
            },
            "meta": smeta
        });
        let (_sseq, exec_scope) = self.append(
            &self.agent_sk.clone(),
            &sbody,
            preds.clone(),
            vec![],
            if is_noise {
                "noise_exec_submit"
            } else {
                "exec_submit"
            },
            idemp_prefix.is_some(),
        );

        let olen = 96 + self.rng.range(256);
        let (oh, osz, ob) = self.make_blob(out_name, olen);
        let (sh, ssz, sb) = self.make_blob("stdout", 16);
        let (eh, esz, eb) = self.make_blob("stderr", 8);

        let mut delivered_refs = Vec::new();
        let mut out_hash = [0u8; 32];
        for (name, h, sz, b) in [
            (out_name, oh, osz, ob),
            ("stdout.log", sh, ssz, sb),
            ("stderr.log", eh, esz, eb),
        ] {
            let rbody = json!({
                "op": "register",
                "scope": hex_encode(&exec_scope),
                "kind": "file",
                "item": {
                    "name": name,
                    "hash": hex_encode(&h),
                    "size": sz,
                    "mime": "text/plain",
                    "external": null
                },
                "meta": {}
            });
            let (_rseq, rhash) = self.append(
                &self.env_sk.clone(),
                &rbody,
                preds.clone(),
                vec![b],
                if is_noise {
                    "noise_exec_reg"
                } else {
                    "exec_reg"
                },
                false,
            );
            if name == out_name {
                out_hash = rhash;
            }
            delivered_refs.push(rhash);
        }

        let dbody = json!({
            "op": "deliver",
            "scope": hex_encode(&exec_scope),
            "meta": {}
        });
        let (_dseq, deliver_hash) = self.append(
            &self.env_sk.clone(),
            &dbody,
            delivered_refs,
            vec![],
            if is_noise {
                "noise_exec_deliver"
            } else {
                "exec_deliver"
            },
            false,
        );
        self.exec_runs_done += 1;
        if is_noise {
            self.noisy_branches += 1;
        }
        (exec_scope, out_hash, deliver_hash)
    }

    /// Nested sub-agent delegation: agent -> sub_agent -> (ooda steps) -> deliver.
    fn run_sub_agent_delegation(
        &mut self,
        parent_scope: Hash32,
        input_ref: Hash32,
        sub_idx: usize,
        is_noise: bool,
    ) -> (Hash32, Hash32) {
        let sub_sk = self.sub_agents[sub_idx].clone();
        let id = self.next_id();
        let sbody = json!({
            "op": "submit",
            "parent_scope": hex_encode(&parent_scope),
            "to": hex_encode(sub_sk.verifying_key().as_bytes()),
            "rule": ["ooda"],
            "contract": {
                "outputs": ["**"],
                "required": [],
                "allow_passthrough": false
            },
            "meta": {
                "to_role": "agent",
                "instructions": format!("subtask {id}")
            }
        });
        let (_sseq, sub_scope) = self.append(
            &self.agent_sk.clone(),
            &sbody,
            vec![input_ref],
            vec![],
            if is_noise {
                "noise_sub_submit"
            } else {
                "sub_submit"
            },
            false,
        );

        let slot = self.rng.pick(&self.slot_names);
        let (_oh, _dh, fhash) =
            self.register_ooda_step(&sub_sk, sub_scope, input_ref, slot, None, is_noise);

        let dbody = json!({
            "op": "deliver",
            "scope": hex_encode(&sub_scope),
            "meta": {}
        });
        let (_dseq, _dhash) = self.append(
            &sub_sk,
            &dbody,
            vec![fhash],
            vec![],
            if is_noise {
                "noise_sub_deliver"
            } else {
                "sub_deliver"
            },
            false,
        );
        self.sub_delegations_done += 1;
        if is_noise {
            self.noisy_branches += 1;
        }
        (sub_scope, fhash)
    }

    /// Human approval gate: agent -> human -> deliver (approved or rejected).
    fn run_human_gate(
        &mut self,
        parent_scope: Hash32,
        ref_coord: Hash32,
        approve: bool,
    ) -> (i64, Hash32) {
        let decision = if approve { "approved" } else { "rejected" };
        let id = self.next_id();
        let sbody = json!({
            "op": "submit",
            "parent_scope": hex_encode(&parent_scope),
            "to": hex_encode(self.human_sk.verifying_key().as_bytes()),
            "rule": [],
            "contract": {
                "outputs": ["**"],
                "required": [],
                "allow_passthrough": false
            },
            "meta": {
                "instructions": format!("gate {id} ({decision})")
            }
        });
        let (_sseq, gate_scope) = self.append(
            &self.agent_sk.clone(),
            &sbody,
            vec![ref_coord],
            vec![],
            if approve {
                "gate_submit_ok"
            } else {
                "gate_submit_rej"
            },
            false,
        );

        let dbody = json!({
            "op": "deliver",
            "scope": hex_encode(&gate_scope),
            "meta": {
                "gate_decision": decision,
                "note": format!("prop gate {id}")
            }
        });
        let (dseq, dhash) = self.append(
            &self.human_sk.clone(),
            &dbody,
            vec![],
            vec![],
            if approve {
                "gate_deliver_ok"
            } else {
                "gate_deliver_rej"
            },
            false,
        );
        if approve {
            self.gates_approved += 1;
        } else {
            self.gates_rejected += 1;
        }
        (dseq, dhash)
    }

    fn perform_idempotent_retry(&mut self) {
        if self.retryable_ops.is_empty() {
            return;
        }
        let idx = self.rng.range(self.retryable_ops.len());
        let (sk, body, refs, extra, orig_seq, orig_hash) = (
            self.retryable_ops[idx].0.clone(),
            self.retryable_ops[idx].1.clone(),
            self.retryable_ops[idx].2.clone(),
            self.retryable_ops[idx].3.clone_extra(),
            self.retryable_ops[idx].4,
            self.retryable_ops[idx].5,
        );
        let (seq, hash, deduped) =
            append_record_locked(&self.root, &sk, &body, refs, extra, false, false)
                .unwrap_or_else(|e| panic!("idempotent retry failed: {e}"));
        assert!(deduped, "expected idempotent retry to return deduped=true");
        assert_eq!(seq, orig_seq, "idempotent retry seq mismatch");
        assert_eq!(hash, orig_hash, "idempotent retry hash mismatch");
        self.idemp_retries_done += 1;
    }
}

trait CloneExtra {
    fn clone_extra(&self) -> Vec<ExtraBlob>;
}

impl CloneExtra for Vec<ExtraBlob> {
    fn clone_extra(&self) -> Vec<ExtraBlob> {
        self.iter()
            .map(|e| match e {
                ExtraBlob::Inline(h, b) => ExtraBlob::Inline(*h, b.clone()),
                ExtraBlob::Local(h, sz) => ExtraBlob::Local(*h, *sz),
            })
            .collect()
    }
}

#[derive(Default)]
struct Stats {
    chains: usize,
    total_records: usize,
    slices_verified: usize,
    total_slice_kept: usize,
    total_slice_spine: usize,
    slices_with_spine: usize,
    exec_runs: usize,
    sub_delegations: usize,
    gates_approved: usize,
    gates_rejected: usize,
    idemp_retries: usize,
    noisy_branches: usize,
}

#[test]
fn prop_causal_slice_and_l2_randomized_chains() {
    let start = Instant::now();
    let num_chains: usize = std::env::var("DDP_PROP_CHAINS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15);
    let mut stats = Stats::default();

    for seed in 0..num_chains as u64 {
        let mut rng = Rng::new(seed + 1_000_003);
        let tmp = tempfile::tempdir().unwrap();
        let proj = tmp.path().join("proj");
        fs::create_dir_all(&proj).unwrap();

        let mut builder = ChainBuilder::new(&proj, seed, &mut rng);

        // Verify initial project state and grab root_scope + seed input coords
        let (init_state, _init_recs, _) =
            verify_target_path(&proj, None, None).expect("initial chain verify");
        let root_scope: Hash32 = init_state
            .delegations
            .values()
            .find(|d| d.parent_scope.is_some())
            .expect("root task delegation")
            .scope;
        let mut available_refs: Vec<Hash32> = init_state
            .delegations
            .get(&root_scope)
            .unwrap()
            .input_refs
            .clone();
        // Record initial early targets in builder with exact hashes
        for t in &mut builder.all_targets {
            if t.hash == [0u8; 32] {
                if let Some(&h) = init_state.seq_to_hash.get(&t.seq) {
                    t.hash = h;
                }
            }
        }

        // Main chain generation: 4..=6 randomized steps per chain
        let num_steps = 4 + rng.range(3);
        for step in 0..num_steps {
            let pick = rng.range(100);
            let ext_ref = rng.pick(&available_refs);
            if pick < 30 {
                // Direct OODA step in root_scope (sometimes repeating an existing filename/slot)
                let slot = rng.pick(&builder.slot_names);
                let ik = if rng.gen_bool(1, 2) {
                    Some(format!("idem-{seed}-{step}"))
                } else {
                    None
                };
                let is_noise = rng.gen_bool(1, 3);
                let (oh, _dh, _fhash) = builder.register_ooda_step(
                    &builder.agent_sk.clone(),
                    root_scope,
                    ext_ref,
                    slot,
                    ik,
                    is_noise,
                );
                if !is_noise {
                    available_refs.push(oh);
                }
            } else if pick < 55 {
                // Child env exec run
                let out_name = format!("exec_out_{step}.bin");
                let ik = if rng.gen_bool(1, 2) {
                    Some(format!("exec-idem-{seed}-{step}"))
                } else {
                    None
                };
                let is_noise = rng.gen_bool(2, 5);
                let (_escope, out_hash, _dhash) =
                    builder.run_env_exec(root_scope, vec![ext_ref], &out_name, ik, is_noise);
                if !is_noise {
                    available_refs.push(out_hash);
                }
            } else if pick < 75 {
                // Nested sub-agent delegation
                let sub_idx = rng.range(builder.sub_agents.len());
                let is_noise = rng.gen_bool(1, 3);
                let (_sscope, delivered_hash) =
                    builder.run_sub_agent_delegation(root_scope, ext_ref, sub_idx, is_noise);
                if !is_noise {
                    available_refs.push(delivered_hash);
                }
            } else if pick < 90 {
                // Human gate (some rejected, some approved)
                let approve = rng.gen_bool(1, 2);
                let (_gseq, _ghash) = builder.run_human_gate(root_scope, ext_ref, approve);
                if approve {
                    // Approved gates are fine to reference in later targets
                    available_refs.push(ext_ref);
                }
            } else {
                // Explicit noisy unreferenced OODA branch
                let slot = format!("noise_slot_{step}.dat");
                let _ = builder.register_ooda_step(
                    &builder.agent_sk.clone(),
                    root_scope,
                    ext_ref,
                    Box::leak(slot.into_boxed_str()),
                    None,
                    true,
                );
            }

            // Occasionally perform an idempotent retry of a previously committed op
            if rng.gen_bool(1, 3) {
                builder.perform_idempotent_retry();
            }
        }

        // Always finish with one clean final OODA artifact + deliver closing root_scope
        let final_seed = rng.pick(&available_refs);
        let (_fo, _fd, final_file_hash) = builder.register_ooda_step(
            &builder.agent_sk.clone(),
            root_scope,
            final_seed,
            "final_report.md",
            Some(format!("final-{seed}")),
            false,
        );
        // Optional final idempotent retry right before deliver
        if rng.gen_bool(1, 2) {
            builder.perform_idempotent_retry();
        }
        let deliver_body = json!({
            "op": "deliver",
            "scope": hex_encode(&root_scope),
            "meta": {}
        });
        let (final_del_seq, _final_del_hash) = builder.append(
            &builder.agent_sk.clone(),
            &deliver_body,
            vec![final_file_hash],
            vec![],
            "final_deliver",
            false,
        );
        builder.final_deliveries.push(final_del_seq);

        // 1. Export full bundle and verify full-chain offline
        let full_bundle = tmp.path().join("full.ddp");
        export_delivery_bundle(&proj, &full_bundle)
            .unwrap_or_else(|e| panic!("seed={seed}: export_delivery_bundle failed: {e}"));
        let (full_state, full_records, _) = verify_target_path(&full_bundle, None, None)
            .unwrap_or_else(|e| panic!("seed={seed}: full-chain offline verify failed: {e}"));
        let total_records = full_records.len();
        let full_head_hash = full_records.last().unwrap().record_hash;

        stats.chains += 1;
        stats.total_records += total_records;
        stats.exec_runs += builder.exec_runs_done;
        stats.sub_delegations += builder.sub_delegations_done;
        stats.gates_approved += builder.gates_approved;
        stats.gates_rejected += builder.gates_rejected;
        stats.idemp_retries += builder.idemp_retries_done;
        stats.noisy_branches += builder.noisy_branches;

        // 2. Build diverse target subsets T:
        //    (a) Single early target (tail heavily in spine)
        //    (b) Single final delivery target
        //    (c) 2 random single targets (mid-chain / gates / execs / noise)
        //    (d) 2 random multi-target subsets (2..=4 targets)
        let mut target_subsets: Vec<(&str, Vec<i64>)> = Vec::new();
        if let Some(&e) = builder.early_targets.first() {
            target_subsets.push(("early_single", vec![e]));
        }
        target_subsets.push(("final_delivery", vec![final_del_seq]));

        let all_seqs: Vec<i64> = full_records.iter().map(|r| r.seq).collect();
        for i in 0..2 {
            let s = rng.pick(&all_seqs);
            target_subsets.push((
                if i == 0 {
                    "rand_single_a"
                } else {
                    "rand_single_b"
                },
                vec![s],
            ));
        }
        for i in 0..2 {
            let k = 2 + rng.range(3); // 2..=4 targets
            let mut set = HashSet::new();
            while set.len() < k.min(all_seqs.len()) {
                set.insert(rng.pick(&all_seqs));
            }
            let mut v: Vec<i64> = set.into_iter().collect();
            v.sort();
            target_subsets.push((
                if i == 0 {
                    "rand_multi_a"
                } else {
                    "rand_multi_b"
                },
                v,
            ));
        }

        // 3. Export each slice and verify invariants
        for (label, target_seqs) in target_subsets {
            let target_coords: Vec<String> = target_seqs.iter().map(|s| format!("#{s}")).collect();
            let slice_path = tmp.path().join(format!("slice_{label}.ddp"));
            let report = export_causal_slice(&proj, &target_coords, &slice_path).unwrap_or_else(
                |e| {
                    let tags: Vec<&str> = target_seqs
                        .iter()
                        .filter_map(|s| builder.all_targets.iter().find(|t| t.seq == *s).map(|t| t.tag))
                        .collect();
                    panic!(
                        "seed={seed} subset={label} targets={target_coords:?} tags={tags:?}: export_causal_slice failed: {e}"
                    )
                },
            );

            assert_eq!(
                report.records + report.spine,
                total_records,
                "seed={seed} subset={label}: records ({}) + spine ({}) != total ({total_records})",
                report.records,
                report.spine
            );

            let (slice_state, _slice_records, _) =
                verify_target_path(&slice_path, Some(&full_head_hash), None).unwrap_or_else(|e| {
                    panic!(
                        "seed={seed} subset={label} targets={target_coords:?} kept={} spine={}: offline verify_target_path failed: {e}",
                        report.records, report.spine
                    )
                });

            // State projection equivalence for every t in T
            for &tseq in &target_seqs {
                let thash = *full_state.seq_to_hash.get(&tseq).unwrap_or_else(|| {
                    panic!("seed={seed} subset={label}: target #{tseq} missing from full_state.seq_to_hash")
                });
                assert_eq!(
                    slice_state.seq_to_hash.get(&tseq),
                    Some(&thash),
                    "seed={seed} subset={label}: target #{tseq} hash mismatch in slice"
                );

                if let Some(full_entry) = full_state.entries_by_coord.get(&thash) {
                    let slice_entry =
                        slice_state.entries_by_coord.get(&thash).unwrap_or_else(|| {
                            panic!(
                                "seed={seed} subset={label}: SpaceEntry #{tseq} missing from slice_state"
                            )
                        });
                    assert_eq!(
                        slice_entry.item.hash, full_entry.item.hash,
                        "seed={seed} subset={label}: target #{tseq} item.hash mismatch"
                    );
                    assert_eq!(
                        slice_entry.kind, full_entry.kind,
                        "seed={seed} subset={label}: target #{tseq} kind mismatch"
                    );
                    assert_eq!(
                        slice_entry.author, full_entry.author,
                        "seed={seed} subset={label}: target #{tseq} author mismatch"
                    );
                    assert_eq!(
                        slice_entry.produced_in_scope, full_entry.produced_in_scope,
                        "seed={seed} subset={label}: target #{tseq} produced_in_scope mismatch"
                    );
                }

                if let Some(full_del) = full_state.delegations.get(&thash) {
                    let slice_del =
                        slice_state.delegations.get(&thash).unwrap_or_else(|| {
                            panic!(
                                "seed={seed} subset={label}: Delegation #{tseq} missing from slice_state"
                            )
                        });
                    // For a `submit` target whose closing `deliver` happened later and was not
                    // targeted or causally depended on, backward causal slicing strips `deliver`
                    // into the spine so the delegation is legitimately `Open` in the slice.
                    // Whenever `slice_del.status == Closed` (i.e. `deliver` IS in the slice),
                    // or `full_del.status == Open`, projection MUST match identically.
                    if slice_del.status == DelegationStatus::Closed
                        || full_del.status == DelegationStatus::Open
                    {
                        assert_eq!(
                            slice_del.status, full_del.status,
                            "seed={seed} subset={label}: delegation #{tseq} status mismatch"
                        );
                        assert_eq!(
                            slice_del.gate_decision, full_del.gate_decision,
                            "seed={seed} subset={label}: delegation #{tseq} gate_decision mismatch"
                        );
                        assert_eq!(
                            slice_del.delivered_refs, full_del.delivered_refs,
                            "seed={seed} subset={label}: delegation #{tseq} delivered_refs mismatch"
                        );
                    } else {
                        assert_eq!(
                            slice_del.status,
                            DelegationStatus::Open,
                            "seed={seed} subset={label}: unclosed-in-slice delegation #{tseq} must be Open"
                        );
                    }
                }

                // For a `deliver` target (not in entries_by_coord and not in delegations),
                // its closing scope delegation MUST be present and identically Closed in the slice.
                if !full_state.entries_by_coord.contains_key(&thash)
                    && !full_state.delegations.contains_key(&thash)
                {
                    let rec = full_records.iter().find(|r| r.seq == tseq).unwrap();
                    let full_conn = ddp::layer1::open_readonly(&full_bundle).unwrap();
                    let body_bytes =
                        ddp::layer1::read_blob_verified(&full_conn, None, &rec.body).unwrap();
                    let (_val, op) = ddp::layer2::parse_body_op(&body_bytes).unwrap();
                    if let ddp::layer2::ParsedOp::Deliver { scope, .. } = op {
                        let full_del = full_state.delegations.get(&scope).unwrap();
                        let slice_del = slice_state.delegations.get(&scope).unwrap_or_else(|| {
                            panic!(
                                "seed={seed} subset={label}: deliver target #{tseq}'s scope missing from slice_state"
                            )
                        });
                        assert_eq!(
                            slice_del.status, full_del.status,
                            "seed={seed} subset={label}: deliver #{tseq} scope status mismatch"
                        );
                        assert_eq!(
                            slice_del.gate_decision, full_del.gate_decision,
                            "seed={seed} subset={label}: deliver #{tseq} scope gate_decision mismatch"
                        );
                        assert_eq!(
                            slice_del.delivered_refs, full_del.delivered_refs,
                            "seed={seed} subset={label}: deliver #{tseq} scope delivered_refs mismatch"
                        );
                    }
                }
            }

            stats.slices_verified += 1;
            stats.total_slice_kept += report.records;
            stats.total_slice_spine += report.spine;
            if report.spine > 0 {
                stats.slices_with_spine += 1;
            }
        }
    }

    let elapsed = start.elapsed();
    let total_slice_rows = stats.total_slice_kept + stats.total_slice_spine;
    let spine_pct = if total_slice_rows > 0 {
        (stats.total_slice_spine as f64) * 100.0 / (total_slice_rows as f64)
    } else {
        0.0
    };
    let avg_records = (stats.total_records as f64) / (stats.chains as f64);

    eprintln!(
        "=== prop_causal_slice_and_l2 SUMMARY ===\n\
         chains:             {}\n\
         total_records:      {} (avg {:.1}/chain)\n\
         slices_verified:    {}\n\
         slices_with_spine:  {} ({:.1}%)\n\
         slice_kept_total:   {}\n\
         slice_spine_total:  {} ({:.1}% stripped into spine)\n\
         exec_runs:          {}\n\
         sub_delegations:    {}\n\
         gates_approved:     {}\n\
         gates_rejected:     {}\n\
         idemp_retries:      {}\n\
         noisy_branches:     {}\n\
         elapsed:            {:.2?}",
        stats.chains,
        stats.total_records,
        avg_records,
        stats.slices_verified,
        stats.slices_with_spine,
        (stats.slices_with_spine as f64) * 100.0 / (stats.slices_verified as f64),
        stats.total_slice_kept,
        stats.total_slice_spine,
        spine_pct,
        stats.exec_runs,
        stats.sub_delegations,
        stats.gates_approved,
        stats.gates_rejected,
        stats.idemp_retries,
        stats.noisy_branches,
        elapsed,
    );
}
