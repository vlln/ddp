use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::crypto::{decode_hex32, hex_encode, validate_pubkey_strict, Hash32, PubKey32};
use crate::error::{DdpError, Result};
use crate::layer1::{verify_blob_exists_and_hash, RecordRow};
use crate::path_safety::{glob_match, validate_bounded_string, validate_safe_relpath};
use crate::strict_json::parse_strict_json_object;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Host,
    Human,
    Agent,
    Environment,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Host => "host",
            Role::Human => "human",
            Role::Agent => "agent",
            Role::Environment => "environment",
        }
    }

    pub fn parse_str(s: &str) -> Result<Self> {
        match s {
            "host" => Ok(Role::Host),
            "human" => Ok(Role::Human),
            "agent" => Ok(Role::Agent),
            "environment" => Ok(Role::Environment),
            other => Err(DdpError::Layer2(format!("invalid role '{other}'"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalPointer {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    pub name: String,
    pub hash: String,
    pub size: u64,
    pub mime: String,
    pub external: Option<ExternalPointer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contract {
    pub outputs: Vec<String>,
    pub required: Vec<String>,
    pub allow_passthrough: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvEntry {
    pub profile: String,
    pub pk: PubKey32,
    pub tcb_claim: String,
    pub from_genesis: bool,
}

/// Unified immutable identity entry in Layer 2 StateView (I).
/// All roles share `(pk, role, label)`; only `Role::Environment` carries `env: Some(EnvEntry)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityEntry {
    pub pk: PubKey32,
    pub role: Role,
    pub label: Option<String>,
    pub env: Option<EnvEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapInfo {
    pub chain_id: String,
    pub human: PubKey32,
    pub host: PubKey32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpaceEntry {
    pub coord: Hash32,
    pub seq: i64,
    pub author: PubKey32,
    pub produced_in_scope: Hash32,
    pub kind: String,
    pub item: Item,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DelegationStatus {
    Open,
    Closed,
}

#[derive(Debug, Clone)]
pub struct Delegation {
    pub scope: Hash32,
    pub seq: i64,
    pub parent_scope: Option<Hash32>,
    pub caller: PubKey32,
    pub to: PubKey32,
    pub input_refs: Vec<Hash32>,
    pub rule: Vec<String>,
    pub rule_pins: BTreeMap<String, String>,
    pub contract: Contract,
    pub status: DelegationStatus,
    pub delivered_refs: Vec<Hash32>,
    pub gate_decision: Option<String>,
    pub instructions: Option<String>,
}

#[derive(Debug, Clone)]
pub struct IdempotencyRecord {
    pub seq: i64,
    pub record_hash: Hash32,
    pub body_hash: Hash32,
    pub refs: Vec<Hash32>,
}

#[derive(Debug, Clone)]
pub enum ParsedOp {
    Submit {
        parent_scope: Option<Hash32>,
        to: PubKey32,
        rule: Vec<String>,
        contract: Contract,
        meta: Value,
        idempotency_key: Option<String>,
    },
    Register {
        scope: Hash32,
        kind: String,
        item: Item,
        meta: Value,
        idempotency_key: Option<String>,
    },
    Deliver {
        scope: Hash32,
        meta: Value,
        gate_decision: Option<String>,
        idempotency_key: Option<String>,
    },
}

/// Pure derived Layer 2 StateView (Spec 02 §3).
#[derive(Debug, Clone, Default)]
pub struct StateView {
    pub bootstrap: Option<BootstrapInfo>,
    pub genesis_hash: Option<Hash32>,
    /// Unified immutable identity registry (I): pk -> IdentityEntry
    pub identities: HashMap<PubKey32, IdentityEntry>,
    /// Deterministic registration order of identity public keys
    pub identity_order: Vec<PubKey32>,
    /// Visible coord set per identity (V[pk]), referencing immutable `entries_by_coord`
    pub spaces: HashMap<PubKey32, HashSet<Hash32>>,
    /// Global lookup of every registered item by coord
    pub entries_by_coord: HashMap<Hash32, SpaceEntry>,
    /// Delegations indexed by scope hash (D)
    pub delegations: HashMap<Hash32, Delegation>,
    /// Sequence number -> record_hash
    pub seq_to_hash: HashMap<i64, Hash32>,
    pub hash_to_seq: HashMap<Hash32, i64>,
    /// Idempotency table keyed by (scope_or_parent_scope, writer, key)
    pub idempotency: HashMap<(Hash32, PubKey32, String), IdempotencyRecord>,
    /// O(1) index: parent_scope -> union of delivered_refs from direct closed child delegations
    pub child_delivered_by_parent: HashMap<Hash32, HashSet<Hash32>>,
    /// O(1) index: scope -> coords directly registered in that scope, in ascending seq order
    pub entries_by_scope: HashMap<Hash32, Vec<Hash32>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OriginInScope {
    Internal,
    External,
}

impl OriginInScope {
    pub fn as_str(&self) -> &'static str {
        match self {
            OriginInScope::Internal => "internal",
            OriginInScope::External => "external",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GateView {
    pub scope: String,
    pub seq: i64,
    pub caller: String,
    pub status: String, // "pending" | "approved" | "rejected"
    pub instructions: Option<String>,
    pub input_refs: Vec<String>,
    pub delivered_refs: Vec<String>,
}

impl StateView {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_identity(&mut self, entry: IdentityEntry) {
        let pk = entry.pk;
        if !self.identities.contains_key(&pk) {
            self.identity_order.push(pk);
        }
        self.identities.insert(pk, entry);
    }

    pub fn identity_of(&self, pk: &PubKey32) -> Option<&IdentityEntry> {
        self.identities.get(pk)
    }

    pub fn role_of(&self, pk: &PubKey32) -> Option<Role> {
        self.identities.get(pk).map(|e| e.role)
    }

    pub fn label_of(&self, pk: &PubKey32) -> Option<&str> {
        self.identities.get(pk).and_then(|e| e.label.as_deref())
    }

    pub fn env_of(&self, pk: &PubKey32) -> Option<&EnvEntry> {
        self.identities.get(pk).and_then(|e| e.env.as_ref())
    }

    pub fn environments(&self) -> impl Iterator<Item = &EnvEntry> {
        self.identity_order
            .iter()
            .filter_map(|pk| self.identities.get(pk).and_then(|e| e.env.as_ref()))
    }

    /// Dynamic origin_in_scope per Spec 02 §4.
    pub fn origin_in_scope(entry: &SpaceEntry, scope: &Hash32, writer: &PubKey32) -> OriginInScope {
        if entry.author == *writer && entry.produced_in_scope == *scope {
            OriginInScope::Internal
        } else {
            OriginInScope::External
        }
    }

    /// Spec 02 §3 #4: union of delivered_refs from direct closed child delegations of `scope`.
    pub fn delivered_from_child_of(&self, scope: &Hash32) -> HashSet<Hash32> {
        self.child_delivered_by_parent
            .get(scope)
            .cloned()
            .unwrap_or_default()
    }

    /// O(1) membership check for delivered_refs from direct closed child delegations of `scope`.
    pub fn is_delivered_from_child_of(&self, scope: &Hash32, coord: &Hash32) -> bool {
        self.child_delivered_by_parent
            .get(scope)
            .is_some_and(|set| set.contains(coord))
    }

    /// Pure derived Human Gates view per Spec 02 §3.
    pub fn gates(&self) -> Vec<GateView> {
        let Some(boot) = &self.bootstrap else {
            return vec![];
        };
        let Some(gen) = self.genesis_hash else {
            return vec![];
        };
        let mut list: Vec<GateView> = self
            .delegations
            .values()
            .filter(|d| d.to == boot.human && d.scope != gen)
            .map(|d| {
                let status = match d.status {
                    DelegationStatus::Open => "pending".to_string(),
                    DelegationStatus::Closed => d
                        .gate_decision
                        .clone()
                        .unwrap_or_else(|| "approved".to_string()),
                };
                GateView {
                    scope: hex_encode(&d.scope),
                    seq: d.seq,
                    caller: hex_encode(&d.caller),
                    status,
                    instructions: d.instructions.clone(),
                    input_refs: d.input_refs.iter().map(|h| hex_encode(h)).collect(),
                    delivered_refs: d.delivered_refs.iter().map(|h| hex_encode(h)).collect(),
                }
            })
            .collect();
        list.sort_by_key(|g| g.seq);
        list
    }

    /// Check idempotency before status=="open" check (Spec 02 §2).
    pub fn check_idempotency(
        &self,
        scope_or_parent: Hash32,
        writer: PubKey32,
        key: &str,
        body_hash: &Hash32,
        refs: &[Hash32],
    ) -> Result<Option<(i64, Hash32)>> {
        if let Some(existing) = self
            .idempotency
            .get(&(scope_or_parent, writer, key.to_string()))
        {
            if existing.body_hash == *body_hash && existing.refs == refs {
                return Ok(Some((existing.seq, existing.record_hash)));
            }
            return Err(DdpError::IdempotencyConflict(format!(
                "idempotency_key '{key}' already used with different body or refs at #{}",
                existing.seq
            )));
        }
        Ok(None)
    }

    pub(crate) fn check_idempotency_unused(
        &self,
        scope: Hash32,
        writer: PubKey32,
        idempotency_key: &Option<String>,
    ) -> Result<()> {
        if let Some(key) = idempotency_key {
            let tuple = (scope, writer, key.clone());
            if self.idempotency.contains_key(&tuple) {
                return Err(DdpError::IdempotencyConflict(format!(
                    "duplicate idempotency_key '{key}' on chain"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn record_idempotency(
        &mut self,
        scope: Hash32,
        rec: &RecordRow,
        idempotency_key: &Option<String>,
    ) {
        if let Some(key) = idempotency_key {
            self.idempotency.insert(
                (scope, rec.writer, key.clone()),
                IdempotencyRecord {
                    seq: rec.seq,
                    record_hash: rec.record_hash,
                    body_hash: rec.body,
                    refs: rec.refs.clone(),
                },
            );
        }
    }

    /// Resolve a `#seq` shorthand or 64-hex hash into a record_hash.
    pub fn resolve_coord(&self, s: &str) -> Result<Hash32> {
        if let Some(num_str) = s.strip_prefix('#') {
            let seq: i64 = num_str
                .parse()
                .map_err(|_| DdpError::InvalidInput(format!("invalid #seq coord: {s}")))?;
            self.seq_to_hash
                .get(&seq)
                .copied()
                .ok_or_else(|| DdpError::InvalidInput(format!("unknown seq #{seq}")))
        } else {
            let h = decode_hex32(s)?;
            if !self.hash_to_seq.contains_key(&h) {
                return Err(DdpError::InvalidInput(format!("unknown record hash {s}")));
            }
            Ok(h)
        }
    }

    /// Resolve `env_profile` per Spec 05 §3.1 #5 deterministic fallback.
    pub fn resolve_env_profile(&self, profile: Option<&str>) -> Result<&EnvEntry> {
        let envs: Vec<&EnvEntry> = self.environments().collect();
        if envs.is_empty() {
            return Err(DdpError::InvalidInput(
                "no registered environment identities in chain".into(),
            ));
        }
        if let Some(p) = profile {
            return envs
                .into_iter()
                .find(|e| e.profile == p)
                .ok_or_else(|| DdpError::InvalidInput(format!("unknown env_profile '{p}'")));
        }
        if envs.len() == 1 {
            return Ok(envs[0]);
        }
        if let Some(first_genesis) = envs.into_iter().find(|e| e.from_genesis) {
            return Ok(first_genesis);
        }
        Err(DdpError::InvalidInput(
            "multiple environments registered and none in genesis bootstrap; specify env_profile explicitly".into(),
        ))
    }
}

/// Parse raw body JSON bytes into strict `Value` and typed `ParsedOp`.
pub fn parse_body_op(body_bytes: &[u8]) -> Result<(Value, ParsedOp)> {
    let val = parse_strict_json_object(body_bytes)?;
    let obj = val
        .as_object()
        .ok_or_else(|| DdpError::Layer2("body must be JSON object".into()))?;
    let op_str = obj
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DdpError::Layer2("missing string field 'op'".into()))?;

    let meta = obj
        .get("meta")
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    if !meta.is_object() {
        return Err(DdpError::Layer2("meta must be a JSON object".into()));
    }
    let meta_obj = meta.as_object().unwrap();

    let idempotency_key = match meta_obj.get("idempotency_key") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            validate_bounded_string(s, 256, "meta.idempotency_key")?;
            Some(s.clone())
        }
        _ => {
            return Err(DdpError::Layer2(
                "meta.idempotency_key must be a string".into(),
            ))
        }
    };

    let parsed = match op_str {
        "submit" => {
            let parent_scope = match obj.get("parent_scope") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(decode_hex32(s)?),
                _ => {
                    return Err(DdpError::Layer2(
                        "submit.parent_scope must be 64-hex string or null".into(),
                    ))
                }
            };
            let to_str = obj
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("submit missing 'to'".into()))?;
            let to = decode_hex32(to_str)?;
            validate_pubkey_strict(&to)?;

            let rule_arr = obj
                .get("rule")
                .and_then(|v| v.as_array())
                .ok_or_else(|| DdpError::Layer2("submit missing array 'rule'".into()))?;
            let mut rule = Vec::with_capacity(rule_arr.len());
            for r in rule_arr {
                let rs = r
                    .as_str()
                    .ok_or_else(|| DdpError::Layer2("rule entries must be strings".into()))?;
                validate_bounded_string(rs, 256, "rule[]")?;
                rule.push(rs.to_string());
            }

            let contract_val = obj
                .get("contract")
                .and_then(|v| v.as_object())
                .ok_or_else(|| DdpError::Layer2("submit missing object 'contract'".into()))?;
            let outputs_arr = contract_val
                .get("outputs")
                .and_then(|v| v.as_array())
                .ok_or_else(|| DdpError::Layer2("contract missing array 'outputs'".into()))?;
            let mut outputs = Vec::with_capacity(outputs_arr.len());
            for o in outputs_arr {
                let os = o
                    .as_str()
                    .ok_or_else(|| DdpError::Layer2("contract.outputs[] must be string".into()))?;
                validate_bounded_string(os, 256, "contract.outputs[]")?;
                outputs.push(os.to_string());
            }
            let required_arr = contract_val
                .get("required")
                .and_then(|v| v.as_array())
                .ok_or_else(|| DdpError::Layer2("contract missing array 'required'".into()))?;
            let mut required = Vec::with_capacity(required_arr.len());
            for r in required_arr {
                let rs = r
                    .as_str()
                    .ok_or_else(|| DdpError::Layer2("contract.required[] must be string".into()))?;
                validate_safe_relpath(rs)?;
                required.push(rs.to_string());
            }
            let allow_passthrough = contract_val
                .get("allow_passthrough")
                .and_then(|v| v.as_bool())
                .ok_or_else(|| {
                    DdpError::Layer2("contract missing bool 'allow_passthrough'".into())
                })?;

            ParsedOp::Submit {
                parent_scope,
                to,
                rule,
                contract: Contract {
                    outputs,
                    required,
                    allow_passthrough,
                },
                meta,
                idempotency_key,
            }
        }
        "register" => {
            let scope_str = obj
                .get("scope")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("register missing 'scope'".into()))?;
            let scope = decode_hex32(scope_str)?;
            let kind = obj
                .get("kind")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("register missing 'kind'".into()))?;
            validate_bounded_string(kind, 64, "register.kind")?;

            let item_obj = obj
                .get("item")
                .and_then(|v| v.as_object())
                .ok_or_else(|| DdpError::Layer2("register missing object 'item'".into()))?;
            let name = item_obj
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("item missing 'name'".into()))?;
            validate_safe_relpath(name)?;
            let hash_str = item_obj
                .get("hash")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("item missing 'hash'".into()))?;
            let _ = decode_hex32(hash_str)?;
            let size = item_obj
                .get("size")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| DdpError::Layer2("item missing non-negative 'size'".into()))?;
            let mime = item_obj
                .get("mime")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("item missing 'mime'".into()))?;
            validate_bounded_string(mime, 128, "item.mime")?;

            let external = match item_obj.get("external") {
                None | Some(Value::Null) => None,
                Some(Value::Object(eobj)) => {
                    let source = eobj.get("source").and_then(|v| v.as_str()).ok_or_else(|| {
                        DdpError::Layer2("item.external missing non-empty 'source'".into())
                    })?;
                    validate_bounded_string(source, 1024, "item.external.source")?;
                    let note = match eobj.get("note") {
                        None | Some(Value::Null) => None,
                        Some(Value::String(ns)) => {
                            validate_bounded_string(ns, 1024, "item.external.note")?;
                            Some(ns.clone())
                        }
                        _ => {
                            return Err(DdpError::Layer2(
                                "item.external.note must be string".into(),
                            ))
                        }
                    };
                    Some(ExternalPointer {
                        source: source.to_string(),
                        note,
                    })
                }
                _ => {
                    return Err(DdpError::Layer2(
                        "item.external must be null or object".into(),
                    ))
                }
            };

            ParsedOp::Register {
                scope,
                kind: kind.to_string(),
                item: Item {
                    name: name.to_string(),
                    hash: hash_str.to_string(),
                    size,
                    mime: mime.to_string(),
                    external,
                },
                meta,
                idempotency_key,
            }
        }
        "deliver" => {
            let scope_str = obj
                .get("scope")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DdpError::Layer2("deliver missing 'scope'".into()))?;
            let scope = decode_hex32(scope_str)?;
            let gate_decision = match meta_obj.get("gate_decision") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => Some(s.clone()),
                _ => {
                    return Err(DdpError::Layer2(
                        "deliver.meta.gate_decision must be string".into(),
                    ))
                }
            };
            ParsedOp::Deliver {
                scope,
                meta,
                gate_decision,
                idempotency_key,
            }
        }
        other => {
            return Err(DdpError::Layer2(format!("unknown op '{other}'")));
        }
    };

    Ok((val, parsed))
}

/// Validate and apply one record to `StateView` per Spec 02.
/// `allow_empty_register_refs`: true if Layer 3a `[predecessors].allow_empty = true` for `scope.rule`.
/// `verify_blobs`: when Some((conn, blobs_dir)), verifies controlled `item.hash` exists in `blobs`
/// with matching SHA-256 and exact length.
fn parse_optional_label(
    obj: &serde_json::Map<String, Value>,
    key: &str,
    field_name: &str,
) -> Result<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            validate_bounded_string(s, 128, field_name)?;
            if s.trim().is_empty() {
                return Err(DdpError::Layer2(format!(
                    "{field_name} must not be empty or whitespace-only"
                )));
            }
            Ok(Some(s.clone()))
        }
        _ => Err(DdpError::Layer2(format!("{field_name} must be string"))),
    }
}

pub fn validate_and_apply_layer2(
    state: &mut StateView,
    rec: &RecordRow,
    op: &ParsedOp,
    allow_empty_register_refs: bool,
    verify_blobs: Option<(&Connection, Option<&Path>)>,
) -> Result<()> {
    validate_and_apply_layer2_with_hook(
        state,
        rec,
        op,
        allow_empty_register_refs,
        verify_blobs,
        |_| Ok(()),
    )
}

/// Validate Layer 2 on `state`, invoke `after_l2_validate(&state)` on the unmodified pre-state
/// (e.g. Layer 3 checkers), and only then mutate `state` in place — avoiding O(N) StateView clones.
pub(crate) fn validate_and_apply_layer2_with_hook<F>(
    state: &mut StateView,
    rec: &RecordRow,
    op: &ParsedOp,
    allow_empty_register_refs: bool,
    verify_blobs: Option<(&Connection, Option<&Path>)>,
    after_l2_validate: F,
) -> Result<()>
where
    F: FnOnce(&StateView) -> Result<()>,
{
    match op {
        ParsedOp::Submit {
            parent_scope,
            to,
            rule,
            contract,
            meta,
            idempotency_key,
        } => {
            let meta_obj = meta.as_object().unwrap();

            // Contract satisfiability (Spec 02 §2.1 #3)
            for req in &contract.required {
                if !contract.outputs.iter().any(|pat| glob_match(pat, req)) {
                    return Err(DdpError::Layer2(format!(
                        "contract.required '{req}' is not matched by any pattern in contract.outputs"
                    )));
                }
            }

            if rec.seq == 1 {
                if !rec.refs.is_empty() {
                    return Err(DdpError::Layer2(
                        "genesis record must have refs == []".into(),
                    ));
                }
                if parent_scope.is_some() {
                    return Err(DdpError::Layer2(
                        "genesis record must omit parent_scope".into(),
                    ));
                }
                if !rule.is_empty() {
                    return Err(DdpError::Layer2(
                        "genesis record must have rule == []".into(),
                    ));
                }
                let chain_id = meta_obj
                    .get("chain_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| DdpError::Layer2("genesis missing meta.chain_id".into()))?;
                validate_bounded_string(chain_id, 256, "meta.chain_id")?;

                let boot_obj = meta_obj
                    .get("bootstrap")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| DdpError::Layer2("genesis missing meta.bootstrap".into()))?;
                let human = decode_hex32(
                    boot_obj
                        .get("human")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| DdpError::Layer2("bootstrap missing human".into()))?,
                )?;
                let host = decode_hex32(
                    boot_obj
                        .get("host")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| DdpError::Layer2("bootstrap missing host".into()))?,
                )?;
                validate_pubkey_strict(&human)?;
                validate_pubkey_strict(&host)?;
                if human == host {
                    return Err(DdpError::Layer2(
                        "bootstrap human and host public keys must be distinct".into(),
                    ));
                }
                if rec.writer != host {
                    return Err(DdpError::Layer2(
                        "genesis writer must equal bootstrap.host".into(),
                    ));
                }
                if *to != human {
                    return Err(DdpError::Layer2(
                        "genesis to must equal bootstrap.human".into(),
                    ));
                }

                let mut seen_pks: HashSet<PubKey32> = [human, host].into_iter().collect();
                let mut seen_profiles: HashSet<String> = HashSet::new();
                let mut env_entries = Vec::new();
                if let Some(envs_val) = boot_obj.get("environments") {
                    let envs_arr = envs_val.as_array().ok_or_else(|| {
                        DdpError::Layer2("bootstrap.environments must be an array".into())
                    })?;
                    for ev in envs_arr {
                        let eobj = ev.as_object().ok_or_else(|| {
                            DdpError::Layer2("bootstrap.environments[] must be object".into())
                        })?;
                        let profile =
                            eobj.get("profile")
                                .and_then(|v| v.as_str())
                                .ok_or_else(|| {
                                    DdpError::Layer2("environment missing profile".into())
                                })?;
                        validate_bounded_string(profile, 256, "environment.profile")?;
                        if !seen_profiles.insert(profile.to_string()) {
                            return Err(DdpError::Layer2(format!(
                                "duplicate bootstrap environment profile '{profile}'"
                            )));
                        }
                        let pk =
                            decode_hex32(eobj.get("pk").and_then(|v| v.as_str()).ok_or_else(
                                || DdpError::Layer2("environment missing pk".into()),
                            )?)?;
                        validate_pubkey_strict(&pk)?;
                        if !seen_pks.insert(pk) {
                            return Err(DdpError::Layer2(
                                "bootstrap public keys must be pairwise distinct".into(),
                            ));
                        }
                        let tcb_claim = eobj
                            .get("tcb_claim")
                            .and_then(|v| v.as_str())
                            .unwrap_or("dev-same-uid");
                        validate_bounded_string(tcb_claim, 256, "environment.tcb_claim")?;
                        env_entries.push(EnvEntry {
                            profile: profile.to_string(),
                            pk,
                            tcb_claim: tcb_claim.to_string(),
                            from_genesis: true,
                        });
                    }
                }

                let pins_obj = meta_obj
                    .get("rule_pins")
                    .and_then(|v| v.as_object())
                    .ok_or_else(|| DdpError::Layer2("genesis missing meta.rule_pins".into()))?;
                let mut rule_pins = BTreeMap::new();
                for (k, v) in pins_obj {
                    validate_bounded_string(k, 256, "rule_pins key")?;
                    let vs = v.as_str().ok_or_else(|| {
                        DdpError::Layer2("rule_pins values must be 64-hex sha256 strings".into())
                    })?;
                    let _ = decode_hex32(vs)?;
                    rule_pins.insert(k.clone(), vs.to_string());
                }

                let host_label =
                    parse_optional_label(boot_obj, "host_label", "bootstrap.host_label")?;
                let human_label =
                    parse_optional_label(boot_obj, "human_label", "bootstrap.human_label")?;

                after_l2_validate(&*state)?;

                // Apply genesis state
                state.bootstrap = Some(BootstrapInfo {
                    chain_id: chain_id.to_string(),
                    human,
                    host,
                });
                state.genesis_hash = Some(rec.record_hash);
                state.insert_identity(IdentityEntry {
                    pk: host,
                    role: Role::Host,
                    label: host_label,
                    env: None,
                });
                state.insert_identity(IdentityEntry {
                    pk: human,
                    role: Role::Human,
                    label: human_label,
                    env: None,
                });
                for e in env_entries {
                    let lbl = Some(e.profile.clone());
                    state.insert_identity(IdentityEntry {
                        pk: e.pk,
                        role: Role::Environment,
                        label: lbl,
                        env: Some(e),
                    });
                }

                if let Some(key) = idempotency_key {
                    let tuple = (rec.record_hash, rec.writer, key.clone());
                    if state.idempotency.contains_key(&tuple) {
                        return Err(DdpError::IdempotencyConflict(
                            "duplicate genesis idempotency_key".into(),
                        ));
                    }
                    state.idempotency.insert(
                        tuple,
                        IdempotencyRecord {
                            seq: rec.seq,
                            record_hash: rec.record_hash,
                            body_hash: rec.body,
                            refs: rec.refs.clone(),
                        },
                    );
                }

                state.delegations.insert(
                    rec.record_hash,
                    Delegation {
                        scope: rec.record_hash,
                        seq: rec.seq,
                        parent_scope: None,
                        caller: rec.writer,
                        to: *to,
                        input_refs: vec![],
                        rule: vec![],
                        rule_pins,
                        contract: contract.clone(),
                        status: DelegationStatus::Open,
                        delivered_refs: vec![],
                        gate_decision: None,
                        instructions: meta_obj
                            .get("instructions")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string()),
                    },
                );
                state.seq_to_hash.insert(rec.seq, rec.record_hash);
                state.hash_to_seq.insert(rec.record_hash, rec.seq);
                return Ok(());
            }

            // Non-genesis submit (seq > 1)
            let genesis_hash = state
                .genesis_hash
                .ok_or_else(|| DdpError::Layer2("missing genesis record".into()))?;
            let writer_role = state.role_of(&rec.writer).ok_or_else(|| {
                DdpError::Layer2("submit writer is not registered in identity table I".into())
            })?;
            if rec.writer == *to {
                return Err(DdpError::Layer2("submit writer must not equal to".into()));
            }

            let is_privileged = matches!(writer_role, Role::Host | Role::Human);

            // Role binding check
            let mut new_identity_to_insert: Option<IdentityEntry> = None;
            let to_role = if let Some(existing) = state.identity_of(to) {
                let existing_role = existing.role;
                if let Some(declared_val) = meta_obj.get("to_role") {
                    if !declared_val.is_null() {
                        let declared_str = declared_val.as_str().ok_or_else(|| {
                            DdpError::Layer2("meta.to_role must be string".into())
                        })?;
                        let declared = Role::parse_str(declared_str)?;
                        if declared != existing_role {
                            return Err(DdpError::Layer2(format!(
                                "conflicting meta.to_role '{}', existing role is '{}'",
                                declared.as_str(),
                                existing_role.as_str()
                            )));
                        }
                    }
                }
                if let Some(declared_label) =
                    parse_optional_label(meta_obj, "to_label", "meta.to_label")?
                {
                    if existing.label.as_deref() != Some(declared_label.as_str()) {
                        return Err(DdpError::Layer2(format!(
                            "conflicting meta.to_label '{}', existing label is {:?}",
                            declared_label, existing.label
                        )));
                    }
                }
                existing_role
            } else {
                let declared_str = meta_obj
                    .get("to_role")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DdpError::Layer2(
                            "introducing new public key requires explicit meta.to_role ('agent' or 'environment')"
                                .into(),
                        )
                    })?;
                let declared = Role::parse_str(declared_str)?;
                let to_label = parse_optional_label(meta_obj, "to_label", "meta.to_label")?;
                match declared {
                    Role::Agent => {
                        new_identity_to_insert = Some(IdentityEntry {
                            pk: *to,
                            role: Role::Agent,
                            label: to_label,
                            env: None,
                        });
                    }
                    Role::Environment => {
                        if !is_privileged {
                            return Err(DdpError::Layer2(
                                "only host or human may introduce an environment public key".into(),
                            ));
                        }
                        let env_profile = meta_obj
                            .get("env_profile")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                DdpError::Layer2(
                                    "introducing environment requires non-empty meta.env_profile"
                                        .into(),
                                )
                            })?;
                        validate_bounded_string(env_profile, 256, "meta.env_profile")?;
                        if state.environments().any(|e| e.profile == env_profile) {
                            return Err(DdpError::Layer2(format!(
                                "duplicate env_profile '{env_profile}'"
                            )));
                        }
                        let tcb_claim = match meta_obj.get("tcb_claim") {
                            None | Some(Value::Null) => "dev-same-uid".to_string(),
                            Some(Value::String(s)) => {
                                validate_bounded_string(s, 256, "meta.tcb_claim")?;
                                s.clone()
                            }
                            _ => {
                                return Err(DdpError::Layer2(
                                    "meta.tcb_claim must be string".into(),
                                ))
                            }
                        };
                        new_identity_to_insert = Some(IdentityEntry {
                            pk: *to,
                            role: Role::Environment,
                            label: to_label.or_else(|| Some(env_profile.to_string())),
                            env: Some(EnvEntry {
                                profile: env_profile.to_string(),
                                pk: *to,
                                tcb_claim,
                                from_genesis: false,
                            }),
                        });
                    }
                    Role::Host | Role::Human => {
                        return Err(DdpError::Layer2(
                            "cannot introduce new host or human role after genesis".into(),
                        ));
                    }
                }
                declared
            };

            // Effective parent scope
            let eff_parent = match parent_scope {
                None => {
                    if !is_privileged {
                        return Err(DdpError::Layer2(
                            "only host or human may omit parent_scope".into(),
                        ));
                    }
                    genesis_hash
                }
                Some(ps) => *ps,
            };

            state.check_idempotency_unused(eff_parent, rec.writer, idempotency_key)?;

            let parent_del = state.delegations.get(&eff_parent).ok_or_else(|| {
                DdpError::Layer2("parent_scope does not exist in delegations".into())
            })?;
            if parent_del.status != DelegationStatus::Open {
                return Err(DdpError::Layer2("parent_scope is already closed".into()));
            }
            if parent_scope.is_some() && !is_privileged && rec.writer != parent_del.to {
                return Err(DdpError::Layer2(
                    "non-privileged submit writer must equal parent_scope.to".into(),
                ));
            }

            // Inherit rule_pins monotonically
            let mut eff_pins = parent_del.rule_pins.clone();
            if let Some(extra_pins_val) = meta_obj.get("rule_pins") {
                if !extra_pins_val.is_null() {
                    let extra_obj = extra_pins_val.as_object().ok_or_else(|| {
                        DdpError::Layer2("meta.rule_pins must be an object".into())
                    })?;
                    for (k, v) in extra_obj {
                        validate_bounded_string(k, 256, "meta.rule_pins key")?;
                        let vs = v.as_str().ok_or_else(|| {
                            DdpError::Layer2("meta.rule_pins values must be 64-hex sha256".into())
                        })?;
                        let _ = decode_hex32(vs)?;
                        if eff_pins.contains_key(k) {
                            return Err(DdpError::Layer2(format!(
                                "meta.rule_pins cannot overwrite ancestor pin '{k}'"
                            )));
                        }
                        eff_pins.insert(k.clone(), vs.to_string());
                    }
                }
            }

            for rname in rule {
                if !eff_pins.contains_key(rname) {
                    return Err(DdpError::Layer2(format!(
                        "rule '{rname}' is not pinned in effective rule_pins"
                    )));
                }
            }

            // Monotonic rule inheritance + 2 built-in controlled transitions (Spec 02 §2.1 #2)
            if !is_privileged {
                let human_gate_exempt = to_role == Role::Human && rule.is_empty();
                let env_exec_exempt =
                    to_role == Role::Environment && rule.len() == 1 && rule[0] == "execution";
                if !human_gate_exempt && !env_exec_exempt {
                    for parent_r in &parent_del.rule {
                        if !rule.contains(parent_r) {
                            return Err(DdpError::Layer2(format!(
                                "child submit must inherit parent rule '{parent_r}'"
                            )));
                        }
                    }
                }
                if !parent_del.contract.allow_passthrough && contract.allow_passthrough {
                    return Err(DdpError::Layer2(
                        "child submit cannot enable allow_passthrough when parent has allow_passthrough=false"
                            .into(),
                    ));
                }
            }

            // Input handoff visibility & scope isolation
            let writer_space = state.spaces.get(&rec.writer);
            for r in &rec.refs {
                let visible = writer_space.is_some_and(|sp| sp.contains(r));
                let entry = if visible {
                    state.entries_by_coord.get(r)
                } else {
                    None
                }
                .ok_or_else(|| {
                    DdpError::Layer2(format!(
                        "submit ref {} is not visible in writer space",
                        hex_encode(r)
                    ))
                })?;
                if parent_scope.is_some() {
                    let in_parent = entry.produced_in_scope == eff_parent
                        || parent_del.input_refs.binary_search(r).is_ok()
                        || state.is_delivered_from_child_of(&eff_parent, r);
                    if !in_parent {
                        return Err(DdpError::Layer2(format!(
                            "submit ref {} does not belong to parent_scope",
                            hex_encode(r)
                        )));
                    }
                }
            }

            after_l2_validate(&*state)?;

            // Apply mutations
            if let Some(entry) = new_identity_to_insert {
                state.insert_identity(entry);
            }
            state.record_idempotency(eff_parent, rec, idempotency_key);
            let to_space = state.spaces.entry(*to).or_default();
            to_space.extend(rec.refs.iter().copied());
            state.delegations.insert(
                rec.record_hash,
                Delegation {
                    scope: rec.record_hash,
                    seq: rec.seq,
                    parent_scope: Some(eff_parent),
                    caller: rec.writer,
                    to: *to,
                    input_refs: rec.refs.clone(),
                    rule: rule.clone(),
                    rule_pins: eff_pins,
                    contract: contract.clone(),
                    status: DelegationStatus::Open,
                    delivered_refs: vec![],
                    gate_decision: None,
                    instructions: meta_obj
                        .get("instructions")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                },
            );
            state.seq_to_hash.insert(rec.seq, rec.record_hash);
            state.hash_to_seq.insert(rec.record_hash, rec.seq);
            Ok(())
        }

        ParsedOp::Register {
            scope,
            kind,
            item,
            idempotency_key,
            ..
        } => {
            if rec.seq == 1 {
                return Err(DdpError::Layer2(
                    "genesis record must be op='submit'".into(),
                ));
            }
            let genesis_hash = state
                .genesis_hash
                .ok_or_else(|| DdpError::Layer2("missing genesis record".into()))?;

            state.check_idempotency_unused(*scope, rec.writer, idempotency_key)?;

            let del = state
                .delegations
                .get(scope)
                .ok_or_else(|| DdpError::Layer2("register scope does not exist".into()))?;
            if del.status != DelegationStatus::Open {
                return Err(DdpError::Layer2("register scope is already closed".into()));
            }
            if rec.writer != del.to {
                return Err(DdpError::Layer2(
                    "register writer must equal scope.to".into(),
                ));
            }

            // Controlled item blob integrity check
            if item.external.is_none() {
                if let Some((conn, blobs_dir)) = verify_blobs {
                    let ih = decode_hex32(&item.hash)?;
                    let actual_size = verify_blob_exists_and_hash(conn, blobs_dir, &ih)?;
                    if actual_size != item.size {
                        return Err(DdpError::Layer2(format!(
                            "item '{}' size mismatch: declared {}, actual {}",
                            item.name, item.size, actual_size
                        )));
                    }
                }
            }

            // Empty refs check (Spec 02 §2.2)
            if rec.refs.is_empty() {
                let empty_allowed =
                    *scope == genesis_hash || del.rule.is_empty() || allow_empty_register_refs;
                if !empty_allowed {
                    return Err(DdpError::Layer2(
                        "register refs cannot be empty unless scope==#1, scope.rule==[], or rule sets allow_empty=true"
                            .into(),
                    ));
                }
            }

            // Predecessor visibility & scope isolation
            let writer_space = state.spaces.get(&rec.writer);
            for r in &rec.refs {
                let entry = if writer_space.is_some_and(|sp| sp.contains(r)) {
                    state.entries_by_coord.get(r)
                } else {
                    None
                }
                .ok_or_else(|| {
                    DdpError::Layer2(format!(
                        "register ref {} is not visible in writer space",
                        hex_encode(r)
                    ))
                })?;
                let in_scope = entry.produced_in_scope == *scope
                    || del.input_refs.binary_search(r).is_ok()
                    || state.is_delivered_from_child_of(scope, r);
                if !in_scope {
                    return Err(DdpError::Layer2(format!(
                        "register ref {} does not belong to current scope",
                        hex_encode(r)
                    )));
                }
            }

            after_l2_validate(&*state)?;

            // Apply mutations
            state.record_idempotency(*scope, rec, idempotency_key);
            let entry = SpaceEntry {
                coord: rec.record_hash,
                seq: rec.seq,
                author: rec.writer,
                produced_in_scope: *scope,
                kind: kind.clone(),
                item: item.clone(),
            };
            state
                .spaces
                .entry(rec.writer)
                .or_default()
                .insert(rec.record_hash);
            state.entries_by_coord.insert(rec.record_hash, entry);
            state
                .entries_by_scope
                .entry(*scope)
                .or_default()
                .push(rec.record_hash);
            state.seq_to_hash.insert(rec.seq, rec.record_hash);
            state.hash_to_seq.insert(rec.record_hash, rec.seq);
            Ok(())
        }

        ParsedOp::Deliver {
            scope,
            gate_decision,
            idempotency_key,
            ..
        } => {
            if rec.seq == 1 {
                return Err(DdpError::Layer2(
                    "genesis record must be op='submit'".into(),
                ));
            }
            let genesis_hash = state
                .genesis_hash
                .ok_or_else(|| DdpError::Layer2("missing genesis record".into()))?;
            if *scope == genesis_hash {
                return Err(DdpError::Layer2(
                    "genesis bootstrap delegation #1 cannot be closed".into(),
                ));
            }

            state.check_idempotency_unused(*scope, rec.writer, idempotency_key)?;

            let del = state
                .delegations
                .get(scope)
                .ok_or_else(|| DdpError::Layer2("deliver scope does not exist".into()))?;
            if del.status != DelegationStatus::Open {
                return Err(DdpError::Layer2("deliver scope is already closed".into()));
            }
            if rec.writer != del.to {
                return Err(DdpError::Layer2(
                    "deliver writer must equal scope.to".into(),
                ));
            }
            let del_caller = del.caller;

            let is_human_gate =
                state.role_of(&del.to) == Some(Role::Human) && *scope != genesis_hash;
            if is_human_gate {
                match gate_decision.as_deref() {
                    Some("approved") | Some("rejected") => {}
                    _ => {
                        return Err(DdpError::Layer2(
                            "human gate deliver MUST include meta.gate_decision in {'approved', 'rejected'}"
                                .into(),
                        ));
                    }
                }
            }
            let is_human_rejected = is_human_gate && gate_decision.as_deref() == Some("rejected");

            let writer_space = state.spaces.get(&rec.writer);
            let mut delivered_names: HashSet<&str> = HashSet::with_capacity(rec.refs.len());

            for r in &rec.refs {
                let entry = if writer_space.is_some_and(|sp| sp.contains(r)) {
                    state.entries_by_coord.get(r)
                } else {
                    None
                }
                .ok_or_else(|| {
                    DdpError::Layer2(format!(
                        "deliver ref {} is not visible in writer space",
                        hex_encode(r)
                    ))
                })?;

                let is_new =
                    entry.produced_in_scope == *scope || state.is_delivered_from_child_of(scope, r);
                let is_input = del.input_refs.binary_search(r).is_ok();
                if !del.contract.allow_passthrough {
                    if !(is_new && !is_input) {
                        return Err(DdpError::Layer2(format!(
                            "deliver ref {} violates allow_passthrough=false (cannot return parent input or foreign scope item)",
                            hex_encode(r)
                        )));
                    }
                } else if !(is_new || is_input) {
                    return Err(DdpError::Layer2(format!(
                        "deliver ref {} does not belong to current scope",
                        hex_encode(r)
                    )));
                }

                if !delivered_names.insert(entry.item.name.as_str()) {
                    return Err(DdpError::Layer2(format!(
                        "duplicate item.name '{}' in deliver.refs",
                        entry.item.name
                    )));
                }

                if !is_human_rejected {
                    let matched = del
                        .contract
                        .outputs
                        .iter()
                        .any(|pat| glob_match(pat, &entry.item.name));
                    if !matched {
                        return Err(DdpError::Layer2(format!(
                            "deliver item '{}' does not match contract.outputs",
                            entry.item.name
                        )));
                    }
                }
            }

            if !is_human_rejected {
                for req in &del.contract.required {
                    if !delivered_names.contains(req.as_str()) {
                        return Err(DdpError::Layer2(format!(
                            "deliver missing required contract item '{req}'"
                        )));
                    }
                }
            }

            after_l2_validate(&*state)?;

            // Apply mutations
            state.record_idempotency(*scope, rec, idempotency_key);
            let caller_space = state.spaces.entry(del_caller).or_default();
            caller_space.extend(rec.refs.iter().copied());
            let parent_opt = {
                let d_mut = state.delegations.get_mut(scope).unwrap();
                d_mut.status = DelegationStatus::Closed;
                d_mut.delivered_refs = rec.refs.clone();
                d_mut.gate_decision = gate_decision.clone();
                d_mut.parent_scope
            };
            if let Some(parent) = parent_opt {
                state
                    .child_delivered_by_parent
                    .entry(parent)
                    .or_default()
                    .extend(rec.refs.iter().copied());
            }
            state.seq_to_hash.insert(rec.seq, rec.record_hash);
            state.hash_to_seq.insert(rec.record_hash, rec.seq);
            Ok(())
        }
    }
}

/// Helper: determine whether a candidate record is a Human Gate `rejected` delivery (Spec 02 §2.3 #3 & Spec 03 §1).
pub(crate) fn is_human_gate_rejected(state: &StateView, op: &ParsedOp) -> bool {
    let ParsedOp::Deliver {
        scope,
        gate_decision,
        ..
    } = op
    else {
        return false;
    };
    if gate_decision.as_deref() != Some("rejected") {
        return false;
    }
    let Some(gen) = state.genesis_hash else {
        return false;
    };
    if *scope == gen {
        return false;
    }
    state
        .delegations
        .get(scope)
        .map(|d| state.role_of(&d.to) == Some(Role::Human))
        .unwrap_or(false)
}
