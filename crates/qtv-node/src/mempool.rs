// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::collections::HashSet;
use std::thread;

use qtv_tx::Wrapper;

use crate::execution::{transfer_amount, TRANSFER_METER};
use crate::fee::FeeParams;
use crate::ledger::{Account, Ledger};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reject {
    UnknownSender,
    UnsupportedScheme,
    BadSignature,
    BadNonce { expected: u64, got: u64 },
    BadCall,
    SelfTransfer,
    ZeroTransfer,
    MeterLimitTooLow,
    FeeTooLow,
    InsufficientFunds,
    WrongChain,
    PoolFull,
    SenderQueueFull,
    RateLimited,
}

pub fn chain_ok(wrapper: &Wrapper, fee_params: &FeeParams) -> bool {
    wrapper.body().chain_id() == fee_params.chain_id && qtv_tx::addresses_parse(wrapper.body())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admitted {
    Fresh,
    Known,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferPlan {
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub fee: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyHint {
    pub public_key: Vec<u8>,
    pub ok: bool,
}

fn verified(wrapper: &Wrapper, public_key: &[u8], hint: Option<&VerifyHint>) -> bool {
    if let Some(hint) = hint {
        if !public_key.is_empty() && hint.public_key == public_key {
            return hint.ok;
        }
    }
    crate::sigcache::verify(wrapper, public_key)
}

pub fn validate(
    wrapper: &Wrapper,
    ledger: &Ledger,
    fee_params: &FeeParams,
) -> Result<TransferPlan, Reject> {
    let sender = ledger.account(wrapper.body().sender());
    let plan = plan_from_account(wrapper, &sender, fee_params)?;
    enforce_balance_lock(ledger, wrapper.body().sender(), &sender, &plan)?;
    Ok(plan)
}

pub fn validate_verified(
    wrapper: &Wrapper,
    ledger: &Ledger,
    fee_params: &FeeParams,
    signature_ok: bool,
) -> Result<TransferPlan, Reject> {
    let sender = ledger.account(wrapper.body().sender());
    let plan = plan_verified(wrapper, &sender, fee_params, signature_ok)?;
    enforce_balance_lock(ledger, wrapper.body().sender(), &sender, &plan)?;
    Ok(plan)
}

fn enforce_balance_lock(
    ledger: &Ledger,
    sender_address: &str,
    sender: &Account,
    plan: &TransferPlan,
) -> Result<(), Reject> {
    let locked = ledger.locked_balance(sender_address);
    if locked == 0 {
        return Ok(());
    }
    let debit = plan.amount.saturating_add(plan.fee);
    if sender.balance.saturating_sub(locked) < debit {
        return Err(Reject::InsufficientFunds);
    }
    Ok(())
}

pub fn plan_from_account(
    wrapper: &Wrapper,
    account: &Account,
    fee_params: &FeeParams,
) -> Result<TransferPlan, Reject> {
    if !account.has_key() {
        return Err(Reject::UnknownSender);
    }
    if !qtv_tx::scheme_supported(wrapper.scheme()) {
        return Err(Reject::UnsupportedScheme);
    }
    let plan = plan_from_account_checks(wrapper, account, fee_params)?;
    if !crate::sigcache::verify(wrapper, &account.public_key) {
        return Err(Reject::BadSignature);
    }
    Ok(plan)
}

pub fn plan_verified(
    wrapper: &Wrapper,
    account: &Account,
    fee_params: &FeeParams,
    signature_ok: bool,
) -> Result<TransferPlan, Reject> {
    if !qtv_tx::scheme_supported(wrapper.scheme()) {
        return Err(Reject::UnsupportedScheme);
    }
    if !signature_ok {
        return Err(Reject::BadSignature);
    }
    plan_from_account_checks(wrapper, account, fee_params)
}

fn zero_value_target(recipient: &str) -> bool {
    #[cfg(test)]
    if recipient == crate::ledger::fault_probe_address() {
        return true;
    }
    [
        crate::ledger::stake_claim_address(),
        crate::ledger::vesting_claim_address(),
        crate::ledger::stake_exit_address(),
        crate::ledger::stake_withdraw_address(),
        crate::ledger::bridge_freeze_address(),
        crate::ledger::bridge_unfreeze_address(),
    ]
    .iter()
    .any(|system| system == recipient)
}

pub const MAX_TX_BYTES: usize = 256 * 1024;

const FIXED_FIELD_SLACK: usize = 1024;

fn variable_bytes(wrapper: &Wrapper) -> usize {
    let body = wrapper.body();
    body.call()
        .args()
        .len()
        .saturating_add(wrapper.signature().len())
        .saturating_add(body.sender().len())
        .saturating_add(body.call().target().len())
}

pub fn size_bound(wrapper: &Wrapper) -> usize {
    variable_bytes(wrapper).saturating_add(FIXED_FIELD_SLACK)
}

pub fn oversized(wrapper: &Wrapper) -> bool {
    let variable = variable_bytes(wrapper);
    if variable > MAX_TX_BYTES {
        return true;
    }
    if variable.saturating_add(FIXED_FIELD_SLACK) <= MAX_TX_BYTES {
        return false;
    }
    qtv_codec::to_bytes(wrapper).len() > MAX_TX_BYTES
}

pub(crate) fn canonical_address(address: &str) -> bool {
    match qtv_idfmt::parse_address(address) {
        Ok(payload) if payload.len() == qtv_idfmt::DIGEST_LEN => {
            qtv_idfmt::render_address(&payload).ok().as_deref() == Some(address)
        }
        _ => false,
    }
}

fn plan_from_account_checks(
    wrapper: &Wrapper,
    account: &Account,
    fee_params: &FeeParams,
) -> Result<TransferPlan, Reject> {
    let body = wrapper.body();
    let sender = body.sender().to_string();

    if !chain_ok(wrapper, fee_params) {
        return Err(Reject::WrongChain);
    }

    if body.is_call() {
        return Err(Reject::BadCall);
    }

    if body.nonce() != account.nonce {
        return Err(Reject::BadNonce {
            expected: account.nonce,
            got: body.nonce(),
        });
    }

    if !canonical_address(&sender) {
        return Err(Reject::UnknownSender);
    }
    let amount = transfer_amount(body.call()).ok_or(Reject::BadCall)?;
    let recipient = body.call().target().to_string();
    if !canonical_address(&recipient) {
        return Err(Reject::BadCall);
    }
    if recipient == sender {
        return Err(Reject::SelfTransfer);
    }
    if crate::ledger::state_key(&sender) == crate::ledger::state_key(&recipient) {
        return Err(Reject::SelfTransfer);
    }
    if amount == 0 && !zero_value_target(&recipient) {
        return Err(Reject::ZeroTransfer);
    }
    if body.meter_limit() < TRANSFER_METER {
        return Err(Reject::MeterLimitTooLow);
    }

    let floor = fee_params.transfer_fee();
    if body.fee() < u128::from(floor) {
        return Err(Reject::FeeTooLow);
    }
    let ceiling = fee_params.ceiling_fee();
    let charged = u64::try_from(body.fee().min(u128::from(ceiling))).unwrap_or(ceiling);
    let debit = amount
        .checked_add(charged)
        .ok_or(Reject::InsufficientFunds)?;
    if account.balance < debit {
        return Err(Reject::InsufficientFunds);
    }

    Ok(TransferPlan {
        sender,
        recipient,
        amount,
        fee: charged,
    })
}

fn sender_barred(ledger: &Ledger, wrapper: &Wrapper) -> bool {
    let sender = wrapper.body().sender();
    ledger.is_blacklisted(sender)
        || (ledger.is_frozen(sender)
            && wrapper.body().call().target() != crate::ledger::gov_system_address())
}

fn sender_prevalidated(wrapper: &Wrapper, account: &Account, fee_params: &FeeParams) -> bool {
    let body = wrapper.body();
    if body.nonce() != account.nonce {
        return false;
    }
    if body.fee() < u128::from(fee_params.transfer_fee()) {
        return false;
    }
    let charged = u64::try_from(body.fee().min(u128::from(fee_params.ceiling_fee())))
        .unwrap_or_else(|_| fee_params.ceiling_fee());
    account.balance >= charged
}

const PARALLEL_VERIFY_THRESHOLD: usize = 4;

fn verify_signatures(ledger: &Ledger, batch: &[Wrapper], verify_cores: usize) -> Vec<bool> {
    let keys: Vec<Vec<u8>> = batch
        .iter()
        .map(|wrapper| ledger.account(wrapper.body().sender()).public_key)
        .collect();

    let mut verdicts = vec![false; batch.len()];
    let cores = verify_cores.min(batch.len());

    if cores <= 1 || batch.len() < PARALLEL_VERIFY_THRESHOLD {
        for (verdict, (wrapper, key)) in verdicts.iter_mut().zip(batch.iter().zip(&keys)) {
            *verdict = crate::sigcache::verify(wrapper, key);
        }
        return verdicts;
    }

    let chunk = batch.len().div_ceil(cores);
    thread::scope(|scope| {
        for ((verdict_chunk, wrapper_chunk), key_chunk) in verdicts
            .chunks_mut(chunk)
            .zip(batch.chunks(chunk))
            .zip(keys.chunks(chunk))
        {
            scope.spawn(move || {
                for (verdict, (wrapper, key)) in verdict_chunk
                    .iter_mut()
                    .zip(wrapper_chunk.iter().zip(key_chunk))
                {
                    *verdict = crate::sigcache::verify(wrapper, key);
                }
            });
        }
    });

    verdicts
}

const CONTRACTS_ENABLED: bool = true;

pub const DEFAULT_MEMPOOL_CAP: usize = 65_536;

pub const DEFAULT_PER_SENDER_CAP: usize = 1_024;

pub const DEFAULT_PRIORITY_RESERVE: usize = 512;

pub fn is_priority(wrapper: &Wrapper) -> bool {
    wrapper.body().call().target() == crate::ledger::gov_system_address()
}

pub const DEFAULT_FEELESS_ADMITS_PER_WINDOW: usize = 128;

pub const DEFAULT_FEELESS_ATTEMPTS_PER_WINDOW: usize = 512;

pub const DEFAULT_FEELESS_POOL_CAP: usize = 1_024;

pub const FEELESS_MAX_AGE_HEIGHTS: u64 = 64;

pub(crate) fn feeless_payload_key(wrapper: &Wrapper) -> [u8; 32] {
    let call = wrapper.body().call();
    let mut input = Vec::with_capacity(call.target().len() + call.args().len());
    input.extend_from_slice(call.target().as_bytes());
    input.extend_from_slice(call.args());
    qtv_crypto::sha3::sha3_256(&input)
}

fn is_plain_transfer(ledger: &Ledger, wrapper: &Wrapper) -> bool {
    !is_feeless(wrapper)
        && !crate::node::is_vm_op(ledger, wrapper)
        && !crate::node::is_key_register(wrapper)
        && !crate::node::is_stake_payee(wrapper)
        && !crate::node::is_bridge_exit(wrapper)
        && !crate::node::is_registration(wrapper)
        && wrapper.body().call().target() != crate::ledger::gov_system_address()
}

pub(crate) fn is_feeless(wrapper: &Wrapper) -> bool {
    crate::node::is_bridge_mint(wrapper)
        || crate::node::is_bridge_settle(wrapper)
        || crate::node::is_evidence(wrapper)
        || crate::node::is_bridge_guardian(wrapper)
}

fn is_signed_lane(wrapper: &Wrapper) -> bool {
    !is_feeless(wrapper)
        && !crate::node::is_key_register(wrapper)
        && !crate::node::is_registration(wrapper)
}

fn funding_gate_passes(wrapper: &Wrapper, ledger: &Ledger, fee_params: &FeeParams) -> bool {
    let account = ledger.account(wrapper.body().sender());
    let charged = u64::try_from(
        wrapper
            .body()
            .fee()
            .min(u128::from(fee_params.ceiling_fee())),
    )
    .unwrap_or_else(|_| fee_params.ceiling_fee());
    wrapper.body().nonce() == account.nonce && account.balance >= charged
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdmitHint {
    pub signature: Option<VerifyHint>,
    pub feeless_ok: Option<bool>,
    pub key_register_ok: Option<bool>,
}

pub fn admission_hint(wrapper: &Wrapper, ledger: &Ledger, fee_params: &FeeParams) -> AdmitHint {
    let mut hint = AdmitHint::default();
    if crate::node::is_key_register(wrapper) {
        if funding_gate_passes(wrapper, ledger, fee_params) {
            hint.key_register_ok = Some(crate::node::key_register_signature(wrapper));
        }
    } else if is_signed_lane(wrapper) {
        let key = ledger.account(wrapper.body().sender()).public_key;
        if !key.is_empty() && funding_gate_passes(wrapper, ledger, fee_params) {
            hint.signature = Some(VerifyHint {
                ok: crate::sigcache::verify(wrapper, &key),
                public_key: key,
            });
        }
    } else if crate::node::is_evidence(wrapper) {
        hint.feeless_ok = Some(crate::node::evidence_admissible(
            fee_params.chain_id,
            wrapper,
            ledger,
        ));
    } else if crate::node::is_bridge_guardian(wrapper) {
        hint.feeless_ok = Some(crate::node::guardian_admissible(
            ledger,
            wrapper,
            fee_params.chain_id,
        ));
    } else if crate::node::is_bridge_mint(wrapper) {
        hint.feeless_ok = Some(crate::node::bridge_mint_admissible(
            ledger,
            wrapper,
            fee_params.chain_id,
            crate::node::wall_clock_seconds(),
        ));
    } else if crate::node::is_bridge_settle(wrapper) {
        hint.feeless_ok = Some(crate::node::bridge_settle_admissible(
            ledger,
            wrapper,
            fee_params.chain_id,
        ));
    }
    hint
}

fn candidate_order(
    (ia, a): (usize, &Wrapper),
    (ib, b): (usize, &Wrapper),
    ceiling: u128,
) -> std::cmp::Ordering {
    is_feeless(b)
        .cmp(&is_feeless(a))
        .then_with(|| {
            b.body()
                .fee()
                .min(ceiling)
                .cmp(&a.body().fee().min(ceiling))
        })
        .then_with(|| ia.cmp(&ib))
}

#[derive(Debug, Clone)]
pub struct Mempool {
    pending: Vec<Wrapper>,
    ids: HashSet<String>,
    by_sender: std::collections::HashMap<String, usize>,
    sender_nonces: std::collections::HashMap<(String, u64), usize>,
    normal_count: usize,
    cap: usize,
    per_sender: usize,
    reserve: usize,
    feeless_cap: usize,
    feeless_admits: usize,
    feeless_attempts_cap: usize,
    evidence_attempts: usize,
    mint_attempts: usize,
    update_attempts: usize,
    cosmos_update_attempts: usize,
    settle_attempts: usize,
    guardian_attempts: usize,
    mint_sources: std::collections::HashSet<(u32, [u8; 32])>,
    feeless_count: usize,
    feeless_pool_cap: usize,
    feeless_payloads: HashSet<[u8; 32]>,
    feeless_seen: std::collections::HashMap<String, u64>,
    height: u64,
    ceiling: u128,
}

impl Default for Mempool {
    fn default() -> Self {
        Mempool::new()
    }
}

impl Mempool {
    pub fn new() -> Self {
        Mempool::with_limits(
            DEFAULT_MEMPOOL_CAP,
            DEFAULT_PER_SENDER_CAP,
            DEFAULT_PRIORITY_RESERVE,
        )
    }

    pub fn with_limits(cap: usize, per_sender: usize, reserve: usize) -> Self {
        Mempool {
            pending: Vec::new(),
            ids: HashSet::new(),
            by_sender: std::collections::HashMap::new(),
            sender_nonces: std::collections::HashMap::new(),
            normal_count: 0,
            cap: cap.max(1),
            per_sender: per_sender.max(1),
            reserve: reserve.min(cap.saturating_sub(1)),
            feeless_cap: DEFAULT_FEELESS_ADMITS_PER_WINDOW,
            feeless_admits: 0,
            feeless_attempts_cap: DEFAULT_FEELESS_ATTEMPTS_PER_WINDOW,
            evidence_attempts: 0,
            mint_attempts: 0,
            update_attempts: 0,
            cosmos_update_attempts: 0,
            settle_attempts: 0,
            guardian_attempts: 0,
            mint_sources: std::collections::HashSet::new(),
            feeless_count: 0,
            feeless_pool_cap: DEFAULT_FEELESS_POOL_CAP,
            feeless_payloads: HashSet::new(),
            feeless_seen: std::collections::HashMap::new(),
            height: 0,
            ceiling: u128::MAX,
        }
    }

    fn track(&mut self, wrapper: &Wrapper) {
        if !is_feeless(wrapper) {
            let sender = wrapper.body().sender().to_string();
            *self.by_sender.entry(sender.clone()).or_insert(0) += 1;
            *self
                .sender_nonces
                .entry((sender, wrapper.body().nonce()))
                .or_insert(0) += 1;
        }
        if is_feeless(wrapper) {
            self.feeless_count += 1;
            self.feeless_payloads.insert(feeless_payload_key(wrapper));
            self.feeless_seen.insert(wrapper.id(), self.height);
        } else if !is_priority(wrapper) {
            self.normal_count += 1;
        }
        if crate::node::is_bridge_mint(wrapper) {
            if let Some(key) = crate::node::bridge_mint_source_key(wrapper) {
                self.mint_sources.insert(key);
            }
        }
    }

    fn untrack(&mut self, wrapper: &Wrapper) {
        let sender = wrapper.body().sender();
        if !is_feeless(wrapper) {
            if let Some(count) = self.by_sender.get_mut(sender) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.by_sender.remove(sender);
                }
            } else {
                debug_assert!(false, "untracked a sender the index never held");
            }
            let nonce_key = (sender.to_string(), wrapper.body().nonce());
            if let Some(held) = self.sender_nonces.get_mut(&nonce_key) {
                *held = held.saturating_sub(1);
                if *held == 0 {
                    self.sender_nonces.remove(&nonce_key);
                }
            }
        }
        if is_feeless(wrapper) {
            debug_assert!(self.feeless_count > 0, "untracked more feeless than held");
            self.feeless_count = self.feeless_count.saturating_sub(1);
            self.feeless_payloads.remove(&feeless_payload_key(wrapper));
            self.feeless_seen.remove(wrapper.id_str());
        } else if !is_priority(wrapper) {
            debug_assert!(self.normal_count > 0, "untracked more normals than held");
            self.normal_count = self.normal_count.saturating_sub(1);
        }
        if crate::node::is_bridge_mint(wrapper) {
            if let Some(key) = crate::node::bridge_mint_source_key(wrapper) {
                self.mint_sources.remove(&key);
            }
        }
    }

    fn hold(&mut self, wrapper: Wrapper) {
        self.track(&wrapper);
        self.pending.push(wrapper);
    }

    fn sender_count(&self, sender: &str) -> usize {
        self.by_sender.get(sender).copied().unwrap_or(0)
    }

    fn remove_at(&mut self, index: usize) -> Wrapper {
        let wrapper = self.pending.remove(index);
        self.ids.remove(&wrapper.id());
        self.untrack(&wrapper);
        wrapper
    }

    fn effective_fee(&self, wrapper: &Wrapper) -> u128 {
        wrapper.body().fee().min(self.ceiling)
    }

    fn lowest_fee_normal(&self) -> Option<(usize, u128)> {
        self.pending
            .iter()
            .enumerate()
            .filter(|(_, w)| !is_priority(w) && !is_feeless(w))
            .min_by(|a, b| self.effective_fee(a.1).cmp(&self.effective_fee(b.1)))
            .map(|(index, w)| (index, self.effective_fee(w)))
    }

    fn lowest_fee_priority(&self) -> Option<(usize, u128)> {
        self.pending
            .iter()
            .enumerate()
            .filter(|(_, w)| is_priority(w))
            .min_by(|a, b| self.effective_fee(a.1).cmp(&self.effective_fee(b.1)))
            .map(|(index, w)| (index, self.effective_fee(w)))
    }

    fn duplicate_mint(&self, incoming: &Wrapper) -> bool {
        let source_key = match crate::node::bridge_mint_source_key(incoming) {
            Some(source_key) => source_key,
            None => return false,
        };
        self.mint_sources.contains(&source_key)
    }

    fn held_mint_survives(&mut self, incoming: &Wrapper, ledger: &Ledger) -> bool {
        let Some(source_key) = crate::node::bridge_mint_source_key(incoming) else {
            return true;
        };
        let Some(index) = self.pending.iter().position(|held| {
            crate::node::is_bridge_mint(held)
                && crate::node::bridge_mint_source_key(held) == Some(source_key)
        }) else {
            return true;
        };
        if crate::node::bridge_mint_still_live(ledger, &self.pending[index]) {
            return true;
        }
        self.remove_at(index);
        false
    }

    fn duplicate_settle(&self, incoming: &Wrapper) -> bool {
        let burn_ref = match crate::node::bridge_settle_burn_ref(incoming) {
            Some(burn_ref) => burn_ref,
            None => return false,
        };
        self.pending.iter().any(|w| {
            crate::node::is_bridge_settle(w)
                && crate::node::bridge_settle_burn_ref(w) == Some(burn_ref)
        })
    }

    fn has_pending_from_sender_nonce(&self, sender: &str, nonce: u64) -> bool {
        self.sender_nonces
            .contains_key(&(sender.to_string(), nonce))
    }

    fn has_capacity(&self, incoming: &Wrapper) -> bool {
        if !is_feeless(incoming) && self.sender_count(incoming.body().sender()) >= self.per_sender {
            return false;
        }
        if is_priority(incoming) {
            return true;
        }
        if is_feeless(incoming) {
            return self.feeless_count < self.feeless_pool_cap;
        }
        self.normal_count < self.cap.saturating_sub(self.reserve) && self.pending.len() < self.cap
    }

    fn charge_feeless(&mut self) -> bool {
        if self.feeless_admits >= self.feeless_cap {
            return false;
        }
        self.feeless_admits += 1;
        true
    }

    fn feeless_has_room(&self) -> bool {
        self.feeless_admits < self.feeless_cap
    }

    fn refund_feeless_attempt_for(&mut self, wrapper: &Wrapper) {
        let counter = if crate::node::is_evidence(wrapper) {
            &mut self.evidence_attempts
        } else if crate::node::is_bridge_mint(wrapper) {
            &mut self.mint_attempts
        } else if crate::node::is_bridge_settle(wrapper) {
            &mut self.settle_attempts
        } else {
            &mut self.guardian_attempts
        };
        *counter = counter.saturating_sub(1);
    }

    fn feeless_attempt_gate(
        &mut self,
        wrapper: &Wrapper,
        ledger: &Ledger,
        chain_id: u64,
        hint: Option<bool>,
    ) -> Result<bool, Reject> {
        if !self.feeless_has_room() {
            return Err(Reject::RateLimited);
        }
        match hint {
            Some(true) => return Ok(false),
            Some(false) => return Err(Reject::BadCall),
            None => {}
        }
        if !crate::node::is_evidence(wrapper)
            && !crate::node::feeless_signed_by_a_member(ledger, wrapper, chain_id)
        {
            return Err(Reject::BadCall);
        }
        if self.charge_feeless_attempt_for(wrapper) {
            Ok(true)
        } else {
            Err(Reject::RateLimited)
        }
    }

    fn charge_feeless_attempt_for(&mut self, wrapper: &Wrapper) -> bool {
        let cap = self.feeless_attempts_cap;
        let counter = if crate::node::is_evidence(wrapper) {
            &mut self.evidence_attempts
        } else if crate::node::is_bridge_mint(wrapper) {
            &mut self.mint_attempts
        } else if crate::node::is_bridge_settle(wrapper) {
            &mut self.settle_attempts
        } else {
            &mut self.guardian_attempts
        };
        if *counter >= cap {
            return false;
        }
        *counter += 1;
        true
    }

    fn make_room(&mut self, incoming: &Wrapper) -> Result<(), Reject> {
        if !is_feeless(incoming) && self.sender_count(incoming.body().sender()) >= self.per_sender {
            return Err(Reject::SenderQueueFull);
        }
        if is_feeless(incoming) {
            if self.feeless_count >= self.feeless_pool_cap {
                return Err(Reject::PoolFull);
            }
            if self.pending.len() >= self.cap {
                let victim = self
                    .lowest_fee_normal()
                    .or_else(|| self.lowest_fee_priority());
                match victim {
                    Some((index, _)) => {
                        self.remove_at(index);
                    }
                    None => return Err(Reject::PoolFull),
                }
            }
            return Ok(());
        }
        if is_priority(incoming) {
            if self.pending.len() < self.cap {
                return Ok(());
            }
            if let Some((index, _)) = self.lowest_fee_normal() {
                self.remove_at(index);
                return Ok(());
            }
            match self.lowest_fee_priority() {
                Some((index, fee)) if fee < self.effective_fee(incoming) => {
                    self.remove_at(index);
                    Ok(())
                }
                _ => Err(Reject::PoolFull),
            }
        } else {
            if self.normal_count < self.cap.saturating_sub(self.reserve)
                && self.pending.len() < self.cap
            {
                return Ok(());
            }
            match self.lowest_fee_normal() {
                Some((index, fee)) if fee < self.effective_fee(incoming) => {
                    self.remove_at(index);
                    Ok(())
                }
                _ => Err(Reject::PoolFull),
            }
        }
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn admit(
        &mut self,
        wrapper: Wrapper,
        ledger: &Ledger,
        fee_params: &FeeParams,
        hint: Option<&AdmitHint>,
    ) -> Result<Admitted, Reject> {
        let signature_hint = hint.and_then(|hint| hint.signature.as_ref());
        let feeless_hint = hint.and_then(|hint| hint.feeless_ok);
        let key_register_hint = hint.and_then(|hint| hint.key_register_ok);
        if !chain_ok(&wrapper, fee_params) {
            return Err(Reject::WrongChain);
        }
        self.ceiling = u128::from(fee_params.ceiling_fee());
        self.height = ledger.execution_height();
        let id = wrapper.id();
        if self.ids.contains(&id) {
            return Ok(Admitted::Known);
        }
        if !crate::node::validity_admits(&wrapper, self.height) {
            return Err(Reject::BadCall);
        }
        if is_feeless(&wrapper)
            && self
                .feeless_payloads
                .contains(&feeless_payload_key(&wrapper))
        {
            return Ok(Admitted::Known);
        }
        if !canonical_address(wrapper.body().sender()) {
            return Err(Reject::UnknownSender);
        }
        if !canonical_address(wrapper.body().call().target()) || oversized(&wrapper) {
            return Err(Reject::BadCall);
        }
        if sender_barred(ledger, &wrapper) {
            return Err(Reject::BadCall);
        }
        if crate::node::is_bridge_mint(&wrapper) {
            if self.duplicate_mint(&wrapper) && self.held_mint_survives(&wrapper, ledger) {
                return Ok(Admitted::Known);
            }
            let fresh = crate::node::bridge_mint_source_key(&wrapper).is_some_and(
                |(source_chain, source_ref)| {
                    !ledger.bridge_reference_seen(source_chain, &source_ref)
                },
            );
            if !fresh {
                return Err(Reject::BadCall);
            }
        }
        if crate::node::is_bridge_settle(&wrapper) {
            if self.duplicate_settle(&wrapper) {
                return Ok(Admitted::Known);
            }
            let fresh = crate::node::bridge_settle_burn_ref(&wrapper)
                .is_some_and(|burn_ref| !ledger.bridge_exit_settled(&burn_ref));
            if !fresh {
                return Err(Reject::BadCall);
            }
        }
        if is_feeless(&wrapper) {
            if !self.has_capacity(&wrapper) {
                return Err(Reject::PoolFull);
            }
            if !self.feeless_has_room() {
                return Err(Reject::RateLimited);
            }
            if !crate::node::feeless_decodes(&wrapper) {
                return Err(Reject::BadCall);
            }
        }
        if crate::node::is_vm_op(ledger, &wrapper) {
            if !CONTRACTS_ENABLED {
                return Err(Reject::BadCall);
            }
            if self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce()) {
                return Err(Reject::SenderQueueFull);
            }
            let account = ledger.account(wrapper.body().sender());
            if !sender_prevalidated(&wrapper, &account, fee_params) {
                return Err(Reject::BadCall);
            }
            let signature_ok = verified(&wrapper, &account.public_key, signature_hint);
            let deploy = crate::node::is_deploy(&wrapper);
            if !crate::node::vm_admissible(&wrapper, &account, fee_params, signature_ok, deploy)
                || !crate::node::vm_target_dispatchable(ledger, &wrapper)
            {
                return Err(Reject::BadCall);
            }
        } else if crate::node::is_key_register(&wrapper) {
            if self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce()) {
                return Err(Reject::SenderQueueFull);
            }
            let account = ledger.account(wrapper.body().sender());
            if crate::node::key_register_admissible(
                &wrapper,
                &account,
                fee_params,
                key_register_hint,
            )
            .is_none()
            {
                return Err(Reject::BadCall);
            }
        } else if crate::node::is_stake_payee(&wrapper) {
            if self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce()) {
                return Err(Reject::SenderQueueFull);
            }
            let account = ledger.account(wrapper.body().sender());
            if !sender_prevalidated(&wrapper, &account, fee_params) {
                return Err(Reject::BadCall);
            }
            let signature_ok = verified(&wrapper, &account.public_key, signature_hint);
            if crate::node::stake_payee_admissible(
                &wrapper,
                &account,
                fee_params,
                signature_ok,
                ledger,
            )
            .is_none()
            {
                return Err(Reject::BadCall);
            }
        } else if wrapper.body().call().target() == crate::ledger::gov_system_address() {
            if self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce()) {
                return Err(Reject::SenderQueueFull);
            }
            let account = ledger.account(wrapper.body().sender());
            if !sender_prevalidated(&wrapper, &account, fee_params) {
                return Err(Reject::BadCall);
            }
            let signature_ok = verified(&wrapper, &account.public_key, signature_hint);
            if crate::node::governance_admissible(&wrapper, &account, fee_params, signature_ok)
                .is_none()
            {
                return Err(Reject::BadCall);
            }
        } else if crate::node::is_evidence(&wrapper) {
            if !crate::node::feeless_decodes(&wrapper)
                || !crate::node::evidence_offender_is_slashable(&wrapper, ledger)
            {
                return Err(Reject::BadCall);
            }
            let charged =
                self.feeless_attempt_gate(&wrapper, ledger, fee_params.chain_id, feeless_hint)?;
            if !feeless_hint.unwrap_or_else(|| {
                crate::node::evidence_admissible(fee_params.chain_id, &wrapper, ledger)
            }) {
                return Err(Reject::BadCall);
            }
            if charged {
                self.refund_feeless_attempt_for(&wrapper);
            }
        } else if crate::node::is_bridge_guardian(&wrapper) {
            if !crate::node::feeless_decodes(&wrapper)
                || !crate::node::guardian_act_is_current(ledger, &wrapper)
            {
                return Err(Reject::BadCall);
            }
            let charged =
                self.feeless_attempt_gate(&wrapper, ledger, fee_params.chain_id, feeless_hint)?;
            if !feeless_hint.unwrap_or_else(|| {
                crate::node::guardian_admissible(ledger, &wrapper, fee_params.chain_id)
            }) {
                return Err(Reject::BadCall);
            }
            if charged {
                self.refund_feeless_attempt_for(&wrapper);
            }
        } else if crate::node::is_bridge_mint(&wrapper) {
            if !crate::node::feeless_decodes(&wrapper) {
                return Err(Reject::BadCall);
            }
            let charged =
                self.feeless_attempt_gate(&wrapper, ledger, fee_params.chain_id, feeless_hint)?;
            if !feeless_hint.unwrap_or_else(|| {
                crate::node::bridge_mint_admissible(
                    ledger,
                    &wrapper,
                    fee_params.chain_id,
                    crate::node::wall_clock_seconds(),
                )
            }) {
                return Err(Reject::BadCall);
            }
            if charged {
                self.refund_feeless_attempt_for(&wrapper);
            }
        } else if crate::node::is_bridge_settle(&wrapper) {
            if !crate::node::feeless_decodes(&wrapper) {
                return Err(Reject::BadCall);
            }
            let charged =
                self.feeless_attempt_gate(&wrapper, ledger, fee_params.chain_id, feeless_hint)?;
            if !feeless_hint.unwrap_or_else(|| {
                crate::node::bridge_settle_admissible(ledger, &wrapper, fee_params.chain_id)
            }) {
                return Err(Reject::BadCall);
            }
            if charged {
                self.refund_feeless_attempt_for(&wrapper);
            }
        } else if crate::node::is_bridge_exit(&wrapper) {
            if self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce()) {
                return Err(Reject::SenderQueueFull);
            }
            let account = ledger.account(wrapper.body().sender());
            if !sender_prevalidated(&wrapper, &account, fee_params) {
                return Err(Reject::BadCall);
            }
            let signature_ok = verified(&wrapper, &account.public_key, signature_hint);
            if crate::node::bridge_exit_admissible(
                ledger,
                &wrapper,
                &account,
                fee_params,
                signature_ok,
            )
            .is_none()
            {
                return Err(Reject::BadCall);
            }
        } else if crate::node::is_registration(&wrapper) {
            return Err(Reject::BadCall);
        } else {
            if self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce()) {
                return Err(Reject::SenderQueueFull);
            }
            let account = ledger.account(wrapper.body().sender());
            let plan = match signature_hint {
                Some(hint)
                    if !account.public_key.is_empty() && hint.public_key == account.public_key =>
                {
                    plan_verified(&wrapper, &account, fee_params, hint.ok)?
                }
                _ => validate(&wrapper, ledger, fee_params)?,
            };
            if !crate::node::transfer_dispatchable(ledger, &plan, crate::node::wall_clock_seconds())
            {
                return Err(Reject::BadCall);
            }
        }
        if is_feeless(&wrapper) && !self.charge_feeless() {
            return Err(Reject::RateLimited);
        }
        self.make_room(&wrapper)?;
        self.hold(wrapper);
        self.ids.insert(id);
        Ok(Admitted::Fresh)
    }

    pub fn admit_batch(
        &mut self,
        batch: Vec<Wrapper>,
        ledger: &Ledger,
        fee_params: &FeeParams,
    ) -> Vec<Wrapper> {
        let cores = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        self.admit_batch_across(batch, ledger, fee_params, cores)
    }

    fn admit_batch_across(
        &mut self,
        batch: Vec<Wrapper>,
        ledger: &Ledger,
        fee_params: &FeeParams,
        verify_cores: usize,
    ) -> Vec<Wrapper> {
        let mut batch = batch;
        batch.retain(|wrapper| !oversized(wrapper));
        let verified = verify_signatures(ledger, &batch, verify_cores);
        self.ceiling = u128::from(fee_params.ceiling_fee());
        self.height = ledger.execution_height();
        let mut admitted = Vec::new();
        for (index, wrapper) in batch.into_iter().enumerate() {
            if !chain_ok(&wrapper, fee_params) {
                continue;
            }
            let id = wrapper.id();
            if self.ids.contains(&id) {
                continue;
            }
            if !canonical_address(wrapper.body().sender())
                || !canonical_address(wrapper.body().call().target())
                || oversized(&wrapper)
                || sender_barred(ledger, &wrapper)
            {
                continue;
            }
            if crate::node::is_bridge_mint(&wrapper) {
                if self.duplicate_mint(&wrapper) && self.held_mint_survives(&wrapper, ledger) {
                    continue;
                }
                let fresh = crate::node::bridge_mint_source_key(&wrapper).is_some_and(
                    |(source_chain, source_ref)| {
                        !ledger.bridge_reference_seen(source_chain, &source_ref)
                    },
                );
                if !fresh {
                    continue;
                }
            }
            if crate::node::is_bridge_settle(&wrapper) {
                if self.duplicate_settle(&wrapper) {
                    continue;
                }
                let fresh = crate::node::bridge_settle_burn_ref(&wrapper)
                    .is_some_and(|burn_ref| !ledger.bridge_exit_settled(&burn_ref));
                if !fresh {
                    continue;
                }
            }
            let mut charged = false;
            if is_feeless(&wrapper) {
                if !self.has_capacity(&wrapper)
                    || !self.feeless_has_room()
                    || !crate::node::feeless_decodes(&wrapper)
                {
                    continue;
                }
                match self.feeless_attempt_gate(&wrapper, ledger, fee_params.chain_id, None) {
                    Ok(c) => charged = c,
                    Err(_) => continue,
                }
            }
            let admissible = if crate::node::is_vm_op(ledger, &wrapper) {
                if !CONTRACTS_ENABLED {
                    false
                } else if self
                    .has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce())
                {
                    false
                } else {
                    let account = ledger.account(wrapper.body().sender());
                    let deploy = crate::node::is_deploy(&wrapper);
                    crate::node::vm_admissible(
                        &wrapper,
                        &account,
                        fee_params,
                        verified[index],
                        deploy,
                    ) && crate::node::vm_target_dispatchable(ledger, &wrapper)
                }
            } else if crate::node::is_key_register(&wrapper) {
                !self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce())
                    && {
                        let account = ledger.account(wrapper.body().sender());
                        crate::node::key_register_admissible(&wrapper, &account, fee_params, None)
                            .is_some()
                    }
            } else if crate::node::is_stake_payee(&wrapper) {
                !self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce())
                    && {
                        let account = ledger.account(wrapper.body().sender());
                        crate::node::stake_payee_admissible(
                            &wrapper,
                            &account,
                            fee_params,
                            verified[index],
                            ledger,
                        )
                        .is_some()
                    }
            } else if wrapper.body().call().target() == crate::ledger::gov_system_address() {
                !self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce())
                    && {
                        let account = ledger.account(wrapper.body().sender());
                        crate::node::governance_admissible(
                            &wrapper,
                            &account,
                            fee_params,
                            verified[index],
                        )
                        .is_some()
                    }
            } else if crate::node::is_evidence(&wrapper) {
                crate::node::evidence_admissible(fee_params.chain_id, &wrapper, ledger)
            } else if crate::node::is_bridge_guardian(&wrapper) {
                crate::node::guardian_admissible(ledger, &wrapper, fee_params.chain_id)
            } else if crate::node::is_bridge_mint(&wrapper) {
                crate::node::bridge_mint_admissible(
                    ledger,
                    &wrapper,
                    fee_params.chain_id,
                    crate::node::wall_clock_seconds(),
                )
            } else if crate::node::is_bridge_settle(&wrapper) {
                crate::node::bridge_settle_admissible(ledger, &wrapper, fee_params.chain_id)
            } else if crate::node::is_bridge_exit(&wrapper) {
                !self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce())
                    && {
                        let account = ledger.account(wrapper.body().sender());
                        crate::node::bridge_exit_admissible(
                            ledger,
                            &wrapper,
                            &account,
                            fee_params,
                            verified[index],
                        )
                        .is_some()
                    }
            } else if crate::node::is_registration(&wrapper) {
                false
            } else {
                !self.has_pending_from_sender_nonce(wrapper.body().sender(), wrapper.body().nonce())
                    && validate_verified(&wrapper, ledger, fee_params, verified[index]).is_ok_and(
                        |plan| {
                            crate::node::transfer_dispatchable(
                                ledger,
                                &plan,
                                crate::node::wall_clock_seconds(),
                            )
                        },
                    )
            };
            if !admissible {
                continue;
            }
            if charged {
                self.refund_feeless_attempt_for(&wrapper);
            }
            if is_feeless(&wrapper) && !self.charge_feeless() {
                continue;
            }
            if self.make_room(&wrapper).is_err() {
                continue;
            }
            self.hold(wrapper.clone());
            self.ids.insert(id);
            admitted.push(wrapper);
        }
        admitted
    }

    pub fn candidates(&self) -> Vec<Wrapper> {
        let mut ordered: Vec<(usize, &Wrapper)> = self.pending.iter().enumerate().collect();
        ordered.sort_by(|a, b| candidate_order(*a, *b, self.ceiling));
        ordered.into_iter().map(|(_, w)| w.clone()).collect()
    }

    #[cfg(test)]
    fn set_feeless_pool_cap(&mut self, cap: usize) {
        self.feeless_pool_cap = cap;
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn find_pending(&self, id: &str) -> Option<Wrapper> {
        if !self.ids.contains(id) {
            return None;
        }
        self.pending.iter().find(|w| w.id_str() == id).cloned()
    }

    pub fn top_candidates(&self, limit: usize) -> Vec<Wrapper> {
        self.top_candidates_within(limit, usize::MAX)
    }

    pub fn top_candidates_within(&self, limit: usize, max_bytes: usize) -> Vec<Wrapper> {
        let mut refs: Vec<(usize, &Wrapper)> = self.pending.iter().enumerate().collect();
        if refs.len() > limit {
            refs.select_nth_unstable_by(limit, |a, b| candidate_order(*a, *b, self.ceiling));
            refs.truncate(limit);
        }
        refs.sort_by(|a, b| candidate_order(*a, *b, self.ceiling));
        let mut room = max_bytes;
        let mut taken = Vec::with_capacity(refs.len().min(limit));
        for (_, wrapper) in refs {
            let weight = wrapper.body().call().args().len() + wrapper.signature().len() + 256;
            if weight > room && !taken.is_empty() {
                break;
            }
            room = room.saturating_sub(weight);
            taken.push(wrapper.clone());
        }
        taken
    }

    pub fn revalidate_with(&mut self, ledger: &Ledger, fee_params: &FeeParams) {
        self.ceiling = u128::from(fee_params.ceiling_fee());
        self.revalidate(ledger);
    }

    pub fn revalidate(&mut self, ledger: &Ledger) {
        let height = ledger.execution_height();
        let mut kept = Vec::with_capacity(self.pending.len());
        for wrapper in std::mem::take(&mut self.pending) {
            let sender = wrapper.body().sender();
            let account = ledger.account(sender);
            let stale = wrapper.body().nonce() < account.nonce;
            let barred = sender_barred(ledger, &wrapper);
            let expired = !crate::node::validity_admits(&wrapper, height);
            let refused = is_plain_transfer(ledger, &wrapper)
                && !crate::node::transfer_dispatchable(
                    ledger,
                    &TransferPlan {
                        sender: sender.to_string(),
                        recipient: wrapper.body().call().target().to_string(),
                        amount: crate::execution::transfer_amount(wrapper.body().call())
                            .unwrap_or(0),
                        fee: u64::try_from(wrapper.body().fee().min(self.ceiling))
                            .unwrap_or(u64::MAX),
                    },
                    crate::node::wall_clock_seconds(),
                );
            let refused = refused
                || (crate::node::is_vm_op(ledger, &wrapper)
                    && !crate::node::vm_target_dispatchable(ledger, &wrapper));
            let settled = if crate::node::is_bridge_mint(&wrapper) {
                crate::node::bridge_mint_source_key(&wrapper).is_none_or(
                    |(source_chain, source_ref)| {
                        ledger.bridge_reference_seen(source_chain, &source_ref)
                    },
                )
            } else if crate::node::is_bridge_settle(&wrapper) {
                crate::node::bridge_settle_burn_ref(&wrapper)
                    .is_none_or(|burn_ref| ledger.bridge_exit_settled(&burn_ref))
            } else {
                false
            };
            let exit_closed =
                crate::node::is_bridge_exit(&wrapper) && !ledger.bridge_exits_enabled();
            let feeless_aged = is_feeless(&wrapper)
                && self
                    .feeless_seen
                    .get(wrapper.id_str())
                    .is_none_or(|seen| height.saturating_sub(*seen) > FEELESS_MAX_AGE_HEIGHTS);
            let unfunded = is_signed_lane(&wrapper) && wrapper.body().nonce() == account.nonce && {
                let fee = u64::try_from(wrapper.body().fee().min(self.ceiling)).unwrap_or(u64::MAX);
                let amount = if is_plain_transfer(ledger, &wrapper) {
                    crate::execution::transfer_amount(wrapper.body().call()).unwrap_or(0)
                } else {
                    0
                };
                account.balance < fee.saturating_add(amount)
            };
            if stale
                || barred
                || expired
                || refused
                || settled
                || exit_closed
                || unfunded
                || feeless_aged
            {
                self.ids.remove(wrapper.id().as_str());
                self.untrack(&wrapper);
            } else {
                kept.push(wrapper);
            }
        }
        self.pending = kept;
    }

    pub fn evict(&mut self, ids: &[String]) {
        if ids.is_empty() {
            return;
        }
        let evicted: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut kept = Vec::with_capacity(self.pending.len());
        for wrapper in std::mem::take(&mut self.pending) {
            if evicted.contains(wrapper.id().as_str()) {
                self.ids.remove(wrapper.id().as_str());
                self.untrack(&wrapper);
            } else {
                kept.push(wrapper);
            }
        }
        self.pending = kept;
    }

    pub fn remove_included(&mut self, ids: &[String]) {
        let included: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let mut kept = Vec::with_capacity(self.pending.len());
        for wrapper in std::mem::take(&mut self.pending) {
            if included.contains(wrapper.id().as_str()) {
                self.untrack(&wrapper);
            } else {
                kept.push(wrapper);
            }
        }
        self.pending = kept;
        for id in ids {
            self.ids.remove(id);
        }
        self.feeless_admits = 0;
        self.evidence_attempts = 0;
        self.mint_attempts = 0;
        self.update_attempts = 0;
        self.cosmos_update_attempts = 0;
        self.settle_attempts = 0;
        self.guardian_attempts = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execution::transfer_call;
    use crate::ledger::Account;
    use qtv_account::{derive, Account as KeyAccount};
    use qtv_tx::{sign, Body};

    fn keypair(index: u64) -> KeyAccount {
        derive(&[9u8; 32], index)
    }

    fn fund(ledger: &mut Ledger, account: &KeyAccount, balance: u64) {
        ledger.set_account(
            &account.address(),
            &Account::funded(balance, account.scheme(), account.public_key().to_vec()),
        );
    }

    fn signed_transfer(from: &KeyAccount, to: &str, amount: u64, nonce: u64, fee: u128) -> Wrapper {
        let call = transfer_call(to, amount);
        let body = Body::new(from.address(), nonce, TRANSFER_METER, fee, call);
        sign(from, &body, &[0u8; 32])
    }

    #[test]
    fn a_frozen_sender_is_refused_at_admission_but_keeps_its_governance_lane() {
        let params = FeeParams::devnet();
        let ceiling = u128::from(params.ceiling_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(8, 100, 0);

        let alice = keypair(1);
        fund(&mut ledger, &alice, 1_000_000_000);
        let alice_id: [u8; 32] = qtv_idfmt::parse_address(&alice.address())
            .unwrap()
            .try_into()
            .unwrap();
        ledger.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));
        assert!(ledger.guardian_freeze(0, &[alice_id], &[[201u8; 32], [202u8; 32]], 0));
        assert!(ledger.is_frozen(&alice.address()));

        let transfer = signed_transfer(&alice, &keypair(9).address(), 100, 0, ceiling);
        assert_eq!(
            pool.admit(transfer.clone(), &ledger, &params, None),
            Err(Reject::BadCall),
            "execution skips a frozen sender, so admission refuses it"
        );
        assert!(pool
            .admit_batch(vec![transfer], &ledger, &params)
            .is_empty());

        let mut qtov = params;
        qtov.native_asset = crate::fee::QTOV_ASSET_TAG;
        let bob = keypair(2);
        fund(&mut ledger, &bob, 1_000_000_000);
        let call = qtv_tx::Call::new(crate::ledger::gov_system_address(), vec![5u8]);
        let body = Body::with_context(
            bob.address(),
            0,
            TRANSFER_METER,
            ceiling,
            call,
            0,
            qtov.chain_id,
        );
        assert!(matches!(
            pool.admit(sign(&bob, &body, &[0u8; 32]), &ledger, &qtov, None),
            Ok(Admitted::Fresh)
        ));
        let bob_id: [u8; 32] = qtv_idfmt::parse_address(&bob.address())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(ledger.guardian_freeze(1, &[bob_id], &[[201u8; 32], [202u8; 32]], 0));
        pool.revalidate(&ledger);
        assert_eq!(
            pool.pending_len(),
            1,
            "execution lets a frozen sender reach governance, so revalidation keeps it"
        );
    }

    #[test]
    fn revalidate_sweeps_an_entry_past_its_validity_window() {
        let params = FeeParams::devnet();
        let ceiling = u128::from(params.ceiling_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(4, 100, 0);

        let alice = keypair(1);
        fund(&mut ledger, &alice, 1_000_000_000);
        let call = transfer_call(&keypair(9).address(), 100);
        let body = Body::new(alice.address(), 0, TRANSFER_METER, ceiling, call).valid_until(5);
        assert!(matches!(
            pool.admit(sign(&alice, &body, &[0u8; 32]), &ledger, &params, None),
            Ok(Admitted::Fresh)
        ));
        assert_eq!(pool.pending_len(), 1);

        ledger.set_execution_height(5);
        pool.revalidate(&ledger);
        assert_eq!(pool.pending_len(), 1, "at the window it can still execute");

        ledger.set_execution_height(6);
        pool.revalidate(&ledger);
        assert_eq!(
            pool.pending_len(),
            0,
            "an entry past its window can never execute, so it must not hold a slot"
        );
    }

    #[test]
    fn revalidate_sweeps_a_stale_nonce_and_unwedges_a_full_pool() {
        let params = FeeParams::devnet();
        let ceiling = u128::from(params.ceiling_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(1, 100, 0);

        let alice = keypair(1);
        fund(&mut ledger, &alice, 1_000_000_000);
        let tx = signed_transfer(&alice, &keypair(9).address(), 100, 0, ceiling);
        assert!(matches!(
            pool.admit(tx, &ledger, &params, None),
            Ok(Admitted::Fresh)
        ));
        assert_eq!(pool.pending_len(), 1);

        let mut acct = ledger.account(&alice.address());
        acct.nonce = 1;
        ledger.set_account(&alice.address(), &acct);

        pool.revalidate(&ledger);
        assert_eq!(
            pool.pending_len(),
            0,
            "a stale-nonce entry must be swept so the ceiling-fee pool is not wedged"
        );
    }

    #[test]
    fn a_bid_above_the_ceiling_buys_no_eviction_power() {
        let params = FeeParams::devnet();
        let ceiling = u128::from(params.ceiling_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(1, 100, 0);

        let alice = keypair(1);
        fund(&mut ledger, &alice, 1_000_000_000);
        let at_ceiling = signed_transfer(&alice, &keypair(9).address(), 100, 0, ceiling);
        assert!(matches!(
            pool.admit(at_ceiling, &ledger, &params, None),
            Ok(Admitted::Fresh)
        ));

        let bob = keypair(2);
        fund(&mut ledger, &bob, 1_000_000_000);
        let above_ceiling = signed_transfer(&bob, &keypair(9).address(), 100, 0, u128::MAX);
        assert_eq!(
            pool.admit(above_ceiling, &ledger, &params, None),
            Err(Reject::PoolFull),
            "a fee above the ceiling wins no priority it never pays for"
        );
        assert_eq!(pool.pending_len(), 1, "the ceiling fee transaction stays");
    }

    #[test]
    fn a_zero_value_transfer_to_an_account_is_refused_but_a_stake_exit_is_not() {
        let params = FeeParams::devnet();
        let fee = u128::from(params.transfer_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(8, 100, 0);
        let alice = keypair(1);
        fund(&mut ledger, &alice, 1_000_000_000);
        fund(&mut ledger, &keypair(9), 1_000);
        let dust = signed_transfer(&alice, &keypair(9).address(), 0, 0, fee);
        assert_eq!(
            pool.admit(dust, &ledger, &params, None),
            Err(Reject::ZeroTransfer)
        );
        let exit = signed_transfer(&alice, &crate::ledger::stake_exit_address(), 0, 0, fee);
        assert_ne!(
            pool.admit(exit, &ledger, &params, None),
            Err(Reject::ZeroTransfer)
        );
    }

    #[test]
    fn a_self_transfer_is_refused_so_the_two_copy_write_cannot_mint() {
        let params = FeeParams::devnet();
        let mut ledger = Ledger::new();
        let alice = keypair(1);
        fund(&mut ledger, &alice, 1_000_000_000);
        let start = ledger.account(&alice.address()).balance;
        let tx = signed_transfer(
            &alice,
            &alice.address(),
            100,
            0,
            u128::from(params.transfer_fee()),
        );
        assert_eq!(
            validate(&tx, &ledger, &params),
            Err(Reject::SelfTransfer),
            "a sender paying itself is the one write that would mint, so it must be refused"
        );
        assert_eq!(ledger.account(&alice.address()).balance, start);
    }

    #[test]
    fn remove_included_keeps_the_id_set_in_sync() {
        let params = FeeParams::devnet();
        let alice = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 1_000_000_000);
        let tx = signed_transfer(
            &alice,
            &keypair(2).address(),
            100,
            0,
            u128::from(params.transfer_fee()),
        );
        let id = tx.id();
        let mut pool = Mempool::new();

        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, None),
            Ok(Admitted::Fresh)
        );
        assert!(pool.contains(&id), "the admitted id is in the set");
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, None),
            Ok(Admitted::Known),
            "a resubmission before inclusion is known through the set"
        );

        pool.remove_included(&[id.clone()]);
        assert_eq!(pool.len(), 0, "the included tx left the pool");
        assert!(
            !pool.contains(&id),
            "and left the id set, so the set did not drift"
        );
        assert_eq!(
            pool.admit(tx, &ledger, &params, None),
            Ok(Admitted::Fresh),
            "the same tx admits fresh again, proving the set was cleaned"
        );
    }

    fn feeless_variant(base: &Wrapper, slot: u64, sender: &str, nonce: u64) -> Wrapper {
        let mut evidence =
            crate::evidence::Equivocation::decode(base.body().call().args()).expect("decodes");
        evidence.slot_b = slot;
        let call = qtv_tx::Call::new(crate::ledger::evidence_address(), evidence.encode());
        let body = Body::with_context(
            sender.to_string(),
            nonce,
            0,
            0,
            call,
            0,
            FeeParams::devnet().chain_id,
        );
        Wrapper::new(body, qtv_tx::SCHEME_LATTICE, Vec::new())
    }

    fn allow_feeless() -> AdmitHint {
        AdmitHint {
            signature: None,
            feeless_ok: Some(true),
            key_register_ok: None,
        }
    }

    #[test]
    fn a_pending_snapshot_stops_at_its_byte_budget() {
        let params = FeeParams::devnet();
        let ceiling = u128::from(params.ceiling_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::new();
        let bob = keypair(50).address();
        for index in 0..16u64 {
            let sender = keypair(100 + index);
            fund(&mut ledger, &sender, 1_000_000_000);
            let _ = pool.admit(
                signed_transfer(&sender, &bob, 10, 0, ceiling),
                &ledger,
                &params,
                None,
            );
        }
        let held = pool.pending_len();
        assert!(held > 4, "the pool holds several transactions");

        let all = pool.top_candidates_within(MAX_SNAPSHOT_TEST_ITEMS, usize::MAX);
        assert_eq!(all.len(), held, "with no byte budget the snapshot is whole");

        let bounded = pool.top_candidates_within(MAX_SNAPSHOT_TEST_ITEMS, 8 * 1024);
        assert!(
            bounded.len() < held && !bounded.is_empty(),
            "a byte budget stops the snapshot early rather than copying the whole pool"
        );
    }

    const MAX_SNAPSHOT_TEST_ITEMS: usize = 1_000;

    #[test]
    fn one_feeless_payload_rewrapped_under_new_senders_holds_one_pool_slot() {
        let params = FeeParams::devnet();
        let (ledger, tx, _offender) = seeded_evidence(&[12u8; 32]);
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, Some(&allow_feeless())),
            Ok(Admitted::Fresh)
        );
        for index in 0..32u64 {
            let sender = qtv_idfmt::render_address(&[index as u8 + 1; 32]).expect("an address");
            let rewrapped = feeless_variant(&tx, 1, &sender, index);
            assert_eq!(
                pool.admit(rewrapped, &ledger, &params, Some(&allow_feeless())),
                Ok(Admitted::Known),
                "the same feeless payload under a new sender is the one we already hold"
            );
        }
        assert_eq!(
            pool.pending_len(),
            1,
            "a feeless payload costs one pool slot however many wrappers carry it"
        );
    }

    #[test]
    fn feeless_traffic_cannot_grow_past_its_own_share_of_the_pool() {
        let params = FeeParams::devnet();
        let (ledger, tx, _offender) = seeded_evidence(&[13u8; 32]);
        let mut pool = Mempool::new();
        pool.set_feeless_pool_cap(4);
        let sender = qtv_idfmt::render_address(&[77u8; 32]).expect("an address");
        for slot in 0..4u64 {
            assert_eq!(
                pool.admit(
                    feeless_variant(&tx, slot, &sender, slot),
                    &ledger,
                    &params,
                    Some(&allow_feeless())
                ),
                Ok(Admitted::Fresh)
            );
        }
        assert_eq!(
            pool.admit(
                feeless_variant(&tx, 9, &sender, 9),
                &ledger,
                &params,
                Some(&allow_feeless())
            ),
            Err(Reject::PoolFull),
            "feeless transactions are capped on their own, they never eat the paying pool"
        );
    }

    #[test]
    fn a_feeless_entry_that_no_block_takes_ages_out_of_the_pool() {
        let params = FeeParams::devnet();
        let (mut ledger, tx, _offender) = seeded_evidence(&[14u8; 32]);
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, Some(&allow_feeless())),
            Ok(Admitted::Fresh)
        );
        ledger.set_execution_height(FEELESS_MAX_AGE_HEIGHTS);
        pool.revalidate(&ledger);
        assert_eq!(
            pool.pending_len(),
            1,
            "inside its window the entry still waits for a block"
        );
        ledger.set_execution_height(FEELESS_MAX_AGE_HEIGHTS + 1);
        pool.revalidate(&ledger);
        assert_eq!(
            pool.pending_len(),
            0,
            "past its window a feeless entry no block would take is swept"
        );
    }

    #[test]
    fn evidence_against_an_already_slashed_validator_is_refused() {
        let params = FeeParams::devnet();
        let (mut ledger, tx, offender) = seeded_evidence(&[15u8; 32]);
        assert!(ledger.slash_validator(&offender), "the first slash lands");
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, Some(&allow_feeless())),
            Err(Reject::BadCall),
            "a banned offender cannot be slashed again, so the evidence is not pool traffic"
        );
    }

    fn seeded_evidence(offender_secret: &[u8; 32]) -> (Ledger, Wrapper, String) {
        use qtv_attest::{Attester, Beacon, Block as AttBlock, Parent};

        let params = FeeParams::devnet();
        let offender = crate::keys::validator_address(offender_secret);
        let attester = Attester::from_secret(1, offender_secret, 2_000);
        let offender_pk = attester.attest_public_key().to_vec();

        let beacon = Beacon::genesis();
        let block_a = AttBlock::new(1, [1u8; 32], Parent::Genesis);
        let block_b = AttBlock::new(1, [2u8; 32], Parent::Genesis);
        let a = attester
            .attest(params.chain_id, 1, 1, 0, [0u8; 32], block_a, &beacon)
            .expect("the attester holds a credential for this slot");
        let b = attester
            .attest(params.chain_id, 1, 1, 0, [0u8; 32], block_b, &beacon)
            .expect("the attester holds a credential for this slot");
        let evidence = crate::evidence::Equivocation {
            offender: offender.clone(),
            height: 1,
            view_a: 0,
            view_b: 0,
            slot_a: 1,
            slot_b: 1,
            committee_a: [0u8; 32],
            committee_b: [0u8; 32],
            block_a: block_a.to_bytes(),
            sig_a: a.sig.to_vec(),
            block_b: block_b.to_bytes(),
            sig_b: b.sig.to_vec(),
        };

        let mut ledger = Ledger::new();
        ledger.seed_supply(1_000_000_000);
        ledger.seed_validator_bond(&offender, 2_000 * 1_000_000);
        ledger.set_validator_attest_key(&offender, &offender_pk);

        let call = qtv_tx::Call::new(crate::ledger::evidence_address(), evidence.encode());
        let body = Body::with_context(
            crate::ledger::evidence_address(),
            0,
            0,
            0,
            call,
            0,
            params.chain_id,
        );
        (
            ledger,
            Wrapper::new(body, qtv_tx::SCHEME_LATTICE, Vec::new()),
            offender,
        )
    }

    #[test]
    fn a_no_fee_evidence_transaction_is_admitted_and_a_forged_one_is_refused() {
        let params = FeeParams::devnet();
        let (ledger, tx, _offender) = seeded_evidence(&[9u8; 32]);
        let mut pool = Mempool::new();
        assert_eq!(pool.admit(tx, &ledger, &params, None), Ok(Admitted::Fresh));
        assert_eq!(
            pool.len(),
            1,
            "valid evidence rides with no fee and no signature"
        );

        let (bare, forged, _) = seeded_evidence(&[11u8; 32]);
        let empty = Ledger::new();
        let _ = bare;
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(forged, &empty, &params, None),
            Err(Reject::BadCall),
            "evidence naming an offender with no attestation key in state is refused"
        );
        assert!(pool.is_empty());
    }

    #[test]
    fn the_verify_hint_matches_inline_admission_and_the_verdict_is_honoured() {
        let params = FeeParams::devnet();
        let alice = keypair(1);
        let bob = keypair(2);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 1_000_000_000);
        let key = alice.public_key().to_vec();
        let tx = signed_transfer(
            &alice,
            &bob.address(),
            100,
            0,
            u128::from(params.transfer_fee()),
        );

        let good = AdmitHint {
            signature: Some(VerifyHint {
                public_key: key.clone(),
                ok: true,
            }),
            feeless_ok: None,
            key_register_ok: None,
        };
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, Some(&good)),
            Ok(Admitted::Fresh),
            "a correct hint admits exactly as the inline verify would"
        );

        let bad = AdmitHint {
            signature: Some(VerifyHint {
                public_key: key.clone(),
                ok: false,
            }),
            feeless_ok: None,
            key_register_ok: None,
        };
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, Some(&bad)),
            Err(Reject::BadSignature),
            "the worker verdict is honoured so a false verdict rejects a valid signature"
        );

        let stale = AdmitHint {
            signature: Some(VerifyHint {
                public_key: vec![0u8; key.len()],
                ok: false,
            }),
            feeless_ok: None,
            key_register_ok: None,
        };
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, Some(&stale)),
            Ok(Admitted::Fresh),
            "a hint whose key does not match the sender falls back to a real verify"
        );
    }

    #[test]
    fn the_feeless_hint_is_honoured_for_a_bridge_lane() {
        let params = FeeParams::devnet();
        let (ledger, tx, _offender) = seeded_evidence(&[9u8; 32]);

        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, None),
            Ok(Admitted::Fresh),
            "inline admissibility admits valid evidence"
        );

        let deny = AdmitHint {
            signature: None,
            feeless_ok: Some(false),
            key_register_ok: None,
        };
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, Some(&deny)),
            Err(Reject::BadCall),
            "a false feeless verdict from the worker rejects the submission"
        );

        let (_bare, forged, _offender) = seeded_evidence(&[11u8; 32]);
        let empty = Ledger::new();
        let allow = AdmitHint {
            signature: None,
            feeless_ok: Some(true),
            key_register_ok: None,
        };
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(forged, &empty, &params, Some(&allow)),
            Ok(Admitted::Fresh),
            "the consensus thread consumes the worker verdict rather than re-running the proof"
        );
    }

    #[test]
    fn a_user_registration_transaction_is_refused_from_the_mempool() {
        let params = FeeParams::devnet();
        let alice = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 1_000_000_000);
        let tx = signed_transfer(
            &alice,
            &crate::ledger::registration_address(),
            100,
            0,
            u128::from(params.transfer_fee()),
        );
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, None),
            Err(Reject::BadCall),
            "a user registration tx is refused at admission"
        );
        assert!(pool.is_empty());

        let admitted = pool.admit_batch(vec![tx], &ledger, &params);
        assert!(admitted.is_empty(), "and batch admission drops it too");
        assert!(pool.is_empty());
    }

    #[test]
    fn an_inadmissible_feeless_call_does_not_spend_the_window() {
        let params = FeeParams::devnet();
        let mut pool = Mempool::new();

        let (_bare, forged, _) = seeded_evidence(&[11u8; 32]);
        let empty = Ledger::new();
        assert_eq!(
            pool.admit(forged, &empty, &params, None),
            Err(Reject::BadCall)
        );
        assert_eq!(
            pool.feeless_admits, 0,
            "an inadmissible feeless call must not spend the feeless window"
        );

        let (ledger, valid, _) = seeded_evidence(&[9u8; 32]);
        assert_eq!(
            pool.admit(valid, &ledger, &params, None),
            Ok(Admitted::Fresh)
        );
        assert_eq!(
            pool.feeless_admits, 1,
            "an admitted feeless call spends one unit of the window"
        );
    }

    fn mixed_case(address: &str) -> String {
        let mut out = address.to_string();
        if let Some(pos) = out.rfind(|c: char| c.is_ascii_uppercase()) {
            let lowered = out[pos..=pos].to_ascii_lowercase();
            out.replace_range(pos..=pos, &lowered);
        }
        out
    }

    #[test]
    fn non_canonical_addresses_are_refused_at_admission() {
        let params = FeeParams::devnet();
        let fee = u128::from(params.transfer_fee());
        let attacker = keypair(0);
        let victim = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &attacker, 10_000_000);
        let canonical = attacker.address();
        let alias = canonical.to_ascii_lowercase();
        let mut pool = Mempool::new();

        let tx = signed_transfer(&attacker, &alias, 1_000, 0, fee);
        assert!(
            matches!(
                pool.admit(tx, &ledger, &params, None),
                Err(Reject::BadCall) | Err(Reject::SelfTransfer)
            ),
            "a lowercase aliased recipient must be refused after its signature verifies"
        );

        let call = transfer_call(&victim.address(), 1_000);
        let tx = sign(
            &attacker,
            &Body::new(alias.clone(), 0, TRANSFER_METER, fee, call),
            &[0u8; 32],
        );
        assert_eq!(
            pool.admit(tx, &ledger, &params, None),
            Err(Reject::UnknownSender),
            "a non canonical sender is refused"
        );

        let forged = Wrapper::new(
            Body::new(
                canonical.clone(),
                0,
                TRANSFER_METER,
                fee,
                transfer_call(&mixed_case(&victim.address()), 1_000),
            ),
            attacker.scheme(),
            vec![0u8; 8],
        );
        assert!(
            pool.admit(forged, &ledger, &params, None).is_err(),
            "a hand crafted mixed case recipient is refused at admission"
        );

        let forged = Wrapper::new(
            Body::new(
                canonical.clone(),
                0,
                TRANSFER_METER,
                fee,
                transfer_call("Q1nope", 1_000),
            ),
            attacker.scheme(),
            vec![0u8; 8],
        );
        assert!(
            pool.admit(forged, &ledger, &params, None).is_err(),
            "a hand crafted unparseable recipient is refused at admission"
        );

        let tx = signed_transfer(&attacker, &victim.address(), 1_000, 0, fee);
        assert!(
            pool.admit(tx, &ledger, &params, None).is_ok(),
            "a canonical transfer still admits after the gate"
        );
        assert_eq!(
            pool.len(),
            1,
            "only the canonical transfer entered the pool"
        );
    }

    #[test]
    fn a_non_canonical_sender_is_refused_on_every_lane_not_only_transfers() {
        let params = FeeParams::devnet();
        let fee = u128::from(params.transfer_fee());
        let owner = keypair(5);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &owner, 10_000_000);
        let alias = owner.address().to_ascii_lowercase();
        assert_ne!(
            alias,
            owner.address(),
            "the alias is a distinct surface string"
        );
        let mut pool = Mempool::new();

        let aliased = sign(
            &owner,
            &Body::new(
                alias,
                0,
                TRANSFER_METER,
                fee,
                qtv_tx::Call::new(crate::ledger::gov_system_address(), vec![5]),
            ),
            &[0u8; 32],
        );
        assert_eq!(
            pool.admit(aliased, &ledger, &params, None),
            Err(Reject::UnknownSender),
            "a non canonical sender is refused before lane dispatch, not only on the transfer lane"
        );
        assert_eq!(
            pool.len(),
            0,
            "the aliased special-op did not enter the pool"
        );

        let canonical = sign(
            &owner,
            &Body::new(
                owner.address(),
                0,
                TRANSFER_METER,
                fee,
                qtv_tx::Call::new(crate::ledger::gov_system_address(), vec![5]),
            ),
            &[0u8; 32],
        );
        assert_ne!(
            pool.admit(canonical, &ledger, &params, None),
            Err(Reject::UnknownSender),
            "a canonical sender passes the sender gate and reaches its lane"
        );
    }

    #[test]
    fn a_valid_transfer_is_admitted() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);
        let tx = signed_transfer(
            &alice,
            &bob.address(),
            500,
            0,
            u128::from(params.transfer_fee()),
        );
        let mut pool = Mempool::new();
        assert!(pool.admit(tx, &ledger, &params, None).is_ok());
        assert_eq!(pool.len(), 1);
    }

    fn gov_release(from: &KeyAccount, nonce: u64, fee: u128) -> Wrapper {
        let call = qtv_tx::Call::new(crate::ledger::gov_system_address(), vec![5]);
        let body = Body::new(from.address(), nonce, TRANSFER_METER, fee, call);
        sign(from, &body, &[0u8; 32])
    }

    #[test]
    fn the_mempool_is_bounded_and_a_priority_tx_is_always_includable() {
        let mut params = FeeParams::devnet();
        params.native_asset = crate::fee::QTOV_ASSET_TAG;
        let fee = u128::from(params.transfer_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(4, 100, 2);

        let recipient = keypair(200);
        for i in 0..2u64 {
            let sender = keypair(100 + i);
            fund(&mut ledger, &sender, 10_000_000);
            let tx = signed_transfer(&sender, &recipient.address(), 100, 0, fee);
            assert!(pool.admit(tx, &ledger, &params, None).is_ok());
        }
        for i in 0..2u64 {
            let guardian = keypair(140 + i);
            fund(&mut ledger, &guardian, 10_000_000);
            assert!(pool
                .admit(gov_release(&guardian, 0, fee), &ledger, &params, None)
                .is_ok());
        }
        assert_eq!(pool.len(), 4, "the pool is at its hard cap");

        let crowd = keypair(160);
        fund(&mut ledger, &crowd, 10_000_000);
        let crowd_tx = signed_transfer(&crowd, &recipient.address(), 100, 0, fee);
        assert_eq!(
            pool.admit(crowd_tx, &ledger, &params, None),
            Err(Reject::PoolFull),
            "a fee competing transfer cannot exceed the bound"
        );
        assert_eq!(pool.len(), 4, "the pool stays bounded");

        let sentinel = keypair(170);
        fund(&mut ledger, &sentinel, 10_000_000);
        assert!(
            pool.admit(gov_release(&sentinel, 0, fee), &ledger, &params, None)
                .is_ok(),
            "a safety transaction is always includable through the reserved lane"
        );
        assert_eq!(
            pool.len(),
            4,
            "admitting a safety transaction keeps the pool bounded"
        );
        assert_eq!(
            pool.candidates().iter().filter(|w| is_priority(w)).count(),
            3,
            "the safety transaction displaced a fee competing transfer, not another safety one"
        );
    }

    fn indexes_agree_with_a_fresh_scan(pool: &Mempool) {
        for wrapper in &pool.pending {
            let sender = wrapper.body().sender();
            let scanned = pool
                .pending
                .iter()
                .filter(|w| w.body().sender() == sender)
                .count();
            assert_eq!(
                pool.sender_count(sender),
                scanned,
                "the per sender index drifted from the pool"
            );
            assert!(
                pool.has_pending_from_sender_nonce(sender, wrapper.body().nonce()),
                "a held transaction is missing from the nonce index"
            );
        }
        let scanned_normal = pool.pending.iter().filter(|w| !is_priority(w)).count();
        assert_eq!(
            pool.normal_count, scanned_normal,
            "the normal count drifted from the pool"
        );
        assert_eq!(pool.ids.len(), pool.pending.len(), "the id set drifted");
    }

    #[test]
    fn the_sender_indexes_survive_admission_eviction_and_inclusion() {
        let params = FeeParams::devnet();
        let fee = u128::from(params.transfer_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(8, 4, 2);
        let recipient = keypair(500);
        let senders: Vec<_> = (0..10u64).map(keypair).collect();
        for s in &senders {
            fund(&mut ledger, s, 10_000_000);
        }

        let mut admitted = Vec::new();
        for s in &senders {
            let tx = signed_transfer(s, &recipient.address(), 100, 0, fee);
            let id = tx.id();
            if pool.admit(tx, &ledger, &params, None).is_ok() {
                admitted.push(id);
            }
            indexes_agree_with_a_fresh_scan(&pool);
        }
        assert!(pool.len() <= 8, "the pool respects its cap");
        assert!(!admitted.is_empty(), "some transactions were taken");

        pool.remove_included(&admitted);
        indexes_agree_with_a_fresh_scan(&pool);

        for s in &senders {
            let tx = signed_transfer(s, &recipient.address(), 200, 0, fee);
            let _ = pool.admit(tx, &ledger, &params, None);
            indexes_agree_with_a_fresh_scan(&pool);
        }

        let all: Vec<String> = pool.pending.iter().map(|w| w.id()).collect();
        pool.remove_included(&all);
        indexes_agree_with_a_fresh_scan(&pool);
        assert_eq!(pool.len(), 0);
        assert!(pool.by_sender.is_empty(), "the index empties with the pool");
        assert!(pool.sender_nonces.is_empty());
        assert_eq!(pool.normal_count, 0);
    }

    #[test]
    fn a_per_sender_flood_is_bounded() {
        let params = FeeParams::devnet();
        let fee = u128::from(params.transfer_fee());
        let mut ledger = Ledger::new();
        let mut pool = Mempool::with_limits(64, 3, 2);
        let spammer = keypair(0);
        let recipient = keypair(1);
        fund(&mut ledger, &spammer, 10_000_000);
        let first = signed_transfer(&spammer, &recipient.address(), 100, 0, fee);
        assert!(pool.admit(first, &ledger, &params, None).is_ok());
        for amount in 1..8u64 {
            let flood = signed_transfer(&spammer, &recipient.address(), 100 + amount, 0, fee);
            assert_eq!(
                pool.admit(flood, &ledger, &params, None),
                Err(Reject::SenderQueueFull),
                "a sender cannot queue a second transfer at the same nonce"
            );
        }
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn a_transaction_for_another_chain_is_rejected() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);

        let fee = u128::from(params.transfer_fee());
        let foreign = Body::with_context(
            alice.address(),
            0,
            TRANSFER_METER,
            fee,
            transfer_call(&bob.address(), 500),
            0,
            qtv_tx::TESTNET_CHAIN_ID,
        );
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(sign(&alice, &foreign, &[0u8; 32]), &ledger, &params, None),
            Err(Reject::WrongChain)
        );
        assert!(pool.is_empty());

        let native = Body::with_context(
            alice.address(),
            0,
            TRANSFER_METER,
            fee,
            transfer_call(&bob.address(), 500),
            0,
            params.chain_id,
        );
        assert!(pool
            .admit(sign(&alice, &native, &[0u8; 32]), &ledger, &params, None)
            .is_ok());
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn a_bad_signature_is_refused() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);
        let mut tx = signed_transfer(
            &alice,
            &bob.address(),
            500,
            0,
            u128::from(params.transfer_fee()),
        );
        let mut sig = tx.signature().to_vec();
        sig[0] ^= 1;
        tx = Wrapper::new(tx.body().clone(), tx.scheme(), sig);
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, None),
            Err(Reject::BadSignature)
        );
        assert!(pool.is_empty());
    }

    #[test]
    fn an_unaffordable_transfer_is_refused() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 100);
        let tx = signed_transfer(
            &alice,
            &bob.address(),
            500,
            0,
            u128::from(params.transfer_fee()),
        );
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, None),
            Err(Reject::InsufficientFunds)
        );
    }

    #[test]
    fn pay_what_you_bid_charges_the_bid_clamped_to_the_ceiling() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let account = Account::funded(1_000_000, alice.scheme(), alice.public_key().to_vec());
        let floor = params.transfer_fee();
        let ceiling = params.ceiling_fee();
        assert!(ceiling > floor);

        let at_floor = signed_transfer(&alice, &bob.address(), 100, 0, u128::from(floor));
        assert_eq!(
            plan_from_account(&at_floor, &account, &params).unwrap().fee,
            floor
        );

        let mid = floor + (ceiling - floor) / 2;
        let at_mid = signed_transfer(&alice, &bob.address(), 100, 0, u128::from(mid));
        assert_eq!(
            plan_from_account(&at_mid, &account, &params).unwrap().fee,
            mid
        );

        let over = signed_transfer(&alice, &bob.address(), 100, 0, u128::from(ceiling) * 100);
        assert_eq!(
            plan_from_account(&over, &account, &params).unwrap().fee,
            ceiling
        );

        let under = signed_transfer(&alice, &bob.address(), 100, 0, u128::from(floor) - 1);
        assert_eq!(
            plan_from_account(&under, &account, &params),
            Err(Reject::FeeTooLow)
        );
    }

    #[test]
    fn a_wrong_nonce_is_refused() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);
        let tx = signed_transfer(
            &alice,
            &bob.address(),
            500,
            3,
            u128::from(params.transfer_fee()),
        );
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, None),
            Err(Reject::BadNonce {
                expected: 0,
                got: 3
            })
        );
    }

    #[test]
    fn an_unsupported_scheme_is_refused_as_such_not_as_a_bad_signature() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);
        let good = signed_transfer(
            &alice,
            &bob.address(),
            500,
            0,
            u128::from(params.transfer_fee()),
        );
        let tx = Wrapper::new(good.body().clone(), 99, good.signature().to_vec());
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx, &ledger, &params, None),
            Err(Reject::UnsupportedScheme)
        );
        assert!(pool.is_empty());
    }

    #[test]
    fn a_resubmission_is_known_and_idempotent() {
        let params = FeeParams::devnet();
        let alice = keypair(0);
        let bob = keypair(1);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);
        let tx = signed_transfer(
            &alice,
            &bob.address(),
            500,
            0,
            u128::from(params.transfer_fee()),
        );
        let mut pool = Mempool::new();
        assert_eq!(
            pool.admit(tx.clone(), &ledger, &params, None),
            Ok(Admitted::Fresh)
        );
        assert_eq!(pool.admit(tx, &ledger, &params, None), Ok(Admitted::Known));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn candidates_order_by_fee_then_sender_and_nonce() {
        let params = FeeParams::devnet();
        let base = u128::from(params.transfer_fee());
        let alice = keypair(0);
        let bob = keypair(1);
        let carol = keypair(2);
        let mut ledger = Ledger::new();
        fund(&mut ledger, &alice, 10_000);
        fund(&mut ledger, &bob, 10_000);
        let low = signed_transfer(&alice, &carol.address(), 100, 0, base);
        let high = signed_transfer(&bob, &carol.address(), 100, 0, base + 5);
        let mut pool = Mempool::new();
        pool.admit(low.clone(), &ledger, &params, None).unwrap();
        pool.admit(high.clone(), &ledger, &params, None).unwrap();
        let ordered = pool.candidates();
        assert_eq!(ordered[0].id(), high.id());
        assert_eq!(ordered[1].id(), low.id());
    }

    #[test]
    fn top_candidates_matches_the_sorted_prefix_and_find_pending_locates_by_id() {
        let params = FeeParams::devnet();
        let base = u128::from(params.transfer_fee());
        let carol = keypair(99);
        let mut ledger = Ledger::new();
        let mut pool = Mempool::new();
        let mut submitted = Vec::new();
        for i in 0..12u64 {
            let sender = keypair(i);
            fund(&mut ledger, &sender, 10_000);
            let tx = signed_transfer(&sender, &carol.address(), 100, 0, base + u128::from(i));
            pool.admit(tx.clone(), &ledger, &params, None).unwrap();
            submitted.push(tx);
        }
        assert_eq!(pool.pending_len(), 12, "every admitted tx is pending");
        let full = ids(&pool.candidates());
        for k in [1usize, 5, 11, 12, 20] {
            assert_eq!(
                ids(&pool.top_candidates(k)),
                full[..k.min(full.len())].to_vec(),
                "top_candidates({k}) equals the sorted prefix of candidates()"
            );
        }
        let target = &submitted[7];
        assert_eq!(
            pool.find_pending(&target.id()).map(|w| w.id()),
            Some(target.id()),
            "find_pending returns the pending tx by id"
        );
        assert_eq!(
            pool.find_pending("QTX1notinthepool"),
            None,
            "find_pending returns None for an id that is not pending"
        );
    }

    fn ids(txs: &[Wrapper]) -> Vec<String> {
        txs.iter().map(Wrapper::id).collect()
    }

    fn mixed_batch(params: &FeeParams) -> (Ledger, Vec<Wrapper>) {
        let count = 64u64;
        let keys: Vec<KeyAccount> = (0..count).map(keypair).collect();
        let mut ledger = Ledger::new();
        for (i, key) in keys.iter().enumerate().take(60) {
            let balance = if i == 42 { 1 } else { 5_000_000 };
            fund(&mut ledger, key, balance);
        }
        let fee = u128::from(params.transfer_fee());

        let mut batch = Vec::new();
        for i in 0..40u64 {
            let sender = i as usize;
            let recipient = 40 + (i % 20) as usize;
            batch.push(signed_transfer(
                &keys[sender],
                &keys[recipient].address(),
                1_000,
                0,
                fee,
            ));
        }
        let good = signed_transfer(&keys[40], &keys[41].address(), 500, 0, fee);
        let mut sig = good.signature().to_vec();
        sig[0] ^= 1;
        batch.push(Wrapper::new(good.body().clone(), good.scheme(), sig));
        batch.push(signed_transfer(&keys[41], &keys[42].address(), 500, 5, fee));
        batch.push(signed_transfer(
            &keys[42],
            &keys[43].address(),
            1_000_000,
            0,
            fee,
        ));
        batch.push(signed_transfer(&keys[43], &keys[43].address(), 100, 0, fee));
        batch.push(signed_transfer(&keys[60], &keys[44].address(), 100, 0, fee));

        (ledger, batch)
    }

    #[test]
    fn admit_batch_matches_per_transaction_admit_across_core_counts() {
        let params = FeeParams::devnet();
        let (ledger, batch) = mixed_batch(&params);

        let mut reference = Mempool::new();
        for tx in &batch {
            let _ = reference.admit(tx.clone(), &ledger, &params, None);
        }
        let reference_ids = ids(&reference.candidates());
        assert!(
            !reference.is_empty() && reference.len() < batch.len(),
            "the batch must both admit and refuse transactions"
        );

        for cores in [1usize, 2, 4, 8, 24] {
            let mut pool = Mempool::new();
            pool.admit_batch_across(batch.clone(), &ledger, &params, cores);
            assert_eq!(
                ids(&pool.candidates()),
                reference_ids,
                "the batch admitted set differs from per transaction admit at {cores} cores"
            );
            assert_eq!(
                pool.len(),
                reference.len(),
                "the batch admitted count differs at {cores} cores"
            );
        }

        let mut public = Mempool::new();
        let admitted = public.admit_batch(batch.clone(), &ledger, &params);
        assert_eq!(ids(&public.candidates()), reference_ids);
        assert_eq!(ids(&admitted), ids(&reference.pending));
    }
}
