// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;

use qtv_attest::committee::CommitteeDigest;
use qtv_attest::{Attestation, Certificate};
use qtv_block::light::{encode_roster, roster_commitment, roster_commitment_key, RosterEntry};
use qtv_block::{event_root, transaction_root, Block as ChainBlock, Header};
use qtv_codec::{to_bytes, Decoder};
use qtv_net::{Identity, PeerId};
use qtv_node::consensus::{
    genesis_beacon, header_value, Beacon, Block as ConsensusBlock, Consensus, FinalityLedger,
    FinalityStatus, Parent, Selection, ValidatorRegistration,
};
use qtv_node::evidence::{
    DoubleFinality, Equivocation, EvidencePool, FinalityVote, LockViolation, PrevoteEquivocation,
    ProposalEquivocation, ProposalShape, SignedPrecommit, SignedPrevote, SignedProposal,
};
use qtv_node::fee::FeeParams;
use qtv_node::ledger::{
    account_key, evidence_address, registration_address, Account, BlockEvent, Ledger, SideEvent,
    EVENT_BRIDGE_BURN, NATIVE_EVENT_SOURCE,
};
use qtv_node::mempool::{Admitted, Mempool, Reject};
use qtv_node::node::{execute_ordered, reweigh_roster_for_epoch, Genesis, GenesisAccount};
use qtv_node::watermark::{LockFile, PrevoteGuard, SignGuard};
use qtv_sampler::committee::PublishedReveal;
use qtv_store::{
    BlockStore, BurnArchive, BurnArchiveEntry, EventStore, RosterArchive, RosterArchiveEntry,
    StateStore, TxIndex,
};
use qtv_tx::{Body, Call, Wrapper};

use crate::config::{DevnetConfig, NodeConfig};
use crate::wire::{
    decode_register_note, encode_register_note, lock_from_bytes, lock_to_bytes, CodedProposal,
    LockedBlock, Message, PrevoteNote, Proposal, RegisterNote, RevealNote, ViewChange,
};
use qtv_sampler::onetime::Root;

pub type Height = u64;

pub type View = u64;

pub fn p2p_identity(secret: &[u8; 32]) -> Identity {
    Identity::from_seed(&qtv_node::keys::p2p_identity_seed(secret))
}

pub fn peer_id_of(public: &qtv_crypto::ml_dsa::PublicKey) -> PeerId {
    PeerId::from_public(public)
}

pub fn p2p_peer_id(secret: &[u8; 32]) -> PeerId {
    p2p_identity(secret).peer_id()
}

#[cfg(any(test, feature = "test-fixtures"))]
pub fn node_identity(id: u64) -> Identity {
    p2p_identity(&qtv_node::keys::fixture_secret(id))
}

#[cfg(any(test, feature = "test-fixtures"))]
pub fn node_peer_id(id: u64) -> PeerId {
    p2p_peer_id(&qtv_node::keys::fixture_secret(id))
}

pub fn leader_for(selection: &Selection, view: View) -> u64 {
    let members = &selection.members;
    if members.is_empty() {
        return selection.leader;
    }
    let base = members
        .iter()
        .position(|&id| id == selection.leader)
        .unwrap_or(0);
    let offset = (view % members.len() as u64) as usize;
    members[(base + offset) % members.len()]
}

const GENESIS_COMMIT_HEIGHT: Height = 0;

const RESTART_HOLD_TIMEOUTS: u8 = 2;

const MAX_ROUND_ATTESTATIONS: usize = 8192;
const MAX_RELAY_BLOCKS_PER_VIEW: usize = 2;
const MAX_RELAY_BUCKETS: usize = 1 << 16;

const MAX_ATTESTATIONS_PER_SENDER: usize = 64;
const MAX_SEEN_ATTESTATIONS: usize = 4 * MAX_ROUND_ATTESTATIONS;
const TX_POSITION_BITS: u32 = 24;
const TX_POSITION_UNKNOWN: u64 = (1 << TX_POSITION_BITS) - 1;
const SERVED_BLOCK_CACHE: usize = 32;
const SERVED_DECODE_BYTES_PER_SEC: usize = 16 * 1024 * 1024;
const PEER_SERVE_BYTES_PER_SEC: usize = SERVED_DECODE_BYTES_PER_SEC / 2;
pub(crate) const LOCAL_SERVE_PEER: u64 = u64::MAX;

pub struct ServedBlock {
    pub block: ChainBlock,
    ids: std::sync::OnceLock<Vec<String>>,
}

impl ServedBlock {
    pub fn ids(&self) -> &[String] {
        self.ids
            .get_or_init(|| self.block.body().iter().map(|w| w.id()).collect())
    }

    pub fn ids_prefix(&self, limit: usize) -> Vec<String> {
        match self.ids.get() {
            Some(ids) => ids.iter().take(limit).cloned().collect(),
            None => self
                .block
                .body()
                .iter()
                .take(limit)
                .map(|w| w.id())
                .collect(),
        }
    }
}

const FINALIZED_RETAINED: usize = 512;

const STATE_COMPACT_CHECK_BLOCKS: u64 = 1000;
const STATE_COMPACT_STAGGER: u64 = 137;

const MAX_FUTURE_PROPOSALS: usize = 256;
const MAX_OUTBOX: usize = 4096;
const MAX_BLOCK_TIME_AHEAD_SECS: u64 = 15;
const MAX_BLOCK_BODY_BYTES: usize = 6 * 1024 * 1024;

const PROPOSAL_TARGET_BYTES: usize = 6 * 1024 * 1024;
const MAX_SERVE_BYTES: usize = 12 * 1024 * 1024;

fn locked_body_fits(block: &LockedBlock) -> bool {
    block.body.is_empty()
        || (body_bytes(&block.body) <= MAX_BLOCK_BODY_BYTES
            && transaction_root(&block.body) == *block.header.transaction_root())
}

fn lock_body_present(block: &LockedBlock) -> bool {
    transaction_root(&block.body) == *block.header.transaction_root()
}

fn body_bytes(body: &[Wrapper]) -> usize {
    body.iter()
        .map(|wrapper| to_bytes(wrapper).len())
        .fold(0usize, usize::saturating_add)
}

const MAX_FUTURE_PROPOSAL_BYTES: usize = 16 * 1024 * 1024;

const MAX_PREVOTE_EVIDENCE: usize = 256;

const MAX_WATCHED_PREVOTES: usize = 4_096;

const WATCH_VIEW_WINDOW: View = 64;

fn proposal_weight(proposal: &Proposal) -> usize {
    proposal
        .body
        .iter()
        .map(|w| w.body().call().args().len() + w.signature().len() + 256)
        .sum::<usize>()
        + proposal.justification.len() * 512
        + 1024
}

const MAX_VIEW: View = 1 << 20;

const ATTESTATION_VIEW_LOOKAHEAD: View = 16;

const MAX_POLKA_REJECTS_PER_SENDER: u32 = 8;

const MAX_VIEW_CHANGES_PER_SENDER: usize = 64;
const MAX_ROUND_VIEW_CHANGES: usize = 8192;

const MAX_JUSTIFICATION_VERIFICATIONS: u64 = 4 * qtv_sampler::params::COMMITTEE_BUDGET;

fn evict_fairly<T>(buffer: &mut Vec<T>, incoming: u64, sender_of: impl Fn(&T) -> u64) {
    let mut counts: std::collections::HashMap<u64, usize> = std::collections::HashMap::new();
    for item in buffer.iter() {
        *counts.entry(sender_of(item)).or_default() += 1;
    }
    let heaviest = counts
        .iter()
        .max_by_key(|(id, count)| (**count, **id != incoming, std::cmp::Reverse(**id)))
        .map(|(id, _)| *id);
    let Some(heaviest) = heaviest else {
        return;
    };
    if let Some(pos) = buffer.iter().position(|item| sender_of(item) == heaviest) {
        buffer.remove(pos);
    }
}

const MAX_JUSTIFICATION_CACHE: usize = 4096;

const EVIDENCE_WINDOW: Height = 256;

const MAX_SERVE_BLOCKS: u64 = 256;

#[derive(Debug)]
pub enum RoundError {
    Io(io::Error),
    GenesisMismatch,
    Net(qtv_net::Error),
    NoCommittee,
    NotFinalized,
    ProposalRejected,
    NotStaged,
    NotDrawn,
    Decode,
    StateRootMismatch {
        height: Height,
        block_root: [u8; 32],
        state_root: Option<[u8; 32]>,
    },
    Coding(crate::coded::CodedError),
    GenesisOverSupply {
        supply: u64,
        max: u64,
    },
    GenesisSupplyMismatch {
        computed: u64,
        declared: u64,
    },
    StateBehindBlocks {
        head: Height,
        committed: Option<Height>,
    },
    WatermarkBehindBlocks {
        head: Height,
    },
}

impl From<io::Error> for RoundError {
    fn from(error: io::Error) -> Self {
        RoundError::Io(error)
    }
}

impl From<qtv_net::Error> for RoundError {
    fn from(error: qtv_net::Error) -> Self {
        RoundError::Net(error)
    }
}

impl From<crate::coded::CodedError> for RoundError {
    fn from(error: crate::coded::CodedError) -> Self {
        RoundError::Coding(error)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SyncError {
    WrongHeight,
    WrongParent,
    WrongBeacon,
    WrongTime,
    NoCommittee,
    BadCertificate,
    WrongSubject,
    UnverifiedCertificate,
    WrongStateRoot,
    CheckpointConflict,
    FinalityViolation,
    Oversized,
    WrongProposer,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    pub height: Height,
    pub value: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fatal {
    DoubleSignRefused {
        height: Height,
        view: View,
    },
    FinalityViolation {
        height: Height,
        finalized: [u8; 32],
        conflicting: [u8; 32],
    },
    PersistFailed {
        height: Height,
    },
}

pub struct FinalizedBlock {
    pub block: ChainBlock,
    pub leader: u64,
    pub attesters: Vec<u64>,
}

impl FinalizedBlock {
    pub fn header(&self) -> &Header {
        self.block.header()
    }

    pub fn header_hash(&self) -> [u8; 32] {
        self.block.header_hash()
    }

    pub fn id(&self) -> String {
        self.block.id()
    }

    pub fn encoded(&self) -> Vec<u8> {
        to_bytes(&self.block)
    }
}

struct Staged {
    view: View,
    header: Header,
    body: Vec<Wrapper>,
    block: ConsensusBlock,
    included_ids: Vec<String>,
    ledger: Ledger,
    justification: Vec<ViewChange>,
    pol: Option<View>,
}

struct Lock {
    view: View,
    pol: Option<View>,
    value: [u8; 32],
    block: LockedBlock,
    polka: Certificate,
}

const EVENTS_CACHED_HEIGHTS: Height = 1024;

fn tx_key(tx_id: &str) -> [u8; 32] {
    qtv_crypto::sha3::sha3_256(tx_id.as_bytes())
}

pub struct DevNode {
    id: u64,
    identity: Identity,
    ledger: Ledger,
    mempool: Mempool,
    consensus: Consensus,
    base_roster: Vec<ValidatorRegistration>,
    reveals: Vec<PublishedReveal>,
    fee_params: FeeParams,
    beacon: Beacon,
    height: Height,
    view: View,
    parent_header_hash: [u8; 32],
    parent_time: u64,
    parent_val: Parent,
    genesis_time: u64,
    genesis_hash: [u8; 32],
    block_store: BlockStore,
    event_store: EventStore,
    side_event_store: EventStore,
    state_store: StateStore,
    burn_archive: BurnArchive,
    roster_archive: RosterArchive,
    outbox: Vec<Wrapper>,
    staged: Option<Staged>,
    lock: Option<Lock>,
    round_atts: Vec<Attestation>,
    round_atts_seq: u64,
    finalize_failed_at: Option<(u64, qtv_attest::Block)>,
    seen_atts: std::collections::HashSet<[u8; 32]>,
    attest_relayed: std::collections::HashMap<(u64, u64), std::collections::HashSet<Vec<u8>>>,
    prevotes: Vec<Attestation>,
    future_props: Vec<Proposal>,
    view_changes: Vec<ViewChange>,
    polka_rejects: HashMap<u64, u32>,
    justification_verified: HashSet<[u8; 32]>,
    silent: bool,
    selection_cache: RefCell<Option<Selection>>,
    frozen_for: Option<Height>,
    served_blocks: RefCell<std::collections::VecDeque<(Height, std::sync::Arc<ServedBlock>)>>,
    served_budget: std::cell::Cell<(std::time::Instant, usize)>,
    rpc_budget: std::cell::Cell<(std::time::Instant, usize)>,
    peer_served_budgets: RefCell<std::collections::HashMap<u64, (std::time::Instant, usize)>>,
    served_saturated: std::cell::Cell<bool>,
    chain: Vec<FinalizedBlock>,
    slashed: Vec<u64>,
    finalized_votes: std::collections::BTreeMap<(Height, [u8; 32]), Vec<Attestation>>,
    double_finality: Vec<DoubleFinality>,
    prevotes_seen: HashMap<(u64, View), SignedPrevote>,
    prevote_equivocations: Vec<PrevoteEquivocation>,
    proposals_seen: HashMap<(u64, View), SignedProposal>,
    proposal_equivocations: Vec<ProposalEquivocation>,
    precommits_seen: HashMap<u64, Vec<SignedPrecommit>>,
    lock_violations: Vec<LockViolation>,
    tx_index: TxIndex,
    prevoted: std::collections::BTreeMap<View, [u8; 32]>,
    events_by_height: HashMap<Height, Vec<BlockEvent>>,
    side_events_by_height: HashMap<Height, Vec<SideEvent>>,
    block_messages: HashMap<u64, Vec<u8>>,
    epoch_roots: HashMap<u64, Root>,
    epoch_conflicted: HashSet<u64>,
    next_roots: std::collections::BTreeMap<u64, Root>,
    next_conflicted: std::collections::BTreeSet<u64>,
    next_for: u64,
    pending_notes: Vec<RegisterNote>,
    sign_guard: Option<SignGuard>,
    prevote_guard: Option<PrevoteGuard>,
    proposal_guard: Option<PrevoteGuard>,
    restart_hold: u8,
    store_lock: Option<std::fs::File>,
    lock_file: LockFile,
    finality: FinalityLedger,
    guarded_height: Option<Height>,
    fatal: Option<Fatal>,
    checkpoint: Option<Checkpoint>,
    evidence_pool: EvidencePool,
    genesis_accounts: Vec<GenesisAccount>,
    genesis_supply: u64,
}

fn vesting_escrow_total(genesis: &Genesis) -> u64 {
    let mut by_addr: std::collections::BTreeMap<&str, (u64, u64)> =
        std::collections::BTreeMap::new();
    for v in &genesis.vesting {
        by_addr.insert(v.address.as_str(), (v.grant.total, v.grant.claimed));
    }
    by_addr.values().fold(0u64, |acc, (total, claimed)| {
        acc.saturating_add(total.saturating_sub(*claimed))
    })
}

fn genesis_supply_value(genesis: &Genesis, roster: &[ValidatorRegistration]) -> u64 {
    let mut supply: u64 = 0;
    for account in &genesis.accounts {
        supply = supply.saturating_add(account.balance);
    }
    supply = supply.saturating_add(qtv_staking::STAKING_POOL);
    for v in roster {
        let bond = v.stake.saturating_mul(qtv_staking::NATIVE_UNIT as u64);
        supply = supply.saturating_add(bond);
    }
    supply = supply.saturating_add(vesting_escrow_total(genesis));
    supply
}

impl DevNode {
    pub fn open(node: &NodeConfig, devnet: &DevnetConfig) -> Result<DevNode, RoundError> {
        qtv_node::bind_genesis(devnet.genesis_hash).map_err(|_| RoundError::GenesisMismatch)?;
        std::fs::create_dir_all(&node.store_dir)?;
        let store_lock = qtv_node::watermark::hold(&node.store_dir.join("node"))?;
        let block_store = BlockStore::open(node.store_dir.join("blocks.log"))?;
        let event_store = EventStore::open(node.store_dir.join("events.log"))?;
        let tx_index = TxIndex::open(node.store_dir.join("txindex"))?;
        let side_event_store = EventStore::open(node.store_dir.join("side_events.log"))?;
        let floor = block_store.head_height().map(|head| head.saturating_sub(1));
        let state_store = StateStore::open_with_floor(node.store_dir.join("state.log"), floor)?;
        let burn_archive = BurnArchive::open(node.store_dir.join("burns.log"))?;
        let roster_archive = RosterArchive::open(node.store_dir.join("rosters.log"))?;
        let mut sign_guard = SignGuard::open(node.store_dir.join("sign.watermark"))?;
        let mut prevote_guard = PrevoteGuard::open(node.store_dir.join("prevote.watermark"))?;
        let mut proposal_guard = PrevoteGuard::open(node.store_dir.join("proposal.watermark"))?;
        if let Some(head) = block_store.head_height() {
            if sign_guard.mark().is_none() || prevote_guard.mark().is_none() {
                return Err(RoundError::WatermarkBehindBlocks { head });
            }
            sign_guard.raise_to(head)?;
            prevote_guard.raise_to(head)?;
            proposal_guard.raise_to(head)?;
        }
        let lock_file = LockFile::open(node.store_dir.join("lock.state"));

        let roster: Vec<ValidatorRegistration> = devnet.roster();
        let restart_hold = if block_store.head_height().is_some() && roster.len() > 1 {
            RESTART_HOLD_TIMEOUTS
        } else {
            0
        };

        let genesis = devnet.genesis();
        let genesis_accounts = genesis.accounts.clone();
        let genesis_supply = genesis_supply_value(&genesis, &roster);
        if genesis_supply == u64::MAX {
            return Err(RoundError::GenesisOverSupply {
                supply: genesis_supply,
                max: u64::MAX,
            });
        }
        if let Some(declared) = devnet.declared_supply {
            if genesis_supply != declared {
                return Err(RoundError::GenesisSupplyMismatch {
                    computed: genesis_supply,
                    declared,
                });
            }
        }

        let secret = qtv_wipe::Zeroizing::new(node.secret);
        let secret: &[u8; 32] = &secret;
        let mut dev = DevNode {
            id: node.id,
            identity: p2p_identity(secret),
            ledger: Ledger::new(),
            mempool: Mempool::new(),
            consensus: Consensus::with_slots(
                qtv_node::consensus::ChainBinding::new(
                    devnet.fee_params.chain_id,
                    devnet.genesis_hash,
                ),
                node.id,
                secret,
                roster.clone(),
                devnet.slots,
            ),
            base_roster: roster,
            reveals: Vec::new(),
            fee_params: devnet.fee_params,
            beacon: genesis_beacon(),
            height: qtv_bft::params::MIN_HEIGHT,
            view: 0,
            parent_header_hash: [0u8; 32],
            parent_time: 0,
            parent_val: Parent::Genesis,
            genesis_time: devnet.genesis_time,
            genesis_hash: devnet.genesis_hash,
            block_store,
            event_store,
            side_event_store,
            state_store,
            burn_archive,
            roster_archive,
            outbox: Vec::new(),
            staged: None,
            lock: None,
            round_atts: Vec::new(),
            round_atts_seq: 0,
            finalize_failed_at: None,
            seen_atts: std::collections::HashSet::new(),
            attest_relayed: std::collections::HashMap::new(),
            prevotes: Vec::new(),
            future_props: Vec::new(),
            view_changes: Vec::new(),
            polka_rejects: HashMap::new(),
            justification_verified: HashSet::new(),
            silent: false,
            selection_cache: RefCell::new(None),
            frozen_for: None,
            served_blocks: RefCell::new(std::collections::VecDeque::new()),
            served_budget: std::cell::Cell::new((std::time::Instant::now(), 0)),
            rpc_budget: std::cell::Cell::new((std::time::Instant::now(), 0)),
            peer_served_budgets: RefCell::new(std::collections::HashMap::new()),
            served_saturated: std::cell::Cell::new(false),
            chain: Vec::new(),
            slashed: Vec::new(),
            finalized_votes: std::collections::BTreeMap::new(),
            double_finality: Vec::new(),
            prevotes_seen: HashMap::new(),
            prevote_equivocations: Vec::new(),
            proposals_seen: HashMap::new(),
            proposal_equivocations: Vec::new(),
            precommits_seen: HashMap::new(),
            lock_violations: Vec::new(),
            tx_index,
            prevoted: std::collections::BTreeMap::new(),
            events_by_height: HashMap::new(),
            side_events_by_height: HashMap::new(),
            block_messages: HashMap::new(),
            epoch_roots: HashMap::new(),
            epoch_conflicted: HashSet::new(),
            next_roots: std::collections::BTreeMap::new(),
            next_conflicted: std::collections::BTreeSet::new(),
            next_for: 1,
            pending_notes: Vec::new(),
            sign_guard: Some(sign_guard),
            prevote_guard: Some(prevote_guard),
            proposal_guard: Some(proposal_guard),
            restart_hold,
            store_lock: Some(store_lock),
            lock_file,
            finality: FinalityLedger::new(),
            guarded_height: None,
            fatal: None,
            checkpoint: None,
            evidence_pool: EvidencePool::new(),
            genesis_accounts,
            genesis_supply,
        };

        dev.ledger.set_heights_per_epoch(dev.consensus.epoch_len());
        dev.refuse_state_behind_blocks()?;
        if let Some(committed) = dev.state_store.committed_height() {
            dev.block_store.truncate_to_height(committed)?;
            dev.event_store.truncate_to_height(committed)?;
            dev.side_event_store.truncate_to_height(committed)?;
            dev.burn_archive.truncate_to_height(committed)?;
            dev.roster_archive.truncate_to_height(committed)?;
        }

        if dev.block_store.is_empty() {
            dev.init_genesis(&genesis)?;
        } else {
            dev.reload()?;
        }
        dev.restore_lock()?;
        Ok(dev)
    }

    fn restore_lock(&mut self) -> Result<(), RoundError> {
        let Some((height, payload)) = self.lock_file.load()? else {
            return Ok(());
        };
        if height != self.height {
            return Ok(());
        }
        let (view, pol, value, block, polka) =
            lock_from_bytes(&payload).map_err(|_| RoundError::Decode)?;
        if header_value(&block.header.hash()) != value {
            return Err(RoundError::Decode);
        }
        let _ = self.stage_from(&block.header, &block.body, view, pol);
        if view > self.view {
            self.view = view;
        }
        self.lock = Some(Lock {
            view,
            pol,
            value,
            block,
            polka,
        });
        Ok(())
    }

    fn init_genesis(&mut self, genesis: &Genesis) -> Result<(), RoundError> {
        let held = self.state_store.head();
        let mut supply: u64 = 0;
        for account in &genesis.accounts {
            let funded =
                Account::funded(account.balance, account.scheme, account.public_key.clone());
            self.ledger.set_account(&account.address, &funded);
            self.state_store
                .put_account(account_key(&account.address), to_bytes(&funded))?;
            supply = supply.saturating_add(account.balance);
        }
        for v in &genesis.vesting {
            self.ledger.seed_vesting_grant(&v.address, &v.grant);
        }
        for v in &genesis.locks {
            self.ledger.seed_balance_lock(&v.address, &v.grant);
        }
        for addr in &genesis.freezes {
            self.ledger.seed_frozen(addr);
        }
        self.ledger.set_execution_time(self.genesis_time);
        let escrow_total: u64 = vesting_escrow_total(genesis);
        if escrow_total > 0 {
            let escrow = qtv_node::ledger::vesting_escrow_address();
            let funded = Account::funded(escrow_total, 0, Vec::new());
            self.ledger.set_account(&escrow, &funded);
            self.state_store
                .put_account(account_key(&escrow), to_bytes(&funded))?;
            supply = supply.saturating_add(escrow_total);
        }
        for (key, value) in self.ledger.seed_grants_account() {
            self.state_store.put_account(key, value)?;
        }
        let (pool_key, pool_value) = self.ledger.seed_stake_pool(qtv_staking::STAKING_POOL);
        self.state_store.put_account(pool_key, pool_value)?;
        supply = supply.saturating_add(qtv_staking::STAKING_POOL);
        let mut validator_ids: Vec<[u8; 32]> = Vec::new();
        for v in &self.base_roster {
            let address = &v.bond_address;
            let bond = v.stake.saturating_mul(qtv_staking::NATIVE_UNIT as u64);
            if let Some((bond_key, bond_value)) =
                self.ledger
                    .seed_validator_bond_at(address, bond, self.genesis_time / 86_400)
            {
                self.state_store.put_account(bond_key, bond_value)?;
                supply = supply.saturating_add(bond);
            }
            if let Some((attest_key, attest_value)) =
                self.ledger.seed_validator_attest_key(address, &v.attest_pk)
            {
                self.state_store.put_account(attest_key, attest_value)?;
            }
            if let Ok(payload) = qtv_idfmt::parse_address(address) {
                if let Ok(id) = <[u8; 32]>::try_from(payload) {
                    validator_ids.push(id);
                }
            }
        }
        let (validators_key, validators_value) = self.ledger.seed_validator_set(&validator_ids);
        self.state_store
            .put_account(validators_key, validators_value)?;
        let (hash_key, hash_value) = self.ledger.seed_chain_genesis_hash(&self.genesis_hash);
        self.state_store.put_account(hash_key, hash_value)?;
        if let Some(dest_chain) = genesis.bridge_dest_chain {
            let (dest_key, dest_value) = self.ledger.seed_bridge_dest_chain(dest_chain);
            self.state_store.put_account(dest_key, dest_value)?;
        }
        if let Some(era) = genesis.bridge_era {
            let (era_key, era_value) = self.ledger.seed_bridge_era(&era);
            self.state_store.put_account(era_key, era_value)?;
        }
        if let Some(ceiling) = genesis.bridge_exit_max_amount {
            let (ceiling_key, ceiling_value) = self.ledger.seed_bridge_exit_max_amount(ceiling);
            self.state_store.put_account(ceiling_key, ceiling_value)?;
        }
        if let Some(ref operators) = genesis.bridge_operators {
            if let Some((op_key, op_value)) = self.ledger.seed_bridge_operator_set(operators) {
                self.state_store.put_account(op_key, op_value)?;
            }
        }
        for asset in &genesis.bridged_assets {
            let (asset_key, asset_value) = self.ledger.register_bridged_asset(
                &asset.asset_id,
                asset.cap,
                asset.epoch_cap,
                asset.requires_stark,
            );
            self.state_store.put_account(asset_key, asset_value)?;
        }
        if !genesis.guardians.members.is_empty() {
            let (guardian_key, guardian_value) = self.ledger.seed_guardian_set(&genesis.guardians);
            self.state_store.put_account(guardian_key, guardian_value)?;
        }
        let pinned = genesis_supply_value(genesis, &self.base_roster);
        if supply != pinned {
            return Err(RoundError::GenesisSupplyMismatch {
                computed: supply,
                declared: pinned,
            });
        }
        let (supply_key, supply_value) = self.ledger.seed_supply(supply);
        self.state_store.put_account(supply_key, supply_value)?;
        for (key, value) in self.ledger.take_dirty_entries() {
            match value {
                Some(value) => self.state_store.put_account(key, value)?,
                None => self.state_store.delete_account(key)?,
            }
        }
        let root = self.ledger.q_root();
        if let Some(held) = held {
            if held != root {
                return Err(RoundError::StateRootMismatch {
                    height: GENESIS_COMMIT_HEIGHT,
                    block_root: root,
                    state_root: Some(held),
                });
            }
        }
        self.state_store.commit(GENESIS_COMMIT_HEIGHT, root)?;
        self.ledger.clear_dirty();
        self.refresh_committee();
        Ok(())
    }

    fn slot(&self) -> u64 {
        self.consensus.slot_for(self.height)
    }

    fn rotate_consensus(&mut self, epoch: u64, roster: Vec<ValidatorRegistration>) {
        let tree_epoch = if epoch == 0
            || self.epoch_roots.contains_key(&self.id)
            || self.epoch_conflicted.contains(&self.id)
        {
            epoch
        } else {
            0
        };
        self.consensus
            .rotate_to_epoch_with_tree(epoch, tree_epoch, roster);
    }

    fn epoch_roster(&self) -> Vec<ValidatorRegistration> {
        self.epoch_roster_for(self.consensus.epoch_for(self.height))
    }

    fn epoch_roster_for(&self, epoch: u64) -> Vec<ValidatorRegistration> {
        reweigh_roster_for_epoch(&self.ledger, &self.base_roster, epoch)
            .into_iter()
            .map(|mut r| {
                if epoch != 0 {
                    r.root = match self.epoch_roots.get(&r.id) {
                        Some(root) => *root,
                        None if self.epoch_conflicted.contains(&r.id) => UNSEATED_ROOT,
                        None => r.root,
                    };
                }
                r
            })
            .collect()
    }

    fn prospective_roster(&self, ledger: &Ledger, epoch: u64) -> Vec<ValidatorRegistration> {
        let carried = self.next_for == epoch;
        reweigh_roster_for_epoch(ledger, &self.base_roster, epoch)
            .into_iter()
            .map(|mut r| {
                if carried {
                    r.root = match self.next_roots.get(&r.id) {
                        Some(root) => *root,
                        None if self.next_conflicted.contains(&r.id) => UNSEATED_ROOT,
                        None => r.root,
                    };
                }
                r
            })
            .collect()
    }

    fn closes_epoch(&self, height: Height) -> Option<u64> {
        let next = self.consensus.epoch_for(height.saturating_add(1));
        (next != self.consensus.epoch_for(height)).then_some(next)
    }

    fn seal_epoch_roster(&self, ledger: &mut Ledger, height: Height) {
        if let Some(next) = self.closes_epoch(height) {
            let entries = roster_entries(&self.prospective_roster(ledger, next));
            ledger.set_roster_commitment(next, &roster_commitment(next, &entries));
        }
    }

    fn archive_roster_proof(&mut self, height: Height) -> io::Result<()> {
        let Some(next) = self.closes_epoch(height) else {
            return Ok(());
        };
        let entries = roster_entries(&self.prospective_roster(&self.ledger, next));
        let proof = self.ledger.prove(&roster_commitment_key(next));
        self.roster_archive.append(RosterArchiveEntry {
            epoch: next,
            height,
            roster: encode_roster(&entries),
            proof: to_bytes(&proof),
        })
    }

    pub fn roster_proof(&self, epoch: u64) -> Option<RosterArchiveEntry> {
        self.roster_archive.entry(epoch)
    }

    pub fn genesis_roster(&self) -> Vec<RosterEntry> {
        roster_entries(&reweigh_roster_for_epoch(
            &self.ledger,
            &self.base_roster,
            0,
        ))
    }

    fn registration_open(&self, height: Height) -> bool {
        qtv_sampler::epoch::registration_open(height, self.consensus.epoch_len())
    }

    fn record_registrations(&mut self, block: &ChainBlock) {
        let height = block.header().height();
        if !self.registration_open(height) {
            return;
        }
        let next = self.consensus.epoch_for(height).saturating_add(1);
        if next != self.next_for {
            self.next_roots.clear();
            self.next_conflicted.clear();
            self.next_for = next;
        }
        for wrapper in block.body() {
            if wrapper.body().call().target() != registration_address() {
                continue;
            }
            let Ok(note) = decode_register_note(wrapper.body().call().args()) else {
                continue;
            };
            if note.epoch != next || self.next_conflicted.contains(&note.id) {
                continue;
            }
            let Some(reg) = self.base_roster.iter().find(|r| r.id == note.id) else {
                continue;
            };
            if !qtv_attest::epoch_registration_verifies(
                &reg.attest_pk,
                self.consensus.binding(),
                note.id,
                note.epoch,
                &note.root,
                &note.sig,
            ) {
                continue;
            }
            match self.next_roots.get(&note.id) {
                Some(existing) if *existing == note.root => {}
                Some(_) => {
                    self.next_roots.remove(&note.id);
                    self.next_conflicted.insert(note.id);
                }
                None => {
                    self.next_roots.insert(note.id, note.root);
                }
            }
        }
    }

    fn promote_registrations(&mut self, epoch: u64) {
        if self.next_for == epoch {
            self.epoch_roots = std::mem::take(&mut self.next_roots).into_iter().collect();
            self.epoch_conflicted = std::mem::take(&mut self.next_conflicted)
                .into_iter()
                .collect();
        } else {
            self.epoch_roots.clear();
            self.epoch_conflicted.clear();
            self.next_roots.clear();
            self.next_conflicted.clear();
        }
        self.next_for = epoch.saturating_add(1);
        self.pending_notes.retain(|note| note.epoch > epoch);
    }

    fn refresh_committee(&mut self) {
        let epoch = self.consensus.epoch_for(self.height);
        if epoch != self.consensus.epoch() {
            self.promote_registrations(epoch);
        }
        let roster = self.epoch_roster();
        self.rotate_consensus(epoch, roster);
        self.reveals.clear();
        *self.selection_cache.borrow_mut() = None;
        self.record_own_reveal();
    }

    pub fn own_registration_note(&self) -> Option<RegisterNote> {
        if !self.registration_open(self.height) {
            return None;
        }
        let epoch = self.consensus.epoch_for(self.height).saturating_add(1);
        let (root, sig) = self.consensus.own_epoch_registration(epoch);
        Some(RegisterNote {
            height: self.height,
            id: self.id,
            epoch,
            root,
            sig,
        })
    }

    pub fn collect_registration(&mut self, note: RegisterNote) -> bool {
        if !self.registration_open(self.height) || note.id == self.id {
            return false;
        }
        let next = self.consensus.epoch_for(self.height).saturating_add(1);
        if note.epoch != next {
            return false;
        }
        let Some(reg) = self.base_roster.iter().find(|r| r.id == note.id) else {
            return false;
        };
        if !qtv_attest::epoch_registration_verifies(
            &reg.attest_pk,
            self.consensus.binding(),
            note.id,
            note.epoch,
            &note.root,
            &note.sig,
        ) {
            return false;
        }
        if self.next_conflicted.contains(&note.id)
            || self.next_for == next && self.next_roots.get(&note.id) == Some(&note.root)
        {
            return false;
        }
        let held = self
            .pending_notes
            .iter()
            .filter(|n| n.id == note.id)
            .count();
        if held >= 2
            || self
                .pending_notes
                .iter()
                .any(|n| n.id == note.id && n.root == note.root)
        {
            return false;
        }
        self.pending_notes.push(note);
        true
    }

    pub fn apply_registrations(&mut self) {
        if self.committee_frozen() {
            return;
        }
        let epoch = self.consensus.epoch_for(self.height);
        let roster = self.epoch_roster();
        self.rotate_consensus(epoch, roster);
        *self.selection_cache.borrow_mut() = None;
        self.record_own_reveal();
    }

    fn record_own_reveal(&mut self) {
        if let Some(reveal) = self.consensus.published_self(&self.beacon, self.slot()) {
            if !self.reveals.iter().any(|r| r.id == reveal.id) {
                self.reveals.push(reveal);
                *self.selection_cache.borrow_mut() = None;
            }
        }
    }

    pub fn collected_reveal_ids(&self) -> Vec<u64> {
        self.reveals.iter().map(|r| r.id).collect()
    }

    pub fn roster_root(&self, id: u64) -> Option<Root> {
        self.epoch_roster()
            .into_iter()
            .find(|r| r.id == id)
            .map(|r| r.root)
    }

    pub fn own_rotated_root(&self, epoch: u64) -> Root {
        self.consensus.own_epoch_root(epoch)
    }

    pub fn collected_registration_ids(&self) -> Vec<u64> {
        let mut ids: Vec<u64> = self.pending_notes.iter().map(|n| n.id).collect();
        if self.next_for == self.consensus.epoch_for(self.height).saturating_add(1) {
            ids.extend(self.next_roots.keys().copied());
        }
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    fn epoch_registration_notes(&self) -> Vec<RegisterNote> {
        let mut notes: Vec<RegisterNote> = Vec::new();
        let recorded = |note: &RegisterNote| {
            self.next_for == note.epoch && self.next_roots.get(&note.id) == Some(&note.root)
                || self.next_conflicted.contains(&note.id)
        };
        if let Some(own) = self.own_registration_note() {
            if !recorded(&own) {
                notes.push(own);
            }
        }
        for note in &self.pending_notes {
            if !recorded(note) {
                notes.push(note.clone());
            }
        }
        notes.sort_by(|a, b| a.id.cmp(&b.id).then(a.root.digest.cmp(&b.root.digest)));
        notes
    }

    fn rebuild_epoch_registrations(&mut self, head: Height) {
        let len = self.consensus.epoch_len();
        let head_epoch = self.consensus.epoch_for(head);
        let from_epoch = head_epoch.saturating_sub(1);
        self.epoch_roots.clear();
        self.epoch_conflicted.clear();
        self.next_roots.clear();
        self.next_conflicted.clear();
        self.next_for = from_epoch.saturating_add(1);
        let from = from_epoch
            .saturating_mul(len)
            .max(qtv_bft::params::MIN_HEIGHT);
        let mut at = from_epoch;
        for height in from..=head {
            let epoch = self.consensus.epoch_for(height);
            if epoch != at {
                self.promote_registrations(epoch);
                at = epoch;
            }
            let Some(block) = self
                .block_store
                .block_by_height(height)
                .and_then(|bytes| crate::wire::chain_block_from_bytes(&bytes).ok())
            else {
                continue;
            };
            self.record_registrations(&block);
        }
    }

    pub fn own_reveal_note(&self) -> Option<RevealNote> {
        self.consensus
            .published_self(&self.beacon, self.slot())
            .map(|reveal| RevealNote {
                height: self.height,
                id: reveal.id,
                credential: reveal.credential,
            })
    }

    pub fn collect_reveal(&mut self, note: RevealNote) -> bool {
        if note.height != self.height {
            return false;
        }
        let reveal = PublishedReveal::new(note.id, note.credential);
        if self.reveals.iter().any(|r| r.id == reveal.id) {
            return false;
        }
        if !self
            .consensus
            .verify_published(&self.beacon, self.slot(), &reveal)
        {
            return false;
        }
        self.reveals.push(reveal);
        if !self.committee_frozen() {
            *self.selection_cache.borrow_mut() = None;
        }
        true
    }

    fn refuse_state_behind_blocks(&self) -> Result<(), RoundError> {
        let Some(head) = self.block_store.head_height() else {
            return Ok(());
        };
        let committed = self.state_store.committed_height();
        if committed.is_none_or(|committed| head > committed.saturating_add(1)) {
            return Err(RoundError::StateBehindBlocks { head, committed });
        }
        Ok(())
    }

    fn reload(&mut self) -> Result<(), RoundError> {
        self.refuse_state_behind_blocks()?;
        self.ledger = Ledger::from_trie(self.state_store.load_trie());
        self.ledger.compact_state();
        self.ledger
            .set_heights_per_epoch(self.consensus.epoch_len());
        if let (Some(head), Some(committed)) = (
            self.block_store.head_height(),
            self.state_store.committed_height(),
        ) {
            if head > committed {
                self.block_store
                    .truncate_to_height(committed)
                    .map_err(|_| RoundError::Decode)?;
                self.event_store
                    .truncate_to_height(committed)
                    .map_err(|_| RoundError::Decode)?;
                self.side_event_store
                    .truncate_to_height(committed)
                    .map_err(|_| RoundError::Decode)?;
            }
        }
        let head = self.block_store.head_height().ok_or(RoundError::Decode)?;
        let bytes = self
            .block_store
            .block_by_height(head)
            .ok_or(RoundError::Decode)?
            .to_vec();
        let (header, certificate) = decode_head(&bytes)?;
        let block_root = *header.q_root();
        if self.state_store.head() != Some(block_root)
            || self.state_store.committed_height() != Some(head)
            || self.ledger.q_root() != block_root
        {
            return Err(RoundError::StateRootMismatch {
                height: head,
                block_root,
                state_root: Some(self.ledger.q_root()),
            });
        }
        self.parent_header_hash = header.hash();
        self.parent_time = header.time();
        self.ledger.set_execution_time(header.time());
        self.parent_val = Parent::Value(header_value(&self.parent_header_hash));
        self.beacon = Beacon::from_seed(*header.beacon_seed());
        let head_epoch = self.consensus.epoch_for(head);
        self.rebuild_epoch_registrations(head);
        let roster = self.epoch_roster_for(head_epoch);
        self.rotate_consensus(head_epoch, roster);
        *self.selection_cache.borrow_mut() = None;
        let pairs: Vec<(u64, [u8; qtv_sampler::onetime::PREIMAGE_BYTES])> = match self
            .committee_for_certificate(head, &certificate)
        {
            Some(selection) => {
                if !certificate.committee_reveals.is_empty() {
                    let mut carried = certificate.committee_reveals.clone();
                    carried.sort_by_key(|r| r.id);
                    let rebuilt: Vec<_> = carried.iter().map(|r| r.credential.preimage).collect();
                    if rebuilt != selection.reveals {
                        return Err(RoundError::Decode);
                    }
                }
                selection
                    .reveal_holders
                    .iter()
                    .copied()
                    .zip(selection.reveals.iter().copied())
                    .collect()
            }
            None if !certificate.committee_reveals.is_empty() => {
                let mut carried = certificate.committee_reveals.clone();
                carried.sort_by_key(|r| r.id);
                carried.dedup_by_key(|r| r.id);
                if carried
                    .iter()
                    .any(|r| !self.base_roster.iter().any(|b| b.id == r.id))
                {
                    return Err(RoundError::Decode);
                }
                carried
                    .iter()
                    .map(|r| (r.id, r.credential.preimage))
                    .collect()
            }
            None => {
                let mut carried: Vec<PublishedReveal> = certificate
                    .attestations
                    .iter()
                    .map(|att| PublishedReveal::new(att.from, att.membership.clone()))
                    .collect();
                carried.sort_by_key(|r| r.id);
                carried.dedup_by_key(|r| r.id);
                if carried
                    .iter()
                    .any(|r| !self.base_roster.iter().any(|b| b.id == r.id))
                {
                    return Err(RoundError::Decode);
                }
                carried
                    .iter()
                    .map(|r| (r.id, r.credential.preimage))
                    .collect()
            }
        };
        let slot = self.consensus.slot_for(head);
        self.beacon = if self.consensus.full_committee() {
            self.beacon.advance_fixed(slot)
        } else if self.consensus.bound_draw() {
            self.beacon.advance_from_bound_reveals(slot, &pairs)
        } else {
            let reveals: Vec<_> = pairs.iter().map(|(_, preimage)| *preimage).collect();
            self.beacon.advance_from_reveals(slot, &reveals)
        };
        self.height = head + 1;
        let mut restored_view = self.view;
        for (height, view) in [
            self.sign_guard.as_ref().and_then(SignGuard::mark),
            self.prevote_guard.as_ref().and_then(PrevoteGuard::mark),
            self.proposal_guard.as_ref().and_then(PrevoteGuard::mark),
        ]
        .into_iter()
        .flatten()
        {
            if height == self.height && view > restored_view {
                restored_view = view;
            }
        }
        self.view = restored_view;
        *self.selection_cache.borrow_mut() = None;
        self.refresh_committee();
        Ok(())
    }

    pub fn submit(&mut self, transaction: Wrapper) -> Result<Admitted, Reject> {
        self.submit_hinted(transaction, None)
    }

    pub fn submit_hinted(
        &mut self,
        transaction: Wrapper,
        hint: Option<qtv_node::mempool::AdmitHint>,
    ) -> Result<Admitted, Reject> {
        let admitted = self.mempool.admit(
            transaction.clone(),
            &self.ledger,
            &self.fee_params,
            hint.as_ref(),
        )?;
        if admitted == Admitted::Fresh && self.outbox.len() < MAX_OUTBOX {
            self.outbox.push(transaction);
        }
        Ok(admitted)
    }

    pub fn ledger_snapshot(&self) -> qtv_node::ledger::Ledger {
        self.ledger.clone()
    }

    pub fn fee_params(&self) -> qtv_node::fee::FeeParams {
        self.fee_params
    }

    pub fn submit_batch(&mut self, batch: Vec<Wrapper>) {
        let admitted = self
            .mempool
            .admit_batch(batch, &self.ledger, &self.fee_params);
        let room = MAX_OUTBOX.saturating_sub(self.outbox.len());
        self.outbox.extend(admitted.into_iter().take(room));
    }

    pub fn take_outbox(&mut self) -> Vec<Wrapper> {
        std::mem::take(&mut self.outbox)
    }

    pub fn admit_gossiped(&mut self, transaction: Wrapper) {
        let _ = self
            .mempool
            .admit(transaction, &self.ledger, &self.fee_params, None);
    }

    pub fn admit_gossiped_hinted(
        &mut self,
        transaction: Wrapper,
        hint: qtv_node::mempool::AdmitHint,
    ) {
        let _ = self
            .mempool
            .admit(transaction, &self.ledger, &self.fee_params, Some(&hint));
    }

    pub fn admit_gossiped_batch(&mut self, batch: Vec<Wrapper>) {
        let _ = self
            .mempool
            .admit_batch(batch, &self.ledger, &self.fee_params);
    }

    fn committee_frozen(&self) -> bool {
        self.frozen_for == Some(self.height)
    }

    pub fn freeze_committee(&mut self) -> Result<Selection, RoundError> {
        let selection = self.select()?;
        self.frozen_for = Some(self.height);
        Ok(selection)
    }

    pub fn reveal_quorum_reached(&self) -> bool {
        let Ok(selection) = self.select() else {
            return false;
        };
        let commitment = &selection.commitment;
        let tau = selection.tau.max(qtv_sampler::params::finality_threshold(
            commitment.len() as u64
        ));
        let seats_ok = selection.mode == qtv_sampler::sortition::DrawMode::Full
            || commitment.len() as u64 >= tau;
        seats_ok
            && commitment.committee_stake().saturating_mul(3)
                > commitment.quorum_stake().saturating_mul(2)
    }

    pub fn refreeze_committee(&mut self) -> Result<Selection, RoundError> {
        let held = self.selection_cache.borrow_mut().take();
        match self.select() {
            Ok(selection) => {
                self.frozen_for = Some(self.height);
                Ok(selection)
            }
            Err(error) => {
                *self.selection_cache.borrow_mut() = held;
                Err(error)
            }
        }
    }

    fn committee_reveals(&self, selection: &Selection) -> Vec<PublishedReveal> {
        self.reveals
            .iter()
            .filter(|r| selection.commitment.contains(r.id))
            .cloned()
            .collect()
    }

    pub fn select(&self) -> Result<Selection, RoundError> {
        if let Some(selection) = self.selection_cache.borrow().as_ref() {
            return Ok(selection.clone());
        }
        let selection = self
            .consensus
            .select(&self.beacon, self.slot(), &self.reveals)
            .ok_or(RoundError::NoCommittee)?;
        *self.selection_cache.borrow_mut() = Some(selection.clone());
        Ok(selection)
    }

    pub fn saturation_shortfall(&self) -> Option<(usize, u64, u128, u128)> {
        self.consensus.saturation_shortfall()
    }

    pub fn set_block_messages(&mut self, messages: HashMap<u64, Vec<u8>>) {
        self.block_messages = messages
            .into_iter()
            .filter(|(_, bytes)| bytes.len() <= qtv_block::MAX_EXTRA_DATA)
            .collect();
    }

    pub fn build_proposal(&mut self, selection: &Selection) -> Option<Proposal> {
        self.build_proposal_at(selection, self.view, Vec::new())
    }

    fn build_proposal_at(
        &mut self,
        selection: &Selection,
        view: View,
        justification: Vec<ViewChange>,
    ) -> Option<Proposal> {
        if self.restart_hold > 0 {
            return None;
        }
        let height = self.height;
        let reservation = self.proposal_guard.take();
        let (header, included, guard) = std::thread::scope(|scope| {
            let job = reservation.map(|mut guard| {
                scope.spawn(move || {
                    let _ = guard.reserve(height, view);
                    guard
                })
            });
            let (header, included) = self.stage_proposal(selection, view);
            (header, included, job.and_then(|job| job.join().ok()))
        });
        self.proposal_guard = guard;
        let auth = self.sign_proposal(view, &header, &included, &justification)?;
        Some(Proposal {
            view,
            header,
            body: included,
            justification,
            auth,
        })
    }

    fn stage_proposal(&mut self, selection: &Selection, view: View) -> (Header, Vec<Wrapper>) {
        let height = self.height;
        let proposer = self.validator_address(leader_for(selection, view));
        let chain_id = self.fee_params.chain_id;
        let mut candidates: Vec<Wrapper> = self
            .evidence_pool
            .pending()
            .iter()
            .map(|evidence| evidence_transaction(evidence, chain_id))
            .collect();
        candidates.extend(self.double_finality_evidence());
        candidates.extend(self.prevote_equivocation_evidence());
        candidates.extend(self.proposal_equivocation_evidence());
        candidates.extend(self.lock_violation_evidence());
        if self.registration_open(height) {
            for note in self.epoch_registration_notes() {
                candidates.push(registration_transaction(&note, chain_id));
            }
        }
        candidates.extend(self.mempool.candidates());
        let mut room = 2 * PROPOSAL_TARGET_BYTES;
        let mut vm_budget = qtv_node::node::VM_BLOCK_METER_BUDGET;
        candidates.retain(|wrapper| {
            let size = to_bytes(wrapper).len();
            if size > room {
                room = 0;
                return false;
            }
            if qtv_node::node::is_vm_op(&self.ledger, wrapper) {
                let meter = wrapper.body().meter_limit();
                if meter > vm_budget {
                    return false;
                }
                vm_budget = vm_budget.saturating_sub(meter);
            }
            room -= size;
            true
        });
        let mut ledger = self.ledger.clone();
        ledger.clear_block_events();
        ledger.set_round_proposer(&proposer);
        ledger.set_execution_height(height);
        let block_time = qtv_node::node::wall_clock_seconds().max(self.parent_time);
        let outcome = qtv_node::node::execute_ordered_within(
            &mut ledger,
            &candidates,
            &self.fee_params,
            block_time,
            PROPOSAL_TARGET_BYTES,
        );
        self.seal_epoch_roster(&mut ledger, height);
        self.mempool.evict(&outcome.refused_feeless);
        let included = outcome.included;
        let event_leaves: Vec<Vec<u8>> = ledger
            .block_events()
            .iter()
            .map(BlockEvent::encode)
            .collect();
        let mut header = Header::new(
            height,
            self.parent_header_hash,
            ledger.q_root(),
            transaction_root(&included),
            event_root(&event_leaves),
            *self.beacon.seed(),
            proposer,
            block_time,
        );
        if let Some(note) = self.block_messages.get(&height) {
            let _ = header.set_extra_data(note.clone());
        }
        let block = ConsensusBlock::new(height, header_value(&header.hash()), self.parent_val);
        let included_ids = included.iter().map(Wrapper::id).collect();
        self.staged = Some(Staged {
            view,
            header: header.clone(),
            body: included.clone(),
            block,
            included_ids,
            ledger,
            justification: Vec::new(),
            pol: None,
        });
        (header, included)
    }

    fn sign_proposal(
        &mut self,
        view: View,
        header: &Header,
        body: &[Wrapper],
        justification: &[ViewChange],
    ) -> Option<Attestation> {
        let height = header.height();
        let commitment = crate::coded::proposal_commitment(header, body, justification).unwrap_or(
            qtv_net::erasure::Commitment {
                root: [0u8; 32],
                k: 0,
                n: 0,
                shard_len: 0,
                data_len: 0,
            },
        );
        if !crate::coded::commitment_in_bounds(&commitment) {
            return None;
        }
        let subject = proposal_subject(height, view, &header.hash(), &commitment);
        let guard = self.proposal_guard.as_mut()?;
        if !matches!(guard.try_prevote(height, view, &subject.val), Ok(true)) {
            return None;
        }
        self.consensus.own_attestation(
            height,
            self.slot(),
            view,
            self.current_committee_digest(),
            subject,
            &self.beacon,
        )
    }

    fn proposal_auth_ok(&mut self, selection: &Selection, proposal: &Proposal) -> bool {
        let leader = leader_for(selection, proposal.view);
        let Some(member) = selection.commitment.member(leader) else {
            return false;
        };
        if proposal.auth.from != leader
            || proposal.auth.height != proposal.header.height()
            || proposal.auth.view != proposal.view
        {
            return false;
        }
        if body_bytes(&proposal.body) > MAX_BLOCK_BODY_BYTES {
            return false;
        }
        let Some(commitment) = crate::coded::proposal_commitment(
            &proposal.header,
            &proposal.body,
            &proposal.justification,
        ) else {
            return false;
        };
        let subject = proposal_subject(
            proposal.header.height(),
            proposal.view,
            &proposal.header.hash(),
            &commitment,
        );
        if proposal.auth.block != subject
            || !proposal
                .auth
                .signature_verifies(self.consensus.binding(), &member.attest_pk)
        {
            return false;
        }
        self.observe_signed_proposal(
            proposal.view,
            &proposal.header.hash(),
            &commitment,
            &proposal.auth,
        );
        true
    }

    pub fn observe_signed_proposal(
        &mut self,
        view: View,
        header_hash: &[u8; 32],
        commitment: &qtv_net::erasure::Commitment,
        auth: &Attestation,
    ) {
        if auth.height != self.height {
            return;
        }
        let signed = SignedProposal {
            slot: auth.slot,
            committee: auth.committee,
            shape: proposal_shape(header_hash, commitment),
            sig: auth.sig.to_vec(),
        };
        match self.proposals_seen.get(&(auth.from, view)) {
            Some(first) if first.shape != signed.shape => {
                let offender = self.validator_address(auth.from);
                if offender.is_empty()
                    || self.ledger.is_validator_banned(&offender)
                    || self.proposal_equivocations.len() >= MAX_PREVOTE_EVIDENCE
                    || self
                        .proposal_equivocations
                        .iter()
                        .any(|e| e.offender == offender && e.height == auth.height)
                {
                    return;
                }
                self.proposal_equivocations.push(ProposalEquivocation {
                    offender,
                    height: auth.height,
                    view,
                    first: first.clone(),
                    second: signed,
                });
            }
            Some(_) => {}
            None => {
                if watch_room(&mut self.proposals_seen, auth.from, view, self.view) {
                    self.proposals_seen.insert((auth.from, view), signed);
                }
            }
        }
    }

    pub fn proposal_equivocation_evidence(&self) -> Vec<Wrapper> {
        let chain_id = self.fee_params.chain_id;
        self.proposal_equivocations
            .iter()
            .map(|evidence| evidence_call(evidence.encode(), chain_id))
            .collect()
    }

    pub fn coded_auth_ok(&self, selection: &Selection, coded: &CodedProposal) -> bool {
        let floor = if coded.header.height() == self.height {
            self.view
        } else {
            0
        };
        if coded.view > floor.saturating_add(ATTESTATION_VIEW_LOOKAHEAD) {
            return false;
        }
        self.header_auth_ok(
            selection,
            coded.view,
            &coded.header,
            &coded.commitment,
            &coded.auth,
        )
    }

    fn header_auth_ok(
        &self,
        selection: &Selection,
        view: View,
        header: &Header,
        commitment: &qtv_net::erasure::Commitment,
        auth: &Attestation,
    ) -> bool {
        let leader = leader_for(selection, view);
        let Some(member) = selection.commitment.member(leader) else {
            return false;
        };
        if auth.from != leader || auth.height != header.height() || auth.view != view {
            return false;
        }
        let subject = proposal_subject(header.height(), view, &header.hash(), commitment);
        if auth.block != subject {
            return false;
        }
        auth.signature_verifies(self.consensus.binding(), &member.attest_pk)
            && auth.is_entitled_in(
                self.consensus.draw_mode(),
                &member.root,
                &self.beacon,
                member.weight,
                selection.commitment.total_weight,
                selection.commitment.budget,
            )
    }

    pub fn accept_proposal(
        &mut self,
        selection: &Selection,
        proposal: &Proposal,
    ) -> Result<(), RoundError> {
        if !self.proposal_auth_ok(selection, proposal) {
            return Err(RoundError::ProposalRejected);
        }
        self.accept_authed_proposal(selection, proposal)
    }

    fn accept_authed_proposal(
        &mut self,
        selection: &Selection,
        proposal: &Proposal,
    ) -> Result<(), RoundError> {
        let header = &proposal.header;
        if proposal.view != self.view
            || *header.proposer() != self.validator_address(leader_for(selection, proposal.view))
        {
            return Err(RoundError::ProposalRejected);
        }
        if self
            .lock
            .as_ref()
            .is_some_and(|lock| lock.value != header_value(&header.hash()))
        {
            return Err(RoundError::ProposalRejected);
        }
        self.stage_from(header, &proposal.body, proposal.view, None)
    }

    fn stage_from(
        &mut self,
        header: &Header,
        body: &[Wrapper],
        view: View,
        pol: Option<View>,
    ) -> Result<(), RoundError> {
        if header.height() != self.height
            || *header.parent_hash() != self.parent_header_hash
            || header.beacon_seed() != self.beacon.seed()
            || header.time()
                > qtv_node::node::wall_clock_seconds().saturating_add(MAX_BLOCK_TIME_AHEAD_SECS)
            || header.time() < self.parent_time
            || body_bytes(body) > MAX_BLOCK_BODY_BYTES
        {
            return Err(RoundError::ProposalRejected);
        }
        let mut ledger = self.ledger.clone();
        ledger.clear_block_events();
        ledger.set_round_proposer(header.proposer());
        ledger.set_execution_height(header.height());
        let included = execute_ordered(&mut ledger, body, &self.fee_params, header.time());
        self.seal_epoch_roster(&mut ledger, header.height());
        let event_leaves: Vec<Vec<u8>> = ledger
            .block_events()
            .iter()
            .map(BlockEvent::encode)
            .collect();
        if included.len() != body.len()
            || ledger.q_root() != *header.q_root()
            || transaction_root(&included) != *header.transaction_root()
            || event_root(&event_leaves) != *header.event_root()
        {
            return Err(RoundError::ProposalRejected);
        }
        let block = ConsensusBlock::new(self.height, header_value(&header.hash()), self.parent_val);
        let included_ids = included.iter().map(Wrapper::id).collect();
        self.staged = Some(Staged {
            view,
            header: header.clone(),
            body: body.to_vec(),
            block,
            included_ids,
            ledger,
            justification: Vec::new(),
            pol,
        });
        Ok(())
    }

    pub fn release_store(&mut self) {
        self.state_store.release();
    }

    pub fn stop_signing(&mut self) {
        self.sign_guard = None;
        self.prevote_guard = None;
        self.proposal_guard = None;
        self.store_lock = None;
    }

    fn guard_height(&mut self, view: View, value: &[u8; 32]) -> bool {
        if self.fatal.is_some() || self.restart_hold > 0 {
            return false;
        }
        let Some(guard) = self.sign_guard.as_mut() else {
            return false;
        };
        match guard.try_sign(self.height, view, value) {
            Ok(true) => {
                self.guarded_height = Some(self.height);
                true
            }
            Ok(false) => false,
            Err(_) => {
                self.fatal = Some(Fatal::DoubleSignRefused {
                    height: self.height,
                    view: self.view,
                });
                false
            }
        }
    }

    fn forget_cached_events_before(&mut self, floor: Height) {
        if floor == 0 {
            return;
        }
        self.events_by_height.retain(|&height, _| height >= floor);
    }

    fn observe_finality(&mut self, height: Height, value: [u8; 32], votes: &[Attestation]) {
        match self.finality.observe(height, value) {
            FinalityStatus::Violation {
                height,
                finalized,
                conflicting,
            } => {
                self.slash_double_finalizers(height, finalized, votes);
                self.fatal = Some(Fatal::FinalityViolation {
                    height,
                    finalized,
                    conflicting,
                });
            }
            _ => {
                self.finalized_votes.insert((height, value), votes.to_vec());
                let floor = height.saturating_sub(FINALIZED_RETAINED as u64);
                self.finalized_votes.retain(|(h, _), _| *h >= floor);
            }
        }
    }

    fn finality_votes(&self, votes: &[Attestation]) -> Option<(Vec<u8>, Vec<FinalityVote>)> {
        let block = votes.first()?.block;
        let mut out: Vec<FinalityVote> = Vec::with_capacity(votes.len());
        for att in votes {
            if att.block != block || out.len() >= qtv_node::evidence::MAX_FINALITY_VOTES {
                continue;
            }
            let Some(reg) = self.base_roster.iter().find(|r| r.id == att.from) else {
                continue;
            };
            if out.iter().any(|vote| vote.signer == reg.bond_address) {
                continue;
            }
            out.push(FinalityVote {
                signer: reg.bond_address.clone(),
                view: att.view,
                slot: att.slot,
                committee: att.committee,
                sig: att.sig.to_vec(),
            });
        }
        (!out.is_empty()).then(|| (block.to_bytes(), out))
    }

    fn slash_double_finalizers(
        &mut self,
        height: Height,
        finalized: [u8; 32],
        conflicting: &[Attestation],
    ) {
        let prior = match self.finalized_votes.get(&(height, finalized)) {
            Some(votes) => votes.clone(),
            None => return,
        };
        let offenders: Vec<u64> = conflicting
            .iter()
            .map(|att| att.from)
            .filter(|id| prior.iter().any(|att| att.from == *id))
            .collect();
        if offenders.is_empty() {
            return;
        }
        for id in offenders {
            if !self.slashed.contains(&id) {
                self.slashed.push(id);
            }
        }
        if let (Some((block_a, votes_a)), Some((block_b, votes_b))) = (
            self.finality_votes(&prior),
            self.finality_votes(conflicting),
        ) {
            self.double_finality.push(DoubleFinality {
                height,
                block_a,
                votes_a,
                block_b,
                votes_b,
            });
        }
    }

    pub fn double_finality_evidence(&self) -> Vec<Wrapper> {
        let chain_id = self.fee_params.chain_id;
        self.double_finality
            .iter()
            .map(|evidence| evidence_call(evidence.encode(), chain_id))
            .collect()
    }

    pub fn fatal(&self) -> Option<Fatal> {
        self.fatal
    }

    pub fn observe_certificate(&mut self, height: Height, value: [u8; 32]) -> Option<Fatal> {
        self.observe_finality(height, value, &[]);
        self.fatal
    }

    fn current_committee_digest(&self) -> CommitteeDigest {
        self.select()
            .map(|s| s.commitment.digest())
            .unwrap_or([0u8; 32])
    }

    pub fn attest(&self) -> Result<Attestation, RoundError> {
        let staged = self.staged.as_ref().ok_or(RoundError::NotStaged)?;
        self.consensus
            .own_attestation(
                self.height,
                self.slot(),
                staged.view,
                self.current_committee_digest(),
                staged.block,
                &self.beacon,
            )
            .ok_or(RoundError::NotDrawn)
    }

    pub fn finalize(
        &mut self,
        selection: &Selection,
        attestations: &[Attestation],
    ) -> Result<(), RoundError> {
        let block = self.staged.as_ref().ok_or(RoundError::NotStaged)?.block;
        let certificate = self
            .consensus
            .finalize(
                selection,
                self.height,
                self.slot(),
                block,
                &self.beacon,
                attestations,
            )
            .ok_or(RoundError::NotFinalized)?;
        let certificate = certificate.with_committee_reveals(self.committee_reveals(selection));
        let staged = self.staged.take().expect("the staged block is present");
        self.observe_finality(self.height, block.val, &certificate.attestations);
        if self.fatal.is_some() {
            return Err(RoundError::NotFinalized);
        }

        self.ledger = staged.ledger;
        self.ledger.compact_state();
        let block_events = self.ledger.block_events().to_vec();
        if !block_events.is_empty() {
            self.events_by_height.insert(self.height, block_events);
            self.forget_cached_events_before(self.height.saturating_sub(EVENTS_CACHED_HEIGHTS));
        }
        let side_events = self.ledger.side_events().to_vec();
        if !side_events.is_empty() {
            self.side_events_by_height.insert(self.height, side_events);
            self.side_events_by_height
                .retain(|&h, _| h >= self.height.saturating_sub(EVENTS_CACHED_HEIGHTS));
        }
        let attesters = certificate.attesters();
        let cert_slot = crate::wire::certificate_to_bytes(&certificate);
        let chain_block = ChainBlock::new(staged.header, cert_slot, staged.body);
        if let Err(err) = self.persist(&chain_block) {
            self.fatal = Some(Fatal::PersistFailed {
                height: self.height,
            });
            return Err(err);
        }

        self.beacon = selection.next_beacon(&self.beacon, self.slot());
        self.parent_header_hash = chain_block.header_hash();
        self.parent_time = chain_block.header().time();
        self.parent_val = Parent::Value(header_value(&self.parent_header_hash));
        let finalised_height = self.height;
        if qtv_sampler::epoch::is_epoch_start(finalised_height, self.consensus.epoch_len()) {
            self.checkpoint = Some(Checkpoint {
                height: finalised_height,
                value: block.val,
            });
        }
        self.height += 1;
        self.view = 0;
        self.lock = None;
        self.prevoted.clear();
        self.round_atts.clear();
        self.finalize_failed_at = None;
        self.seen_atts.clear();
        self.attest_relayed.clear();
        self.prevotes.clear();
        self.prevotes_seen.clear();
        self.proposals_seen.clear();
        self.precommits_seen.clear();
        self.future_props.clear();
        self.view_changes.clear();
        self.polka_rejects.clear();
        self.justification_verified.clear();
        *self.selection_cache.borrow_mut() = None;
        self.refresh_committee();
        self.mempool.remove_included(&staged.included_ids);
        self.settle_evidence(&staged.included_ids);
        self.mempool.revalidate_with(&self.ledger, &self.fee_params);
        self.push_finalized(FinalizedBlock {
            block: chain_block,
            leader: leader_for(selection, staged.view),
            attesters,
        });
        Ok(())
    }

    pub fn enter_round(&mut self, selection: &Selection, online: bool) -> Vec<Message> {
        if !online {
            return Vec::new();
        }
        let mut messages = Vec::new();
        let leads = leader_for(selection, self.view) == self.id;
        let current_stage = matches!(&self.staged, Some(staged) if staged.view == self.view);
        if leads && !self.silent && (self.view == 0 || current_stage) {
            let proposal = if current_stage {
                let staged = self.staged.as_ref().expect("a current stage is present");
                let view = staged.view;
                let header = staged.header.clone();
                let body = staged.body.clone();
                let justification = staged.justification.clone();
                self.sign_proposal(view, &header, &body, &justification)
                    .map(|auth| Proposal {
                        view,
                        header,
                        body,
                        justification,
                        auth,
                    })
            } else {
                self.build_proposal(selection)
            };
            if let Some(proposal) = proposal {
                messages.push(Message::Proposal(Box::new(proposal)));
            }
        }
        let stage_is_current = matches!(&self.staged, Some(staged) if staged.view == self.view);
        if stage_is_current {
            messages.extend(self.prevote_staged());
        }
        messages
    }

    pub fn on_proposal(
        &mut self,
        selection: &Selection,
        from: u64,
        proposal: Proposal,
    ) -> Vec<Message> {
        if proposal.header.height() != self.height {
            return Vec::new();
        }
        if !self.proposal_auth_ok(selection, &proposal) {
            return Vec::new();
        }
        if !proposal.justification.is_empty() {
            return self.on_justified_proposal(selection, proposal);
        }
        if leader_for(selection, proposal.view) != from || proposal.view < self.view {
            return Vec::new();
        }
        if proposal.view > self.view {
            self.buffer_proposal(proposal);
            return Vec::new();
        }
        if self.staged.is_some() {
            return Vec::new();
        }
        if self.accept_authed_proposal(selection, &proposal).is_err() {
            return Vec::new();
        }
        self.prevote_staged()
    }

    fn on_justified_proposal(&mut self, selection: &Selection, proposal: Proposal) -> Vec<Message> {
        let view = proposal.view;
        if view < self.view {
            return Vec::new();
        }
        let Some(mut records) = self.valid_justification(selection, &proposal.justification, view)
        else {
            return Vec::new();
        };
        let proposed_value = header_value(&proposal.header.hash());
        if self
            .prevoted
            .get(&view)
            .is_some_and(|already| *already != proposed_value)
        {
            return Vec::new();
        }
        for record in records.iter_mut() {
            if let Some(locked) = record.locked.as_mut() {
                if locked.body.is_empty() && locked.header.hash() == proposal.header.hash() {
                    locked.body = proposal.body.clone();
                }
            }
        }
        let Ok(high) = self.justified_lock(selection, &records) else {
            return Vec::new();
        };
        match &high {
            Some((_, locked)) => {
                if header_value(&locked.header.hash()) != proposed_value {
                    return Vec::new();
                }
            }
            None => {
                if *proposal.header.proposer()
                    != self.validator_address(leader_for(selection, view))
                {
                    return Vec::new();
                }
            }
        }
        if let Some(lock) = &self.lock {
            if lock.value != proposed_value
                && !matches!(&high, Some((polka_view, _)) if *polka_view >= lock.view)
            {
                return Vec::new();
            }
        }
        let pol = high.as_ref().map(|(polka_view, _)| *polka_view);
        if self
            .stage_from(&proposal.header, &proposal.body, view, pol)
            .is_err()
        {
            return Vec::new();
        }
        if let Some(staged) = self.staged.as_mut() {
            staged.justification = proposal.justification;
        }
        self.view = view;
        self.future_props.clear();
        self.prevote_staged()
    }

    fn justified_lock(
        &self,
        selection: &Selection,
        records: &[ViewChange],
    ) -> Result<Option<(View, LockedBlock)>, ()> {
        let has_body = |block: &LockedBlock| -> bool {
            lock_body_present(block) || self.locked_body_for(&block.header.hash()).is_some()
        };
        let Some(top) = records
            .iter()
            .filter(|record| record.locked.as_ref().is_some_and(|b| has_body(b)))
            .map(|record| record.lock_view)
            .max()
        else {
            return Ok(None);
        };
        let mut value: Option<[u8; 32]> = None;
        let mut backed: Option<LockedBlock> = None;
        for record in records {
            let Some(block) = &record.locked else {
                continue;
            };
            if record.lock_view != top || !has_body(block) {
                continue;
            }
            let locked_value = header_value(&block.header.hash());
            if value.is_some_and(|seen| seen != locked_value) {
                return Err(());
            }
            value = Some(locked_value);
            let improves = match &backed {
                None => true,
                Some(held) => held.body.is_empty() && !block.body.is_empty(),
            };
            if improves && locked_body_fits(block) {
                if let Some(polka) = &record.polka {
                    if self.polka_backs(selection, top, record.lock_pol, block, polka) {
                        let mut chosen = block.clone();
                        if chosen.body.is_empty() {
                            if let Some(body) = self.locked_body_for(&chosen.header.hash()) {
                                chosen.body = body;
                            }
                        }
                        backed = Some(chosen);
                    }
                }
            }
        }
        backed.map(|block| Some((top, block))).ok_or(())
    }

    fn polka_backs(
        &self,
        selection: &Selection,
        lock_view: View,
        lock_pol: Option<View>,
        block: &LockedBlock,
        polka: &Certificate,
    ) -> bool {
        let value = header_value(&block.header.hash());
        let subject = prevote_subject(self.height, lock_view, value, lock_pol);
        if polka.envelope.block != subject
            || !polka.attestations.iter().all(|att| att.view == lock_view)
        {
            return false;
        }
        if polka.envelope.committee == selection.commitment.digest() {
            if self.consensus.full_committee() && !polka.committee_reveals.is_empty() {
                let slot = self.consensus.slot_for(self.height);
                if !self.consensus.carried_reveals_valid(
                    &self.beacon,
                    slot,
                    &polka.committee_reveals,
                ) {
                    return false;
                }
            }
            return self.consensus.verify(polka, selection, &self.beacon);
        }
        match self.committee_for_certificate(self.height, polka) {
            Some(own) => self.consensus.verify(polka, &own, &self.beacon),
            None => false,
        }
    }

    pub fn prevote_staged(&mut self) -> Vec<Message> {
        if self.fatal.is_some() {
            return Vec::new();
        }
        let Some(staged) = self.staged.as_ref() else {
            return Vec::new();
        };
        let value = header_value(&staged.header.hash());
        let view = staged.view;
        let pol = staged.pol;
        if let Some(already) = self.prevoted.get(&view) {
            if *already != value {
                return Vec::new();
            }
        }
        if self
            .lock
            .as_ref()
            .is_some_and(|lock| view >= lock.view && pol.is_none_or(|pol| pol < lock.view))
        {
            return Vec::new();
        }
        if self.restart_hold > 0 {
            return Vec::new();
        }
        let subject = prevote_subject(self.height, view, value, pol);
        let Some(guard) = self.prevote_guard.as_mut() else {
            return Vec::new();
        };
        match guard.try_prevote(self.height, view, &subject.val) {
            Ok(true) => {}
            Ok(false) | Err(_) => return Vec::new(),
        }
        let committee = self.current_committee_digest();
        let Some(prevote) = self.consensus.own_attestation(
            self.height,
            self.slot(),
            view,
            committee,
            subject,
            &self.beacon,
        ) else {
            return Vec::new();
        };
        self.prevoted.insert(view, value);
        self.record_prevote(&prevote);
        let mut out = vec![Message::Prevote(Box::new(PrevoteNote {
            att: prevote,
            value,
            pol,
        }))];
        if let Ok(selection) = self.select() {
            out.extend(self.form_polka_and_precommit(&selection));
        }
        out
    }

    pub fn on_prevote_note(&mut self, selection: &Selection, note: PrevoteNote) -> Vec<Message> {
        let PrevoteNote { att, value, pol } = note;
        if att.height != self.height
            || att.block != prevote_subject(att.height, att.view, value, pol)
        {
            return Vec::new();
        }
        let mut out = Vec::new();
        if !self.prevote_known(&att) && self.verify_attestation(selection, &att) {
            self.watch_prevote(&att, value, pol);
            self.record_prevote(&att);
            out.push(Message::Prevote(Box::new(PrevoteNote {
                att: att.clone(),
                value,
                pol,
            })));
        }
        out.extend(self.form_polka_and_precommit(selection));
        out
    }

    fn watch_prevote(&mut self, att: &Attestation, value: [u8; 32], pol: Option<View>) {
        let signed = SignedPrevote {
            slot: att.slot,
            committee: att.committee,
            value,
            pol,
            sig: att.sig.to_vec(),
        };
        let precommits = self
            .precommits_seen
            .get(&att.from)
            .cloned()
            .unwrap_or_default();
        for precommit in precommits {
            self.queue_lock_violation(att.from, precommit, att.view, signed.clone());
        }
        match self.prevotes_seen.get(&(att.from, att.view)) {
            Some(first) if (first.value, first.pol) != (value, pol) => {
                let offender = self.validator_address(att.from);
                if offender.is_empty()
                    || self.ledger.is_validator_banned(&offender)
                    || self.prevote_equivocations.len() >= MAX_PREVOTE_EVIDENCE
                    || self
                        .prevote_equivocations
                        .iter()
                        .any(|e| e.offender == offender && e.height == att.height)
                {
                    return;
                }
                self.prevote_equivocations.push(PrevoteEquivocation {
                    offender,
                    height: att.height,
                    view: att.view,
                    first: first.clone(),
                    second: signed,
                });
            }
            Some(_) => {}
            None => {
                if watch_room(&mut self.prevotes_seen, att.from, att.view, self.view) {
                    self.prevotes_seen.insert((att.from, att.view), signed);
                }
            }
        }
    }

    fn watch_precommit(&mut self, att: &Attestation) {
        if att.height != self.height {
            return;
        }
        let precommit = SignedPrecommit {
            view: att.view,
            slot: att.slot,
            committee: att.committee,
            value: att.block.val,
            parent: match att.block.parent {
                Parent::Value(value) => Some(value),
                Parent::Genesis => None,
            },
            cost: att.block.cost,
            sig: att.sig.to_vec(),
        };
        let prevotes: Vec<(View, SignedPrevote)> = self
            .prevotes_seen
            .iter()
            .filter(|((from, view), _)| *from == att.from && *view > att.view)
            .map(|((_, view), prevote)| (*view, prevote.clone()))
            .collect();
        for (view, prevote) in prevotes {
            self.queue_lock_violation(att.from, precommit.clone(), view, prevote);
        }
        let held = self.precommits_seen.len();
        let entry = self.precommits_seen.entry(att.from).or_default();
        if entry.len() < MAX_ATTESTATIONS_PER_SENDER
            && held < MAX_WATCHED_PREVOTES
            && !entry
                .iter()
                .any(|seen| seen.view == precommit.view && seen.value == precommit.value)
        {
            entry.push(precommit);
        }
    }

    fn queue_lock_violation(
        &mut self,
        from: u64,
        precommit: SignedPrecommit,
        prevote_view: View,
        prevote: SignedPrevote,
    ) {
        if prevote_view <= precommit.view
            || prevote.value == precommit.value
            || prevote.pol.is_some_and(|pol| pol >= precommit.view)
        {
            return;
        }
        let offender = self.validator_address(from);
        if offender.is_empty()
            || self.ledger.is_validator_banned(&offender)
            || self.lock_violations.len() >= MAX_PREVOTE_EVIDENCE
            || self
                .lock_violations
                .iter()
                .any(|e| e.offender == offender && e.height == self.height)
        {
            return;
        }
        self.lock_violations.push(LockViolation {
            offender,
            height: self.height,
            precommit,
            prevote_view,
            prevote,
        });
    }

    pub fn lock_violation_evidence(&self) -> Vec<Wrapper> {
        let chain_id = self.fee_params.chain_id;
        self.lock_violations
            .iter()
            .map(|evidence| evidence_call(evidence.encode(), chain_id))
            .collect()
    }

    pub fn prevote_equivocation_evidence(&self) -> Vec<Wrapper> {
        let chain_id = self.fee_params.chain_id;
        self.prevote_equivocations
            .iter()
            .map(|evidence| evidence_call(evidence.encode(), chain_id))
            .collect()
    }

    pub fn on_prevote(&mut self, selection: &Selection, prevote: Attestation) -> Vec<Message> {
        if prevote.height != self.height {
            return Vec::new();
        }
        if !self.prevote_known(&prevote) && self.verify_attestation(selection, &prevote) {
            self.record_prevote(&prevote);
        }
        self.form_polka_and_precommit(selection)
    }

    fn prevote_known(&self, prevote: &Attestation) -> bool {
        prevote.block.cost != qtv_node::consensus::VIEW_CHANGE_SUBJECT_COST
            || self.prevotes.iter().any(|p| {
                p.from == prevote.from && p.view == prevote.view && p.block == prevote.block
            })
    }

    fn form_polka_and_precommit(&mut self, selection: &Selection) -> Vec<Message> {
        let (view, value, block) = match self.staged.as_ref() {
            Some(staged) => (
                staged.view,
                header_value(&staged.header.hash()),
                LockedBlock {
                    header: staged.header.clone(),
                    body: staged.body.clone(),
                },
            ),
            None => return Vec::new(),
        };
        if matches!(&self.lock, Some(lock) if lock.view >= view) {
            return Vec::new();
        }
        let pol = self.staged.as_ref().and_then(|staged| staged.pol);
        let subject = prevote_subject(self.height, view, value, pol);
        let prevotes: Vec<Attestation> = self
            .prevotes
            .iter()
            .filter(|p| p.view == view && p.block == subject)
            .cloned()
            .collect();
        let voters: Vec<u64> = {
            let mut voters: Vec<u64> = prevotes.iter().map(|p| p.from).collect();
            voters.sort_unstable();
            voters.dedup();
            voters
        };
        if !stake_quorum(selection, &voters) {
            return Vec::new();
        }
        let Some(polka) = self.consensus.finalize(
            selection,
            self.height,
            self.slot(),
            subject,
            &self.beacon,
            &prevotes,
        ) else {
            return Vec::new();
        };
        let polka = polka.with_committee_reveals(self.committee_reveals(selection));
        if self
            .lock_file
            .store(
                self.height,
                &lock_to_bytes(view, &value, &block, &polka, pol),
            )
            .is_err()
        {
            self.fatal = Some(Fatal::PersistFailed {
                height: self.height,
            });
            return Vec::new();
        }
        self.lock = Some(Lock {
            view,
            pol,
            value,
            block,
            polka,
        });
        self.precommit_staged()
    }

    fn precommit_staged(&mut self) -> Vec<Message> {
        let Some(staged) = self.staged.as_ref() else {
            return Vec::new();
        };
        let value = header_value(&staged.header.hash());
        let view = staged.view;
        if !self.guard_height(view, &value) {
            return Vec::new();
        }
        let Ok(attestation) = self.attest() else {
            return Vec::new();
        };
        self.record_attestation(&attestation);
        vec![Message::Attest(Box::new(attestation))]
    }

    fn record_prevote(&mut self, prevote: &Attestation) {
        if self.prevote_known(prevote) {
            return;
        }
        let from_count = self
            .prevotes
            .iter()
            .filter(|p| p.from == prevote.from)
            .count();
        if from_count >= MAX_ATTESTATIONS_PER_SENDER {
            let oldest = self
                .prevotes
                .iter()
                .enumerate()
                .filter(|(_, p)| p.from == prevote.from)
                .min_by_key(|(_, p)| p.view)
                .map(|(at, p)| (at, p.view));
            match oldest {
                Some((at, view)) if view < prevote.view => {
                    self.prevotes.remove(at);
                }
                _ => return,
            }
        }
        if self.prevotes.len() >= MAX_ROUND_ATTESTATIONS {
            evict_fairly(&mut self.prevotes, prevote.from, |p| p.from);
        }
        self.prevotes.push(prevote.clone());
    }

    pub fn make_view_change(&mut self, target_view: View) -> Option<ViewChange> {
        let (lock_view, locked_value, has_lock, locked, polka, lock_pol) = match &self.lock {
            Some(lock) => (
                lock.view,
                lock.value,
                true,
                Some(lock.block.clone()),
                Some(lock.polka.clone()),
                lock.pol,
            ),
            None => (0, [0u8; 32], false, None, None, None),
        };
        let digest = polka_digest(polka.as_ref(), lock_pol);
        let subject = view_change_subject(
            self.height,
            target_view,
            lock_view,
            locked_value,
            has_lock,
            digest,
        );
        let committee = self.current_committee_digest();
        let att = self.consensus.own_attestation(
            self.height,
            self.slot(),
            self.view,
            committee,
            subject,
            &self.beacon,
        )?;
        Some(ViewChange {
            height: self.height,
            target_view,
            lock_view,
            locked,
            att,
            polka,
            lock_pol,
            polka_digest: digest,
        })
    }

    pub fn collect_view_change(&mut self, selection: &Selection, record: ViewChange) {
        if record.height != self.height {
            return;
        }
        let current = self.view;
        self.view_changes.retain(|r| r.target_view >= current);
        let held = self
            .view_changes
            .iter()
            .position(|r| r.att.from == record.att.from && r.target_view == record.target_view);
        if let Some(index) = held {
            if !record_carries_more(&self.view_changes[index], &record) {
                return;
            }
            if record
                .locked
                .as_ref()
                .is_some_and(|block| !locked_body_fits(block))
            {
                return;
            }
            if !self.verify_view_change_att(selection, &record)
                || !self.polka_admitted(selection, &record)
            {
                return;
            }
            self.view_changes[index] = record;
            return;
        }
        let from_count = self
            .view_changes
            .iter()
            .filter(|r| r.att.from == record.att.from)
            .count();
        if from_count >= MAX_VIEW_CHANGES_PER_SENDER {
            return;
        }
        if record
            .locked
            .as_ref()
            .is_some_and(|block| !locked_body_fits(block))
        {
            return;
        }
        if !self.verify_view_change_att(selection, &record) {
            return;
        }
        if !self.polka_admitted(selection, &record) {
            return;
        }
        let mut record = record;
        let incoming_view = record.target_view;
        let incoming_from = record.att.from;
        if let Some(block) = record.locked.as_mut() {
            let hash = block.header.hash();
            let mut kept_elsewhere = false;
            for held in self.view_changes.iter_mut() {
                if held.att.from != incoming_from {
                    continue;
                }
                let held_view = held.target_view;
                let Some(held_block) = held.locked.as_mut() else {
                    continue;
                };
                if held_block.body.is_empty() || held_block.header.hash() != hash {
                    continue;
                }
                if held_view >= incoming_view {
                    kept_elsewhere = true;
                } else {
                    held_block.body = Vec::new();
                }
            }
            if kept_elsewhere {
                block.body = Vec::new();
            }
        }
        if self.view_changes.len() >= MAX_ROUND_VIEW_CHANGES {
            evict_fairly(&mut self.view_changes, record.att.from, |r| r.att.from);
        }
        self.view_changes.push(record);
    }

    fn verify_attestation(&self, selection: &Selection, att: &Attestation) -> bool {
        let Some(member) = selection.commitment.member(att.from) else {
            return false;
        };
        if att.height != self.height || att.slot != self.consensus.slot_for(self.height) {
            return false;
        }
        if !att.signature_verifies(self.consensus.binding(), &member.attest_pk) {
            return false;
        }
        att.is_entitled_in(
            self.consensus.draw_mode(),
            &member.root,
            &self.beacon,
            member.weight,
            selection.commitment.total_weight,
            selection.commitment.budget,
        )
    }

    fn verify_view_change(&self, selection: &Selection, record: &ViewChange) -> bool {
        self.verify_view_change_att(selection, record)
            && match (&record.locked, &record.polka) {
                (Some(_), None) => true,
                _ => self.verify_view_change_polka(selection, record),
            }
    }

    fn verify_view_change_att(&self, selection: &Selection, record: &ViewChange) -> bool {
        let Some(member) = selection.commitment.member(record.att.from) else {
            return false;
        };
        let (has_lock, locked_value, lock_view) = match &record.locked {
            Some(block) => (true, header_value(&block.header.hash()), record.lock_view),
            None => (false, [0u8; 32], 0),
        };
        if record.target_view > MAX_VIEW {
            return false;
        }
        if has_lock && record.lock_view > record.target_view {
            return false;
        }
        if record.polka.is_some()
            && polka_digest(record.polka.as_ref(), record.lock_pol) != record.polka_digest
        {
            return false;
        }
        if !has_lock && record.polka_digest != [0u8; 32] {
            return false;
        }
        let subject = view_change_subject(
            record.height,
            record.target_view,
            lock_view,
            locked_value,
            has_lock,
            record.polka_digest,
        );
        if record.att.height != record.height
            || record.att.slot != self.consensus.slot_for(record.height)
            || record.att.block != subject
        {
            return false;
        }
        if !record
            .att
            .signature_verifies(self.consensus.binding(), &member.attest_pk)
        {
            return false;
        }
        record.att.is_entitled_in(
            self.consensus.draw_mode(),
            &member.root,
            &self.beacon,
            member.weight,
            selection.commitment.total_weight,
            selection.commitment.budget,
        )
    }

    fn polka_admitted(&mut self, selection: &Selection, record: &ViewChange) -> bool {
        let from = record.att.from;
        if self.polka_rejects.get(&from).copied().unwrap_or(0) >= MAX_POLKA_REJECTS_PER_SENDER {
            return false;
        }
        if self.verify_view_change_polka(selection, record) {
            return true;
        }
        if record.polka.is_some() {
            *self.polka_rejects.entry(from).or_insert(0) += 1;
        }
        false
    }

    fn verify_view_change_polka(&self, selection: &Selection, record: &ViewChange) -> bool {
        match (&record.locked, &record.polka) {
            (None, None) => true,
            (Some(block), Some(polka)) => {
                self.polka_backs(selection, record.lock_view, record.lock_pol, block, polka)
            }
            _ => false,
        }
    }

    fn valid_justification(
        &mut self,
        selection: &Selection,
        records: &[ViewChange],
        view: View,
    ) -> Option<Vec<ViewChange>> {
        self.valid_justification_metered(selection, records, view).0
    }

    fn valid_justification_metered(
        &mut self,
        selection: &Selection,
        records: &[ViewChange],
        view: View,
    ) -> (Option<Vec<ViewChange>>, u64) {
        if records.len() > selection.commitment.len() {
            return (None, 0);
        }
        let cap = MAX_JUSTIFICATION_VERIFICATIONS.max(selection.commitment.len() as u64);
        let mut seen: Vec<u64> = Vec::new();
        let mut valid: Vec<ViewChange> = Vec::new();
        let mut verifications: u64 = 0;
        for record in records {
            if record.target_view != view || record.height != self.height {
                continue;
            }
            if seen.contains(&record.att.from) {
                continue;
            }
            let digest = crate::wire::view_change_digest(record);
            if self.justification_verified.contains(&digest) {
                if selection.commitment.member(record.att.from).is_none() {
                    continue;
                }
                seen.push(record.att.from);
                valid.push(record.clone());
                continue;
            }
            let cost = 1 + record
                .polka
                .as_ref()
                .map_or(0, |polka| polka.attestations.len() as u64);
            if verifications.saturating_add(cost) > cap {
                break;
            }
            verifications += cost;
            if !self.verify_view_change(selection, record) {
                continue;
            }
            self.remember_justification(digest);
            seen.push(record.att.from);
            valid.push(record.clone());
        }
        let signers: Vec<u64> = valid.iter().map(|record| record.att.from).collect();
        if !stake_quorum(selection, &signers) {
            return (None, verifications);
        }
        let backed_top = valid
            .iter()
            .filter(|record| record.polka.is_some())
            .filter_map(|record| {
                record
                    .locked
                    .as_ref()
                    .map(|block| (record.lock_view, header_value(&block.header.hash())))
            })
            .max_by_key(|(lock_view, _)| *lock_view);
        valid.retain(|record| match (&record.locked, &record.polka) {
            (Some(block), None) => backed_top.is_some_and(|(top, value)| {
                record.lock_view < top
                    || (record.lock_view == top && header_value(&block.header.hash()) == value)
            }),
            _ => true,
        });
        (Some(valid), verifications)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn measure_justification(
        &mut self,
        selection: &Selection,
        records: &[ViewChange],
        view: View,
    ) -> (bool, u64) {
        let (valid, verifications) = self.valid_justification_metered(selection, records, view);
        (valid.is_some(), verifications)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn justification_bound(
        &self,
        selection: &Selection,
        records: &[ViewChange],
    ) -> Option<Option<View>> {
        self.justified_lock(selection, records)
            .ok()
            .map(|bound| bound.map(|(view, _)| view))
    }

    fn remember_justification(&mut self, digest: [u8; 32]) {
        if self.justification_verified.len() >= MAX_JUSTIFICATION_CACHE {
            self.justification_verified.clear();
        }
        self.justification_verified.insert(digest);
    }

    fn locked_body_for(&self, header_hash: &[u8; 32]) -> Option<Vec<Wrapper>> {
        if let Some(staged) = &self.staged {
            if !staged.body.is_empty() && &staged.header.hash() == header_hash {
                return Some(staged.body.clone());
            }
        }
        for record in &self.view_changes {
            if let Some(block) = &record.locked {
                if !block.body.is_empty() && &block.header.hash() == header_hash {
                    return Some(block.body.clone());
                }
            }
        }
        if let Some(lock) = &self.lock {
            if !lock.block.body.is_empty() && &lock.block.header.hash() == header_hash {
                return Some(lock.block.body.clone());
            }
        }
        None
    }

    pub fn build_justified_proposal(
        &mut self,
        selection: &Selection,
        view: View,
    ) -> Option<Proposal> {
        let records = self.justified_records(selection, view)?;
        let high = self.justified_lock(selection, &records).ok()?;
        let pol = high.as_ref().map(|(polka_view, _)| *polka_view);
        let bound = high.or_else(|| {
            self.lock
                .as_ref()
                .map(|lock| (lock.view, lock.block.clone()))
        });
        let carried = carried_justification(records, pol);
        let proposal = match bound {
            Some((_, mut locked)) => {
                if locked.body.is_empty() {
                    if let Some(body) = self.locked_body_for(&locked.header.hash()) {
                        locked.body = body;
                    }
                }
                self.stage_from(&locked.header, &locked.body, view, pol)
                    .ok()?;
                let auth = self.sign_proposal(view, &locked.header, &locked.body, &carried)?;
                Proposal {
                    view,
                    header: locked.header,
                    body: locked.body,
                    justification: carried.clone(),
                    auth,
                }
            }
            None => self.build_proposal_at(selection, view, carried.clone())?,
        };
        if let Some(staged) = self.staged.as_mut() {
            staged.justification = carried;
        }
        Some(proposal)
    }

    fn justified_records(&self, selection: &Selection, view: View) -> Option<Vec<ViewChange>> {
        let mut seen: Vec<u64> = Vec::new();
        let mut records: Vec<ViewChange> = Vec::new();
        for record in &self.view_changes {
            if record.target_view != view {
                continue;
            }
            if seen.contains(&record.att.from) {
                continue;
            }
            seen.push(record.att.from);
            records.push(record.clone());
        }
        if stake_quorum(selection, &seen) {
            Some(records)
        } else {
            None
        }
    }

    pub fn view_sync_target(&self, selection: &Selection) -> Option<View> {
        let mut views: Vec<View> = self.view_changes.iter().map(|r| r.target_view).collect();
        views.sort_unstable();
        views.dedup();
        views
            .into_iter()
            .rev()
            .find(|&view| stake_blocking(selection, &self.distinct_view_changes(view)))
    }

    fn distinct_view_changes(&self, view: View) -> Vec<u64> {
        let mut seen: Vec<u64> = Vec::new();
        for record in &self.view_changes {
            if record.target_view >= view && !seen.contains(&record.att.from) {
                seen.push(record.att.from);
            }
        }
        seen
    }

    pub fn jump_to(&mut self, view: View) {
        let view = view.min(MAX_VIEW);
        if view > self.view {
            self.view = view;
            self.release_restart_hold();
        }
    }

    pub fn staged_view(&self) -> Option<View> {
        self.staged.as_ref().map(|staged| staged.view)
    }

    pub fn staged_value(&self) -> Option<[u8; 32]> {
        self.staged
            .as_ref()
            .map(|staged| header_value(&staged.header.hash()))
    }

    pub fn on_attestation(&mut self, attestation: Attestation) -> bool {
        if attestation.height != self.height
            || attestation.view > self.view.saturating_add(ATTESTATION_VIEW_LOOKAHEAD)
        {
            return false;
        }
        let digest = crate::wire::attestation_digest(&attestation);
        if self.seen_atts.contains(&digest) {
            return false;
        }
        let Some(offender) = self.signed_offender(&attestation) else {
            return false;
        };
        self.watch_for_equivocation(&attestation, offender);
        if attestation.block.cost != qtv_node::consensus::VIEW_CHANGE_SUBJECT_COST {
            self.watch_precommit(&attestation);
        }
        if let Ok(selection) = self.select() {
            if self.seen_atts.len() < MAX_SEEN_ATTESTATIONS {
                self.seen_atts.insert(digest);
            }
            if let Some(member) = selection.commitment.member(attestation.from) {
                if attestation.block.cost != qtv_node::consensus::VIEW_CHANGE_SUBJECT_COST
                    && attestation.slot == self.consensus.slot_for(self.height)
                    && attestation.is_entitled_in(
                        self.consensus.draw_mode(),
                        &member.root,
                        &self.beacon,
                        member.weight,
                        selection.commitment.total_weight,
                        selection.commitment.budget,
                    )
                {
                    self.record_attestation(&attestation);
                }
            }
        }
        if attestation.block.cost == qtv_node::consensus::VIEW_CHANGE_SUBJECT_COST {
            return false;
        }
        let slot = (attestation.from, attestation.view);
        if !self.attest_relayed.contains_key(&slot)
            && self.attest_relayed.len() >= MAX_RELAY_BUCKETS
        {
            return false;
        }
        let bucket = self.attest_relayed.entry(slot).or_default();
        if bucket.len() >= MAX_RELAY_BLOCKS_PER_VIEW {
            return false;
        }
        bucket.insert(attestation.block.to_bytes())
    }

    pub fn release_restart_hold(&mut self) {
        self.restart_hold = self.restart_hold.saturating_sub(1);
    }

    pub fn on_timeout(&mut self, view: View) -> bool {
        self.release_restart_hold();
        if self.view != view || (self.staged.is_some() && self.lock.is_some()) {
            return false;
        }
        self.view = self.view.saturating_add(1).min(MAX_VIEW);
        true
    }

    pub fn take_buffered_proposal(&mut self) -> Option<Proposal> {
        let pos = self.future_props.iter().position(|p| p.view == self.view)?;
        Some(self.future_props.remove(pos))
    }

    pub fn has_finality_threshold(&self, selection: &Selection) -> bool {
        let Some(staged) = &self.staged else {
            return false;
        };
        let commitment = &selection.commitment;
        let slot = self.consensus.slot_for(self.height);
        let tau = selection.tau.max(qtv_sampler::params::finality_threshold(
            commitment.len() as u64
        ));
        let quorum_stake = commitment.quorum_stake();
        let digest = commitment.digest();
        let mut by_view: std::collections::BTreeMap<View, std::collections::BTreeSet<u64>> =
            std::collections::BTreeMap::new();
        for attestation in &self.round_atts {
            if attestation.block == staged.block
                && attestation.height == self.height
                && attestation.slot == slot
                && attestation.committee == digest
                && commitment.contains(attestation.from)
            {
                by_view
                    .entry(attestation.view)
                    .or_default()
                    .insert(attestation.from);
            }
        }
        let full = selection.mode == qtv_sampler::sortition::DrawMode::Full;
        by_view.values().any(|seen| {
            let stake = seen
                .iter()
                .map(|&id| u128::from(commitment.stake_of(id)))
                .fold(0u128, u128::saturating_add);
            (full || seen.len() as u64 >= tau)
                && quorum_stake > 0
                && stake.saturating_mul(3) > quorum_stake.saturating_mul(2)
        })
    }

    pub fn try_finalize(&mut self, selection: &Selection) -> Result<bool, RoundError> {
        let Some(block) = self.staged.as_ref().map(|staged| staged.block) else {
            return Ok(false);
        };
        let attempt = (self.round_atts_seq, block);
        if self.finalize_failed_at == Some(attempt) {
            return Ok(false);
        }
        let attestations = self.round_atts.clone();
        match self.finalize(selection, &attestations) {
            Ok(()) => {
                self.release_restart_hold();
                Ok(true)
            }
            Err(RoundError::NotFinalized) => {
                if self.fatal.is_none() {
                    self.finalize_failed_at = Some(attempt);
                }
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    fn record_attestation(&mut self, attestation: &Attestation) {
        let seen = self.round_atts.iter().any(|a| {
            a.from == attestation.from
                && a.block == attestation.block
                && a.view == attestation.view
                && a.slot == attestation.slot
                && a.committee == attestation.committee
        });
        if seen {
            return;
        }
        let from_count = self
            .round_atts
            .iter()
            .filter(|a| a.from == attestation.from)
            .count();
        if from_count >= MAX_ATTESTATIONS_PER_SENDER {
            let oldest = self
                .round_atts
                .iter()
                .enumerate()
                .filter(|(_, a)| a.from == attestation.from)
                .min_by_key(|(_, a)| a.view)
                .map(|(at, a)| (at, a.view));
            match oldest {
                Some((at, view)) if view < attestation.view => {
                    self.round_atts.remove(at);
                }
                _ => return,
            }
        }
        if self.round_atts.len() >= MAX_ROUND_ATTESTATIONS {
            evict_fairly(&mut self.round_atts, attestation.from, |a| a.from);
        }
        self.round_atts.push(attestation.clone());
        self.round_atts_seq = self.round_atts_seq.wrapping_add(1);
    }

    fn signed_offender(&self, attestation: &Attestation) -> Option<String> {
        let chain_id = self.consensus.binding();
        self.base_roster.iter().find_map(|r| {
            if r.id == attestation.from && attestation.signature_verifies(chain_id, &r.attest_pk) {
                Some(r.bond_address.clone())
            } else {
                None
            }
        })
    }

    fn watch_for_equivocation(&mut self, attestation: &Attestation, offender: String) {
        if self.ledger.is_validator_banned(&offender) {
            return;
        }
        self.evidence_pool.observe(
            &offender,
            attestation.height,
            attestation.slot,
            attestation.view,
            attestation.committee,
            attestation.block.to_bytes(),
            attestation.sig.to_vec(),
        );
    }

    pub fn pending_evidence(&mut self) -> Vec<Equivocation> {
        self.evidence_pool.drain()
    }

    fn settle_evidence(&mut self, included: &[String]) {
        let chain_id = self.fee_params.chain_id;
        let height = self.height;
        let ledger = &self.ledger;
        self.evidence_pool.retain(|evidence| {
            evidence.height.saturating_add(EVIDENCE_WINDOW) > height
                && !ledger.is_validator_banned(&evidence.offender)
                && !included.contains(&evidence_transaction(evidence, chain_id).id())
        });
        self.double_finality.retain(|evidence| {
            evidence.height.saturating_add(EVIDENCE_WINDOW) > height
                && evidence
                    .votes_a
                    .iter()
                    .any(|vote| !ledger.is_validator_banned(&vote.signer))
                && !included.contains(&evidence_call(evidence.encode(), chain_id).id())
        });
        self.prevote_equivocations.retain(|evidence| {
            evidence.height.saturating_add(EVIDENCE_WINDOW) > height
                && !ledger.is_validator_banned(&evidence.offender)
                && !included.contains(&evidence_call(evidence.encode(), chain_id).id())
        });
        self.proposal_equivocations.retain(|evidence| {
            evidence.height.saturating_add(EVIDENCE_WINDOW) > height
                && !ledger.is_validator_banned(&evidence.offender)
                && !included.contains(&evidence_call(evidence.encode(), chain_id).id())
        });
        self.lock_violations.retain(|evidence| {
            evidence.height.saturating_add(EVIDENCE_WINDOW) > height
                && !ledger.is_validator_banned(&evidence.offender)
                && !included.contains(&evidence_call(evidence.encode(), chain_id).id())
        });
    }

    fn buffer_proposal(&mut self, proposal: Proposal) {
        if self.future_props.iter().any(|p| p.view == proposal.view) {
            return;
        }
        if self.future_props.len() >= MAX_FUTURE_PROPOSALS {
            let Some((index, highest)) = self
                .future_props
                .iter()
                .enumerate()
                .map(|(i, p)| (i, p.view))
                .max_by_key(|(_, view)| *view)
            else {
                return;
            };
            if proposal.view >= highest {
                return;
            }
            self.future_props.remove(index);
        }
        self.future_props.push(proposal);
        self.trim_future_props();
    }

    fn trim_future_props(&mut self) {
        let mut held: usize = self.future_props.iter().map(proposal_weight).sum();
        while held > MAX_FUTURE_PROPOSAL_BYTES && self.future_props.len() > 1 {
            let Some((index, _)) = self
                .future_props
                .iter()
                .enumerate()
                .map(|(i, p)| (i, p.view))
                .max_by_key(|(_, view)| *view)
            else {
                return;
            };
            held -= proposal_weight(&self.future_props[index]);
            self.future_props.remove(index);
        }
    }

    pub fn view(&self) -> View {
        self.view
    }

    pub fn set_silent(&mut self, silent: bool) {
        self.silent = silent;
    }

    pub fn is_silent(&self) -> bool {
        self.silent
    }

    fn persist(&mut self, block: &ChainBlock) -> Result<(), RoundError> {
        let height = block.header().height();
        let records: Vec<([u8; 32], u64)> = block
            .body()
            .iter()
            .enumerate()
            .map(|(position, wrapper)| {
                let position = (position as u64).min(TX_POSITION_UNKNOWN);
                (
                    tx_key(&wrapper.id()),
                    (height << TX_POSITION_BITS) | position,
                )
            })
            .collect();
        self.tx_index.insert_all(&records)?;
        self.state_store
            .apply_accounts(self.ledger.take_dirty_entries())?;
        let leaves: Vec<Vec<u8>> = self
            .events_by_height
            .get(&height)
            .map(|events| events.iter().map(BlockEvent::encode).collect())
            .unwrap_or_default();
        let side_leaves: Vec<Vec<u8>> = self
            .side_events_by_height
            .get(&height)
            .map(|events| events.iter().map(SideEvent::encode).collect())
            .unwrap_or_default();
        self.event_store.put_events(height, &leaves)?;
        self.side_event_store.put_events(height, &side_leaves)?;
        self.block_store.put_block(block)?;
        let block_store = &mut self.block_store;
        let event_store = &mut self.event_store;
        let side_event_store = &mut self.side_event_store;
        let tx_index = &mut self.tx_index;
        let synced = std::thread::scope(|scope| {
            let events = scope.spawn(|| event_store.sync());
            let side = scope.spawn(|| side_event_store.sync());
            let index = scope.spawn(|| tx_index.sync());
            let blocks = block_store.sync();
            let joined = |handle: std::thread::ScopedJoinHandle<'_, io::Result<()>>| {
                handle
                    .join()
                    .unwrap_or_else(|_| Err(io::Error::other("a store sync panicked")))
            };
            [blocks, joined(events), joined(side), joined(index)]
        });
        for result in synced {
            result?;
        }
        self.archive_burn_block(block)?;
        self.archive_roster_proof(height)?;
        self.state_store.commit(height, self.ledger.q_root())?;
        self.record_registrations(block);
        let stagger = self.id.wrapping_mul(STATE_COMPACT_STAGGER) % STATE_COMPACT_CHECK_BLOCKS;
        if height % STATE_COMPACT_CHECK_BLOCKS == stagger {
            self.state_store.compact_if_bloated()?;
        }
        Ok(())
    }

    fn archive_burn_block(&mut self, block: &ChainBlock) -> io::Result<()> {
        let events = self.ledger.block_events();
        let carries_burn = events.iter().any(|event| {
            event.selector == EVENT_BRIDGE_BURN && event.contract == NATIVE_EVENT_SOURCE
        });
        if !carries_burn {
            return Ok(());
        }
        let leaves: Vec<Vec<u8>> = events.iter().map(BlockEvent::encode).collect();
        let entry = BurnArchiveEntry {
            height: block.header().height(),
            header_bytes: to_bytes(block.header()),
            certificate: block.certificate().to_vec(),
            events: leaves,
        };
        self.burn_archive.append(entry)
    }

    pub fn finalized_head(&self) -> Height {
        self.block_store.head_height().unwrap_or(0)
    }

    pub fn burn_block(&self, height: Height) -> Option<BurnArchiveEntry> {
        self.burn_archive.entry(height)
    }

    pub fn epoch_of(&self, height: Height) -> u64 {
        self.consensus.epoch_for(height)
    }

    pub fn roster_for_epoch(&self, epoch: u64) -> Vec<ValidatorRegistration> {
        self.epoch_roster_for(epoch)
    }

    pub fn chain_id(&self) -> u64 {
        self.consensus.chain_id()
    }

    pub fn burn_heights_after(&self, cursor: Height) -> Vec<Height> {
        self.burn_archive.heights_after(cursor)
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn seed_burn_archive(&mut self, entry: BurnArchiveEntry) {
        let _ = self.burn_archive.append(entry);
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn future_proposals_len(&self) -> usize {
        self.future_props.len()
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn view_changes_len(&self) -> usize {
        self.view_changes.len()
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn seed_side_events(&mut self, height: Height, events: Vec<SideEvent>) {
        self.side_events_by_height.insert(height, events);
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    fn validator_address(&self, id: u64) -> String {
        self.base_roster
            .iter()
            .find(|v| v.id == id)
            .map(|v| v.bond_address.clone())
            .unwrap_or_default()
    }

    fn committee_for_certificate(
        &self,
        height: u64,
        certificate: &qtv_attest::Certificate,
    ) -> Option<Selection> {
        let target = certificate.envelope.committee;
        let slot = self.consensus.slot_for(height);
        let mut reveals: Vec<PublishedReveal> = if certificate.committee_reveals.is_empty() {
            certificate
                .attestations
                .iter()
                .map(|att| PublishedReveal::new(att.from, att.membership.clone()))
                .collect()
        } else {
            certificate.committee_reveals.clone()
        };
        if self.consensus.full_committee()
            && !self
                .consensus
                .carried_reveals_valid(&self.beacon, slot, &reveals)
        {
            return None;
        }
        if let Some(selection) = self.consensus.select(&self.beacon, slot, &reveals) {
            if selection.commitment.digest() == target {
                return Some(selection);
            }
        }
        if let Some(mine) = self.consensus.published_self(&self.beacon, slot) {
            if !reveals.iter().any(|r| r.id == mine.id) {
                reveals.push(mine);
            }
        }
        let selection = self.consensus.select(&self.beacon, slot, &reveals)?;
        (selection.commitment.digest() == target).then_some(selection)
    }

    pub fn height(&self) -> Height {
        self.height
    }

    pub fn epoch(&self) -> u64 {
        self.consensus.epoch_for(self.height)
    }

    pub fn checkpoint(&self) -> Option<Checkpoint> {
        self.checkpoint
    }

    pub fn set_checkpoint(&mut self, checkpoint: Checkpoint) {
        self.checkpoint = Some(checkpoint);
    }

    pub fn conflicts_with_checkpoint(&self, height: Height, value: [u8; 32]) -> bool {
        matches!(self.checkpoint, Some(cp) if cp.height == height && cp.value != value)
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub fn peer_id(&self) -> PeerId {
        self.identity.peer_id()
    }

    fn push_finalized(&mut self, finalized: FinalizedBlock) {
        self.chain.push(finalized);
        if self.chain.len() > FINALIZED_RETAINED {
            let excess = self.chain.len() - FINALIZED_RETAINED;
            self.chain.drain(..excess);
        }
    }

    pub fn chain(&self) -> &[FinalizedBlock] {
        &self.chain
    }

    pub fn head_hash(&self) -> [u8; 32] {
        self.parent_header_hash
    }

    pub fn ledger(&self) -> &Ledger {
        &self.ledger
    }

    pub fn genesis_accounts(&self) -> &[GenesisAccount] {
        &self.genesis_accounts
    }

    pub fn genesis_supply(&self) -> u64 {
        self.genesis_supply
    }

    pub fn mempool_len(&self) -> usize {
        self.mempool.len()
    }

    pub fn stored_blocks(&self) -> usize {
        self.block_store.len()
    }

    pub fn finalized_height(&self, tx_id: &str) -> Option<Height> {
        self.finalized_location(tx_id).map(|(height, _)| height)
    }

    pub fn finalized_location(&self, tx_id: &str) -> Option<(Height, Option<usize>)> {
        let packed = self.tx_index.get(&tx_key(tx_id)).ok().flatten()?;
        let position = packed & TX_POSITION_UNKNOWN;
        let height = packed >> TX_POSITION_BITS;
        if self
            .block_store
            .head_height()
            .is_none_or(|head| height > head)
        {
            return None;
        }
        Some((
            height,
            (position != TX_POSITION_UNKNOWN).then_some(position as usize),
        ))
    }

    pub fn served_block(&self, height: Height) -> Option<std::sync::Arc<ServedBlock>> {
        let hit = self
            .served_blocks
            .borrow()
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, served)| std::sync::Arc::clone(served));
        if hit.is_some() {
            return hit;
        }
        let bytes = self.block_store.block_by_height(height)?;
        if !self.charge_rpc(bytes.len()) {
            return None;
        }
        let block = crate::wire::chain_block_from_bytes(&bytes).ok()?;
        Some(self.remember_served(height, block))
    }

    fn charge_served(&self, bytes: usize) -> bool {
        self.charge_budget(&self.served_budget, bytes)
    }

    fn charge_rpc(&self, bytes: usize) -> bool {
        self.charge_budget(&self.rpc_budget, bytes)
    }

    fn charge_peer_served(&self, peer: u64, bytes: usize) -> bool {
        if peer == LOCAL_SERVE_PEER {
            return true;
        }
        let now = std::time::Instant::now();
        let mut budgets = self.peer_served_budgets.borrow_mut();
        budgets.retain(|_, (since, _)| now.duration_since(*since).as_secs() == 0);
        let (mut since, mut spent) = budgets.get(&peer).copied().unwrap_or((now, 0));
        let windows = now.duration_since(since).as_secs();
        if windows > 0 {
            let repaid = usize::try_from(windows)
                .unwrap_or(usize::MAX)
                .saturating_mul(PEER_SERVE_BYTES_PER_SEC);
            since = now;
            spent = spent.saturating_sub(repaid);
        }
        if spent > 0 && spent.saturating_add(bytes) > PEER_SERVE_BYTES_PER_SEC {
            self.served_saturated.set(true);
            return false;
        }
        budgets.insert(peer, (since, spent.saturating_add(bytes)));
        true
    }

    fn charge_budget(
        &self,
        budget: &std::cell::Cell<(std::time::Instant, usize)>,
        bytes: usize,
    ) -> bool {
        let now = std::time::Instant::now();
        let (mut since, mut spent) = budget.get();
        let windows = now.duration_since(since).as_secs();
        if windows > 0 {
            let repaid = usize::try_from(windows)
                .unwrap_or(usize::MAX)
                .saturating_mul(SERVED_DECODE_BYTES_PER_SEC);
            since = now;
            spent = spent.saturating_sub(repaid);
        }
        if spent > 0 && spent.saturating_add(bytes) > SERVED_DECODE_BYTES_PER_SEC {
            self.served_saturated.set(true);
            return false;
        }
        budget.set((since, spent.saturating_add(bytes)));
        true
    }

    pub fn take_serve_saturated(&self) -> bool {
        self.served_saturated.replace(false)
    }

    pub fn served_block_by_id(&self, id: &str) -> Option<std::sync::Arc<ServedBlock>> {
        let payload = qtv_idfmt::parse_block(id).ok()?;
        let hash: [u8; 32] = payload.try_into().ok()?;
        let hit = self
            .served_blocks
            .borrow()
            .iter()
            .find(|(_, served)| served.block.header_hash() == hash)
            .map(|(_, served)| std::sync::Arc::clone(served));
        if hit.is_some() {
            return hit;
        }
        let bytes = self.block_store.block_by_hash(&hash)?;
        if !self.charge_rpc(bytes.len()) {
            return None;
        }
        let block = crate::wire::chain_block_from_bytes(&bytes).ok()?;
        Some(self.remember_served(block.header().height(), block))
    }

    fn remember_served(&self, height: Height, block: ChainBlock) -> std::sync::Arc<ServedBlock> {
        let served = std::sync::Arc::new(ServedBlock {
            block,
            ids: std::sync::OnceLock::new(),
        });
        let mut cache = self.served_blocks.borrow_mut();
        if cache.len() >= SERVED_BLOCK_CACHE {
            cache.pop_front();
        }
        cache.push_back((height, std::sync::Arc::clone(&served)));
        served
    }

    pub fn is_pending(&self, tx_id: &str) -> bool {
        self.mempool.contains(tx_id)
    }

    pub fn pending_transactions(&self) -> Vec<Wrapper> {
        self.mempool.candidates()
    }

    pub fn pending_count(&self) -> usize {
        self.mempool.pending_len()
    }

    pub fn pending_transaction(&self, tx_id: &str) -> Option<Wrapper> {
        self.mempool.find_pending(tx_id)
    }

    pub fn pending_snapshot(&self, limit: usize) -> Vec<Wrapper> {
        self.mempool.top_candidates(limit)
    }

    pub fn pending_snapshot_within(&self, limit: usize, max_bytes: usize) -> Vec<Wrapper> {
        self.mempool.top_candidates_within(limit, max_bytes)
    }

    pub fn events_at(&self, height: Height) -> Vec<BlockEvent> {
        if let Some(events) = self.events_by_height.get(&height) {
            return events.clone();
        }
        self.event_store
            .events_at(height)
            .map(|leaves| {
                let bytes = leaves.iter().map(|leaf| leaf.len()).sum();
                if !self.charge_rpc(bytes) {
                    return Vec::new();
                }
                leaves
                    .iter()
                    .filter_map(|leaf| BlockEvent::decode(leaf))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn side_events_at(&self, height: Height) -> Vec<SideEvent> {
        if let Some(events) = self.side_events_by_height.get(&height) {
            return events.clone();
        }
        self.side_event_store
            .events_at(height)
            .map(|leaves| {
                let bytes = leaves.iter().map(|leaf| leaf.len()).sum();
                if !self.charge_rpc(bytes) {
                    return Vec::new();
                }
                leaves
                    .iter()
                    .filter_map(|leaf| SideEvent::decode(leaf))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn block_at_height(&self, height: Height) -> Option<ChainBlock> {
        self.serve_blocks(LOCAL_SERVE_PEER, height, height)
            .into_iter()
            .next()
    }

    pub fn block_by_id(&self, id: &str) -> Option<ChainBlock> {
        let payload = qtv_idfmt::parse_block(id).ok()?;
        let hash: [u8; 32] = payload.try_into().ok()?;
        let bytes = self.block_store.block_by_hash(&hash)?;
        if !self.charge_rpc(bytes.len()) {
            return None;
        }
        crate::wire::chain_block_from_bytes(&bytes).ok()
    }

    pub fn slashed(&self) -> &[u64] {
        &self.slashed
    }

    pub fn sync_height(&self) -> Height {
        self.height
    }

    pub fn serve_blocks(&self, peer: u64, from: Height, to: Height) -> Vec<ChainBlock> {
        let ceiling = serve_ceiling(from, to);
        let mut blocks = Vec::new();
        let mut height = from;
        let mut served = 0usize;
        while height <= ceiling {
            let Some(bytes) = self.block_store.block_by_height(height) else {
                break;
            };
            if !blocks.is_empty() && served.saturating_add(bytes.len()) > MAX_SERVE_BYTES {
                break;
            }
            let charged = if peer == LOCAL_SERVE_PEER {
                self.charge_rpc(bytes.len())
            } else {
                self.charge_peer_served(peer, bytes.len()) && self.charge_served(bytes.len())
            };
            if !charged {
                break;
            }
            match crate::wire::chain_block_from_bytes(&bytes) {
                Ok(block) => blocks.push(block),
                Err(_) => break,
            }
            served = served.saturating_add(bytes.len());
            height += 1;
        }
        blocks
    }

    pub fn apply_synced_block(&mut self, block: ChainBlock) -> Result<(), SyncError> {
        let header = block.header().clone();
        if header.height() != self.height {
            return Err(SyncError::WrongHeight);
        }
        if self.conflicts_with_checkpoint(header.height(), header_value(&header.hash())) {
            return Err(SyncError::CheckpointConflict);
        }
        if *header.parent_hash() != self.parent_header_hash {
            return Err(SyncError::WrongParent);
        }
        if header.beacon_seed() != self.beacon.seed() {
            return Err(SyncError::WrongBeacon);
        }
        if header.time() < self.parent_time
            || header.time()
                > qtv_node::node::wall_clock_seconds().saturating_add(MAX_BLOCK_TIME_AHEAD_SECS)
        {
            return Err(SyncError::WrongTime);
        }
        if body_bytes(block.body()) > MAX_BLOCK_BODY_BYTES {
            return Err(SyncError::Oversized);
        }
        let certificate = crate::wire::certificate_from_bytes(block.certificate())
            .map_err(|_| SyncError::BadCertificate)?;
        let subject =
            ConsensusBlock::new(self.height, header_value(&header.hash()), self.parent_val);
        if certificate.envelope.height != self.height
            || certificate.envelope.slot != self.slot()
            || certificate.envelope.block != subject
        {
            return Err(SyncError::WrongSubject);
        }
        let selection = self
            .committee_for_certificate(self.height, &certificate)
            .ok_or(SyncError::NoCommittee)?;
        let proposer_seated = self
            .base_roster
            .iter()
            .filter(|v| v.bond_address == *header.proposer())
            .any(|v| selection.commitment.member(v.id).is_some());
        if !proposer_seated {
            return Err(SyncError::WrongProposer);
        }
        if !certificate
            .verify_with_trusted_commitment(
                self.consensus.binding(),
                &selection.commitment,
                &self.beacon,
                selection.tau,
            )
            .is_verified()
        {
            return Err(SyncError::UnverifiedCertificate);
        }
        self.observe_finality(self.height, subject.val, &certificate.attestations);
        if self.fatal.is_some() {
            return Err(SyncError::FinalityViolation);
        }
        let mut ledger = self.ledger.clone();
        ledger.clear_block_events();
        ledger.set_round_proposer(header.proposer());
        ledger.set_execution_height(header.height());
        let included = execute_ordered(&mut ledger, block.body(), &self.fee_params, header.time());
        self.seal_epoch_roster(&mut ledger, header.height());
        let event_leaves: Vec<Vec<u8>> = ledger
            .block_events()
            .iter()
            .map(BlockEvent::encode)
            .collect();
        if included.len() != block.body().len()
            || ledger.q_root() != *header.q_root()
            || transaction_root(&included) != *header.transaction_root()
            || event_root(&event_leaves) != *header.event_root()
        {
            return Err(SyncError::WrongStateRoot);
        }

        self.ledger = ledger;
        self.ledger.compact_state();
        let block_events = self.ledger.block_events().to_vec();
        if !block_events.is_empty() {
            self.events_by_height.insert(self.height, block_events);
            self.forget_cached_events_before(self.height.saturating_sub(EVENTS_CACHED_HEIGHTS));
        }
        let side_events = self.ledger.side_events().to_vec();
        if !side_events.is_empty() {
            self.side_events_by_height.insert(self.height, side_events);
            self.side_events_by_height
                .retain(|&h, _| h >= self.height.saturating_sub(EVENTS_CACHED_HEIGHTS));
        }
        if self.persist(&block).is_err() {
            self.fatal = Some(Fatal::PersistFailed {
                height: self.height,
            });
            return Err(SyncError::Io);
        }
        let leader = selection
            .members
            .iter()
            .copied()
            .find(|&id| self.validator_address(id) == *header.proposer())
            .unwrap_or(selection.leader);
        let attesters = certificate.attesters();
        let included_ids: Vec<String> = block.body().iter().map(Wrapper::id).collect();
        self.beacon = selection.next_beacon(&self.beacon, self.slot());
        self.parent_header_hash = block.header_hash();
        self.parent_time = block.header().time();
        self.parent_val = Parent::Value(header_value(&self.parent_header_hash));
        self.height += 1;
        self.view = 0;
        self.staged = None;
        self.lock = None;
        self.prevoted.clear();
        self.round_atts.clear();
        self.finalize_failed_at = None;
        self.seen_atts.clear();
        self.attest_relayed.clear();
        self.prevotes.clear();
        self.prevotes_seen.clear();
        self.proposals_seen.clear();
        self.precommits_seen.clear();
        self.future_props.clear();
        self.view_changes.clear();
        self.polka_rejects.clear();
        self.justification_verified.clear();
        *self.selection_cache.borrow_mut() = None;
        self.refresh_committee();
        self.mempool.remove_included(&included_ids);
        self.settle_evidence(&included_ids);
        self.mempool.revalidate_with(&self.ledger, &self.fee_params);
        self.push_finalized(FinalizedBlock {
            block,
            leader,
            attesters,
        });
        let synced = self.height.saturating_sub(1);
        if let Some(guard) = self.sign_guard.as_mut() {
            guard.raise_to(synced).map_err(|_| SyncError::Io)?;
        }
        if let Some(guard) = self.prevote_guard.as_mut() {
            guard.raise_to(synced).map_err(|_| SyncError::Io)?;
        }
        self.release_restart_hold();
        Ok(())
    }
}

fn evidence_transaction(evidence: &Equivocation, chain_id: u64) -> Wrapper {
    evidence_call(evidence.encode(), chain_id)
}

fn evidence_call(payload: Vec<u8>, chain_id: u64) -> Wrapper {
    let target = evidence_address();
    let call = Call::new(target.clone(), payload);
    let body = Body::with_context(target, 0, 0, 0, call, 0, chain_id);
    Wrapper::new(body, qtv_tx::SCHEME_LATTICE, Vec::new())
}

fn roster_entries(roster: &[ValidatorRegistration]) -> Vec<RosterEntry> {
    roster
        .iter()
        .map(|r| RosterEntry {
            id: r.id,
            stake: r.stake,
            attest_pk: r.attest_pk.to_vec(),
            root_digest: r.root.digest,
            root_slots: r.root.slots,
        })
        .collect()
}

const UNSEATED_ROOT: Root = Root {
    digest: [0u8; 32],
    slots: 0,
};

fn registration_transaction(note: &RegisterNote, chain_id: u64) -> Wrapper {
    let target = registration_address();
    let call = Call::new(target.clone(), encode_register_note(note));
    let body = Body::with_context(target, 0, 0, 0, call, 0, chain_id);
    Wrapper::new(body, qtv_tx::SCHEME_LATTICE, Vec::new())
}

fn record_carries_more(held: &ViewChange, incoming: &ViewChange) -> bool {
    let held_body = held
        .locked
        .as_ref()
        .is_some_and(|block| !block.body.is_empty());
    let incoming_body = incoming
        .locked
        .as_ref()
        .is_some_and(|block| !block.body.is_empty());
    (incoming_body && !held_body)
        || (incoming.polka.is_some() && held.polka.is_none())
        || (incoming.polka.is_some() && incoming.lock_view > held.lock_view)
}

fn seated_stake(selection: &Selection, ids: &[u64]) -> u128 {
    ids.iter()
        .map(|&id| u128::from(selection.commitment.stake_of(id)))
        .fold(0u128, u128::saturating_add)
}

fn stake_quorum(selection: &Selection, ids: &[u64]) -> bool {
    let quorum_stake = selection.commitment.quorum_stake();
    let seats_ok = selection.mode == qtv_sampler::sortition::DrawMode::Full
        || ids.len() as u64 >= selection.tau;
    seats_ok
        && quorum_stake > 0
        && seated_stake(selection, ids).saturating_mul(3) > quorum_stake.saturating_mul(2)
}

fn stake_blocking(selection: &Selection, ids: &[u64]) -> bool {
    if selection.mode == qtv_sampler::sortition::DrawMode::Full {
        let quorum_stake = selection.commitment.quorum_stake();
        return quorum_stake > 0 && seated_stake(selection, ids).saturating_mul(3) > quorum_stake;
    }
    ids.len() >= view_sync_blocking(selection.expected, selection.members.len(), selection.tau)
}

fn view_sync_blocking(expected: u64, members: usize, tau: u64) -> usize {
    let committee = expected.max(members as u64);
    (committee.saturating_sub(tau) + 1) as usize
}

fn carried_justification(records: Vec<ViewChange>, bound: Option<View>) -> Vec<ViewChange> {
    let top = bound;
    let mut backed = false;
    records
        .into_iter()
        .map(|mut record| {
            let binds =
                Some(record.lock_view) == top && record.polka.is_some() && record.locked.is_some();
            if let Some(locked) = record.locked.as_mut() {
                if binds && !backed {
                    backed = true;
                    locked.body = Vec::new();
                } else {
                    locked.body = Vec::new();
                    record.polka = None;
                }
            }
            record
        })
        .collect()
}

fn proposal_shape(
    header_hash: &[u8; 32],
    commitment: &qtv_net::erasure::Commitment,
) -> ProposalShape {
    ProposalShape {
        header_hash: *header_hash,
        root: commitment.root,
        k: commitment.k as u64,
        n: commitment.n as u64,
        shard_len: commitment.shard_len as u64,
        data_len: commitment.data_len as u64,
    }
}

fn proposal_subject(
    height: Height,
    view: View,
    header_hash: &[u8; 32],
    commitment: &qtv_net::erasure::Commitment,
) -> ConsensusBlock {
    qtv_node::evidence::proposal_block(height, view, &proposal_shape(header_hash, commitment))
}

fn prevote_subject(
    height: Height,
    view: View,
    value: [u8; 32],
    pol: Option<View>,
) -> ConsensusBlock {
    qtv_node::evidence::prevote_block(height, view, &value, pol)
}

fn polka_digest(polka: Option<&Certificate>, lock_pol: Option<u64>) -> [u8; 32] {
    let Some(certificate) = polka else {
        return [0u8; 32];
    };
    let mut buf = crate::wire::certificate_to_bytes(certificate);
    match lock_pol {
        Some(pol) => {
            buf.push(1);
            buf.extend_from_slice(&pol.to_le_bytes());
        }
        None => buf.push(0),
    }
    qtv_bft::hash::digest_256(&buf)
}

fn watch_room<T>(seen: &mut HashMap<(u64, View), T>, from: u64, view: View, current: View) -> bool {
    if view > current.saturating_add(WATCH_VIEW_WINDOW) {
        return false;
    }
    let own: Vec<View> = seen
        .keys()
        .filter(|(sender, _)| *sender == from)
        .map(|(_, v)| *v)
        .collect();
    if own.len() >= MAX_ATTESTATIONS_PER_SENDER {
        match own.iter().min() {
            Some(&oldest) if oldest < view && oldest > current => {
                seen.remove(&(from, oldest));
            }
            _ => return false,
        }
    }
    if seen.len() >= MAX_WATCHED_PREVOTES {
        let mut counts: HashMap<u64, usize> = HashMap::new();
        for (sender, _) in seen.keys() {
            *counts.entry(*sender).or_insert(0) += 1;
        }
        let heaviest = counts
            .into_iter()
            .max_by_key(|(sender, count)| (*count, *sender))
            .map(|(sender, _)| sender);
        let victim = heaviest.and_then(|sender| {
            seen.keys()
                .filter(|(s, v)| *s == sender && *v > current)
                .min_by_key(|(_, v)| *v)
                .copied()
        });
        match victim {
            Some(key) => {
                seen.remove(&key);
            }
            None => return false,
        }
    }
    true
}

fn view_change_subject(
    height: Height,
    target_view: View,
    lock_view: View,
    locked_value: [u8; 32],
    has_lock: bool,
    polka: [u8; 32],
) -> ConsensusBlock {
    let mut buf = Vec::with_capacity(22 + 8 * 3 + 32 + 1 + 32);
    buf.extend_from_slice(b"QTV-DEVNET-VIEWCHANGE2");
    buf.extend_from_slice(&height.to_le_bytes());
    buf.extend_from_slice(&target_view.to_le_bytes());
    buf.extend_from_slice(&lock_view.to_le_bytes());
    buf.extend_from_slice(&locked_value);
    buf.push(has_lock as u8);
    buf.extend_from_slice(&polka);
    let commitment = qtv_bft::hash::digest_256(&buf);
    ConsensusBlock::with_cost(
        height,
        commitment,
        Parent::Genesis,
        qtv_node::consensus::VIEW_CHANGE_SUBJECT_COST,
    )
}

fn decode_head(bytes: &[u8]) -> Result<(Header, qtv_attest::Certificate), RoundError> {
    let mut decoder = Decoder::new(bytes);
    let header = Header::decode(&mut decoder).map_err(|_| RoundError::Decode)?;
    let cert_slot = decoder.get_bytes().map_err(|_| RoundError::Decode)?;
    let certificate =
        crate::wire::certificate_from_bytes(cert_slot).map_err(|_| RoundError::Decode)?;
    Ok((header, certificate))
}

fn serve_ceiling(from: Height, to: Height) -> Height {
    to.min(from.saturating_add(MAX_SERVE_BLOCKS.saturating_sub(1)))
}

#[cfg(test)]
mod tests {
    use super::{
        genesis_supply_value, serve_ceiling, view_sync_blocking, Height, MAX_SERVE_BLOCKS,
    };
    use qtv_node::fee::FeeParams;
    use qtv_node::node::{Genesis, GenesisAccount};

    fn span(from: Height, ceiling: Height) -> u64 {
        ceiling - from + 1
    }

    #[test]
    fn a_genesis_whose_balances_overrun_a_u64_saturates_so_open_can_refuse_it() {
        let huge = GenesisAccount {
            address: String::new(),
            balance: u64::MAX,
            scheme: 0,
            public_key: Vec::new(),
        };
        let genesis = Genesis {
            fee_params: FeeParams::devnet(),
            accounts: vec![huge.clone(), huge],
            validators: Vec::new(),
            genesis_time: 0,
            guardians: Default::default(),
            bridge_dest_chain: None,
            bridge_operators: None,
            bridged_assets: Vec::new(),
            bridge_era: None,
            bridge_exit_max_amount: None,
            vesting: Vec::new(),
            locks: Vec::new(),
            freezes: Vec::new(),
        };
        assert_eq!(
            genesis_supply_value(&genesis, &[]),
            u64::MAX,
            "an overrunning genesis total saturates, which is the state open refuses"
        );
    }

    #[test]
    fn a_hostile_upper_height_is_clamped_to_the_serve_window() {
        let ceiling = serve_ceiling(0, u64::MAX);
        assert_eq!(
            ceiling,
            MAX_SERVE_BLOCKS - 1,
            "the window did not clamp a u64::MAX request"
        );
        assert_eq!(
            span(0, ceiling),
            MAX_SERVE_BLOCKS,
            "the served span exceeded the window"
        );
    }

    #[test]
    fn the_window_never_overflows_for_a_high_lower_bound() {
        let from = u64::MAX - 3;
        let ceiling = serve_ceiling(from, u64::MAX);
        assert_eq!(
            ceiling,
            u64::MAX,
            "a near ceiling from must saturate, not wrap"
        );
        assert!(
            span(from, ceiling) <= MAX_SERVE_BLOCKS,
            "the span breached the window near u64::MAX"
        );
    }

    #[test]
    fn a_request_within_the_window_is_served_whole() {
        let ceiling = serve_ceiling(10, 12);
        assert_eq!(ceiling, 12, "an in window request was clamped");
        assert_eq!(span(10, ceiling), 3);
    }

    #[test]
    fn a_request_exactly_at_the_window_edge_is_served_whole() {
        let to = MAX_SERVE_BLOCKS - 1;
        let ceiling = serve_ceiling(0, to);
        assert_eq!(ceiling, to, "a request at the window edge was clamped");
        assert_eq!(span(0, ceiling), MAX_SERVE_BLOCKS);
    }

    #[test]
    fn view_sync_blocking_is_underflow_safe_when_tau_exceeds_expected() {
        assert_eq!(
            view_sync_blocking(500, 500, 334),
            167,
            "no over draw measures the blocking set against the expected size"
        );
        assert_eq!(
            view_sync_blocking(500, 650, 434),
            217,
            "an over draw measures the blocking set against the realized committee"
        );
        assert_eq!(
            view_sync_blocking(500, 750, 501),
            250,
            "a threshold above the expected size must not underflow"
        );
        assert_eq!(
            view_sync_blocking(10, 10, 100),
            1,
            "a threshold above the whole committee saturates to one"
        );
    }
}

#[cfg(test)]
mod eviction_fairness_tests {
    use super::evict_fairly;

    #[test]
    fn a_flooding_sender_loses_its_entries_before_a_quiet_one_loses_its_only_entry() {
        let mut buffer: Vec<(u64, u64)> = Vec::new();
        for slot in 0..64u64 {
            buffer.push((7, slot));
        }
        buffer.push((3, 0));
        for slot in 64..128u64 {
            buffer.push((9, slot));
        }
        for _ in 0..96 {
            evict_fairly(&mut buffer, 11, |item| item.0);
        }
        assert!(
            buffer.iter().any(|item| item.0 == 3),
            "the lone honest entry survives while the floods are trimmed"
        );
        assert!(
            buffer.iter().filter(|item| item.0 == 7).count() < 64,
            "the heaviest sender loses entries first"
        );
        assert!(
            buffer.iter().filter(|item| item.0 == 9).count() < 64,
            "the second flood is trimmed as well"
        );
    }

    #[test]
    fn an_incoming_sender_is_evicted_last_when_the_counts_tie() {
        let mut buffer: Vec<(u64, u64)> = vec![(1, 0), (2, 0)];
        evict_fairly(&mut buffer, 1, |item| item.0);
        assert!(
            buffer.iter().any(|item| item.0 == 1),
            "a tie does not evict the sender that is arriving"
        );
    }

    #[test]
    fn an_empty_buffer_is_left_alone() {
        let mut buffer: Vec<(u64, u64)> = Vec::new();
        evict_fairly(&mut buffer, 1, |item| item.0);
        assert!(buffer.is_empty());
    }
}

#[cfg(test)]
mod registration_window_tests {
    use super::{registration_transaction, ChainBlock, DevNode, Header};
    use crate::config::{DevnetConfig, NodeConfig, FULL_FANOUT};
    use qtv_node::fee::FeeParams;

    const SLOTS: u64 = 8;

    fn node() -> DevNode {
        static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "qtv-reg-window-unit-{}-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let nodes: Vec<NodeConfig> = (1..=4u64)
            .map(|id| NodeConfig {
                id,
                stake: 2_000,
                online: true,
                store_dir: base.join(format!("node-{id}")),
                bootstrap: vec![],
                address: format!("mem://{id}"),
                secret: qtv_node::keys::fixture_secret(id),
            })
            .collect();
        let config = DevnetConfig {
            genesis_hash: [0u8; 32],
            fee_params: FeeParams::devnet(),
            accounts: vec![],
            nodes: nodes.clone(),
            genesis_time: 1_700_000_000_000,
            fanout: FULL_FANOUT,
            slots: SLOTS,
            published_roster: None,
            bridge_dest_chain: None,
            guardians: Default::default(),
            bridge_operators: None,
            bridged_assets: vec![],
            bridge_era: None,
            bridge_exit_max_amount: None,
            vesting: Vec::new(),
            locks: Vec::new(),
            freezes: Vec::new(),
            declared_supply: None,
        };
        DevNode::open(&nodes[0], &config).expect("node opens")
    }

    fn block_at(height: u64, body: Vec<qtv_tx::Wrapper>) -> ChainBlock {
        let header = Header::new(
            height,
            [0; 32],
            [0; 32],
            [0; 32],
            [0; 32],
            [0; 32],
            String::new(),
            0,
        );
        ChainBlock::new(header, Vec::new(), body)
    }

    #[test]
    fn a_leader_carrying_a_root_past_the_window_does_not_seat_it() {
        let mut node = node();
        let note = node
            .own_registration_note()
            .expect("height one is inside the window");
        assert_eq!(note.epoch, 1);
        let chain_id = node.fee_params.chain_id;
        let tx = registration_transaction(&note, chain_id);

        node.record_registrations(&block_at(SLOTS - 1, vec![tx.clone()]));
        assert!(
            node.next_roots.is_empty(),
            "a root carried after the window closed is not recorded"
        );

        node.record_registrations(&block_at(2, vec![tx]));
        assert_eq!(
            node.next_roots.get(&note.id),
            Some(&note.root),
            "the same note inside the window is recorded"
        );
    }

    #[test]
    fn a_parent_stamped_ahead_does_not_put_this_nodes_own_proposal_behind_it() {
        let mut node = node();
        node.parent_time = qtv_node::node::wall_clock_seconds() + 10;
        let selection = node.select().expect("a committee of its own reveal");
        let proposal = node
            .build_proposal(&selection)
            .expect("the leader holds a credential for the slot it leads");
        assert!(
            proposal.header.time() >= node.parent_time,
            "built below its parent, every peer would refuse the proposal"
        );
    }

    #[test]
    fn a_proposal_stamped_far_ahead_of_this_clock_is_refused() {
        let mut node = node();
        let selection = node.select().expect("a committee of its own reveal");
        let proposal = node
            .build_proposal(&selection)
            .expect("the leader holds a credential for the slot it leads");
        let built = &proposal.header;
        let ahead = Header::new(
            built.height(),
            *built.parent_hash(),
            *built.q_root(),
            *built.transaction_root(),
            *built.event_root(),
            *built.beacon_seed(),
            built.proposer().to_string(),
            qtv_node::node::wall_clock_seconds() + 100,
        );
        assert!(node.stage_from(&ahead, &proposal.body, 0, None).is_err());
        assert!(
            node.stage_from(built, &proposal.body, 0, None).is_ok(),
            "the same block at an honest time stages"
        );
    }

    #[test]
    fn a_replayed_lower_view_is_refused_without_stopping_the_node() {
        let mut node = node();
        assert!(
            node.guard_height(3, &[7u8; 32]),
            "the first signature at view three"
        );
        assert!(
            !node.guard_height(0, &[9u8; 32]),
            "a lower view is never signed after a higher one"
        );
        assert!(
            node.fatal.is_none(),
            "refusing is the safe outcome, so a peer replaying an old polka cannot stop it"
        );
        assert!(
            node.guard_height(4, &[9u8; 32]),
            "and it signs again at a later view"
        );
    }

    #[test]
    fn a_root_its_owner_did_not_sign_is_ignored() {
        let mut node = node();
        let note = node.own_registration_note().expect("inside the window");
        let chain_id = node.fee_params.chain_id;
        let mut forged = note.clone();
        forged.root.digest[0] ^= 1;
        node.record_registrations(&block_at(
            2,
            vec![registration_transaction(&forged, chain_id)],
        ));
        assert!(
            node.next_roots.is_empty(),
            "a root its owner did not sign is ignored"
        );
        node.record_registrations(&block_at(
            3,
            vec![registration_transaction(&note, chain_id)],
        ));
        assert_eq!(node.next_roots.get(&note.id), Some(&note.root));
    }
}

#[cfg(test)]
mod finality_gate_tests {
    use super::{leader_for, DevNode};
    use crate::config::{DevnetConfig, NodeConfig, FULL_FANOUT};
    use qtv_node::fee::FeeParams;

    fn nodes() -> Vec<DevNode> {
        static RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "qtv-finality-gate-unit-{}-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let nodes: Vec<NodeConfig> = (1..=4u64)
            .map(|id| NodeConfig {
                id,
                stake: 2_000,
                online: true,
                store_dir: base.join(format!("node-{id}")),
                bootstrap: vec![],
                address: format!("mem://{id}"),
                secret: qtv_node::keys::fixture_secret(id),
            })
            .collect();
        let config = DevnetConfig {
            genesis_hash: [0u8; 32],
            fee_params: FeeParams::devnet(),
            accounts: vec![],
            nodes: nodes.clone(),
            genesis_time: 1_700_000_000_000,
            fanout: FULL_FANOUT,
            slots: 8,
            published_roster: None,
            bridge_dest_chain: None,
            guardians: Default::default(),
            bridge_operators: None,
            bridged_assets: vec![],
            bridge_era: None,
            bridge_exit_max_amount: None,
            vesting: Vec::new(),
            locks: Vec::new(),
            freezes: Vec::new(),
            declared_supply: None,
        };
        let mut opened: Vec<DevNode> = nodes
            .iter()
            .map(|n| DevNode::open(n, &config).expect("node opens"))
            .collect();
        let notes: Vec<_> = opened.iter().filter_map(|n| n.own_reveal_note()).collect();
        for node in &mut opened {
            for note in &notes {
                node.collect_reveal(note.clone());
            }
        }
        opened
    }

    fn staged_everywhere(nodes: &mut [DevNode]) -> crate::node::Selection {
        let selection = nodes[0].select().expect("committee");
        let leader = leader_for(&selection, 0);
        let li = nodes.iter().position(|n| n.id == leader).expect("leader");
        let proposal = nodes[li]
            .build_proposal(&selection)
            .expect("the leader holds a credential for the slot it leads");
        for (i, node) in nodes.iter_mut().enumerate() {
            if i != li {
                let _ = node.on_proposal(&selection, leader, proposal.clone());
            }
        }
        selection
    }

    #[test]
    fn a_shard_with_a_forged_length_cannot_pin_the_proposal_away_from_a_follower() {
        let mut nodes = nodes();
        let selection = nodes[0].select().expect("committee");
        let leader = leader_for(&selection, 0);
        let li = nodes.iter().position(|n| n.id == leader).expect("leader");
        let victim = (li + 1) % nodes.len();
        let proposal = nodes[li]
            .build_proposal(&selection)
            .expect("the leader holds a credential for the slot it leads");
        let shards = crate::coded::code_proposal(&proposal).expect("the proposal codes");
        let mut assembler = crate::coded::ProposalAssembler::new();
        assembler.set_round_height(nodes[victim].height());
        let mut forged = shards[0].clone();
        forged.commitment.data_len -= 1;
        let node = &nodes[victim];
        assert!(assembler
            .admit(forged, 9, |c| node.coded_auth_ok(&selection, c))
            .is_none());
        let mut rebuilt = None;
        for (source, shard) in shards.into_iter().enumerate() {
            if let Some(outcome) =
                assembler.admit(shard, source as u64, |c| node.coded_auth_ok(&selection, c))
            {
                rebuilt = Some(outcome);
                break;
            }
        }
        let rebuilt = rebuilt
            .expect("the honest shards complete")
            .expect("they rebuild");
        assert_eq!(rebuilt.header.hash(), proposal.header.hash());
    }

    #[test]
    fn a_precommit_for_the_same_block_in_a_later_view_is_kept() {
        let mut nodes = nodes();
        let _ = staged_everywhere(&mut nodes);
        let at_zero = nodes[1].attest().expect("a staged node attests");
        let mut at_one = at_zero.clone();
        at_one.view = 1;
        nodes[0].record_attestation(&at_zero);
        nodes[0].record_attestation(&at_one);
        assert_eq!(
            nodes[0].round_atts.len(),
            2,
            "the later view's precommit is a separate vote, not a duplicate"
        );
    }

    #[test]
    fn a_view_change_cannot_drive_the_view_counter_past_its_ceiling() {
        let mut nodes = nodes();
        let selection = staged_everywhere(&mut nodes);

        nodes[0].jump_to(super::View::MAX);
        assert_eq!(
            nodes[0].view(),
            super::MAX_VIEW,
            "a view jump is clamped to the ceiling"
        );

        for _ in 0..4 {
            let next = nodes[0].view().saturating_add(1);
            let record = nodes[0]
                .make_view_change(next)
                .expect("a committee member can vote to change view");
            nodes[0].collect_view_change(&selection, record);
        }
        assert!(
            nodes[0].view() <= super::MAX_VIEW,
            "the view never climbs past the ceiling"
        );

        let beyond = nodes[0]
            .make_view_change(super::View::MAX)
            .expect("a committee member can vote to change view");
        assert!(
            !nodes[0].verify_view_change_att(&selection, &beyond),
            "a view change naming a view past the ceiling is refused"
        );
    }

    #[test]
    fn precommits_under_a_foreign_committee_digest_do_not_open_the_gate() {
        let mut nodes = nodes();
        let selection = staged_everywhere(&mut nodes);
        let atts: Vec<_> = nodes.iter().filter_map(|n| n.attest().ok()).collect();
        assert!(atts.len() >= 3);
        for att in &atts {
            let mut forged = att.clone();
            forged.committee = [0xAA; 32];
            nodes[0].record_attestation(&forged);
        }
        assert!(
            !nodes[0].has_finality_threshold(&selection),
            "the gate counts only what the certificate would admit"
        );
        assert!(matches!(nodes[0].try_finalize(&selection), Ok(false)));
        assert!(nodes[0].finalize_failed_at.is_some());
        assert!(matches!(nodes[0].try_finalize(&selection), Ok(false)));
        for att in &atts {
            nodes[0].record_attestation(att);
        }
        assert!(nodes[0].has_finality_threshold(&selection));
        assert!(
            matches!(nodes[0].try_finalize(&selection), Ok(true)),
            "a failed attempt does not hold back the real quorum that follows it"
        );
    }
}
