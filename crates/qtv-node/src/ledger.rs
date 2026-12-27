// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

use std::sync::OnceLock;

use qtv_codec::{from_bytes, to_bytes, Decode, Decoder, Encode, Encoder, Error};
use qtv_crypto::sha3;
use qtv_governance::{
    check_enactment, Action, Ballot, BridgeFreeze, Conviction, EnactmentReceipt, Lock, Referendum,
    Status, Track, Violation,
};
use qtv_staking::{Bond, Session, SessionMeter};
use qtv_state::{Key, Trie, HASH_LEN, KEY_LEN};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    pub balance: u64,
    pub scheme: u8,
    pub public_key: Vec<u8>,
}

impl Account {
    pub fn funded(balance: u64, scheme: u8, public_key: Vec<u8>) -> Self {
        Account {
            nonce: 0,
            balance,
            scheme,
            public_key,
        }
    }

    pub fn has_key(&self) -> bool {
        !self.public_key.is_empty()
    }
}

impl Encode for Account {
    fn encode(&self, encoder: &mut Encoder) {
        self.nonce.encode(encoder);
        self.balance.encode(encoder);
        self.scheme.encode(encoder);
        self.public_key.encode(encoder);
    }
}

impl Decode for Account {
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        Ok(Account {
            nonce: u64::decode(decoder)?,
            balance: u64::decode(decoder)?,
            scheme: u8::decode(decoder)?,
            public_key: Vec::<u8>::decode(decoder)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VestingGrant {
    pub total: u64,
    pub liquid_at_tge: u64,
    pub cliff_time: u64,
    pub end_time: u64,
    pub claimed: u64,
}

impl Encode for VestingGrant {
    fn encode(&self, encoder: &mut Encoder) {
        self.total.encode(encoder);
        self.liquid_at_tge.encode(encoder);
        self.cliff_time.encode(encoder);
        self.end_time.encode(encoder);
        self.claimed.encode(encoder);
    }
}

impl Decode for VestingGrant {
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        Ok(VestingGrant {
            total: u64::decode(decoder)?,
            liquid_at_tge: u64::decode(decoder)?,
            cliff_time: u64::decode(decoder)?,
            end_time: u64::decode(decoder)?,
            claimed: u64::decode(decoder)?,
        })
    }
}

const ACCOUNT_TAG: &[u8] = b"qtv/account/";
const ACCOUNT_UNPARSED_TAG: &[u8] = b"qtv/account-unparsed/";
const _: () = assert!(
    ACCOUNT_TAG.len() <= ACCOUNT_UNPARSED_TAG.len()
        && ACCOUNT_TAG[ACCOUNT_TAG.len() - 1] != ACCOUNT_UNPARSED_TAG[ACCOUNT_TAG.len() - 1],
    "the unparsed account tag must not nest under the parsed account tag"
);

pub(crate) fn state_key(address: &str) -> Key {
    qtv_block::light::account_state_key(address)
}

pub fn account_key(address: &str) -> Key {
    state_key(address)
}

const STAKE_BOND_TAG: &[u8] = b"qtv/stake/bond/";
const STAKE_REWARDS_TAG: &[u8] = b"qtv/stake/rewards/";
const STAKE_POOL_TAG: &[u8] = b"qtv/stake/pool";
const STAKE_TREASURY_TAG: &[u8] = b"qtv/stake/treasury";
const SUPPLY_TAG: &[u8] = b"qtv/supply";
const VESTING_TAG: &[u8] = b"qtv/vesting/";
const BALANCE_LOCK_TAG: &[u8] = b"qtv/lock/";

pub const FEE_BURN_BPS: u64 = 7_000;
pub const FEE_PROPOSER_BPS: u64 = 1_000;
pub const FEE_GRANTS_BPS: u64 = 2_000;
const _: () = assert!(FEE_BURN_BPS + FEE_PROPOSER_BPS + FEE_GRANTS_BPS == 10_000);

pub const RENT_EXEMPT_PER_BYTE: u64 = 1_000;
pub const RENT_PER_BYTE_PER_PERIOD: u64 = 1;

pub fn rent_exempt_minimum_for(footprint: usize) -> u64 {
    (footprint as u64).saturating_mul(RENT_EXEMPT_PER_BYTE)
}

const STAKE_PRICE_TAG: &[u8] = b"qtv/stake/price";
const STAKE_MAINNET_TAG: &[u8] = b"qtv/stake/mainnet";
const STAKE_METER_TAG: &[u8] = b"qtv/stake/meter";
const GOV_DEPOSIT_TAG: &[u8] = b"qtv/gov/deposit";
const STAKE_VALIDATORS_TAG: &[u8] = b"qtv/stake/validators";
const STAKE_TOTAL_TAG: &[u8] = b"qtv/stake/total";
const STAKE_TOTAL_ACTIVE_TAG: &[u8] = b"qtv/stake/total/active";
const STAKE_TOTAL_RAISED_TAG: &[u8] = b"qtv/stake/total/raised";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeeSplit {
    pub burn: u64,
    pub proposer: u64,
    pub grants: u64,
}

impl FeeSplit {
    pub fn of(fee: u64) -> Self {
        let burn = ((fee as u128) * (FEE_BURN_BPS as u128) / 10_000) as u64;
        let proposer = ((fee as u128) * (FEE_PROPOSER_BPS as u128) / 10_000) as u64;
        let grants = fee - burn - proposer;
        FeeSplit {
            burn,
            proposer,
            grants,
        }
    }

    pub fn total(&self) -> u64 {
        self.burn
            .saturating_add(self.proposer)
            .saturating_add(self.grants)
    }

    pub fn add(&mut self, other: FeeSplit) {
        self.burn = self.burn.saturating_add(other.burn);
        self.proposer = self.proposer.saturating_add(other.proposer);
        self.grants = self.grants.saturating_add(other.grants);
    }
}

const STAKE_PAYEE_TAG: &[u8] = b"qtv/stake/payee/";

fn stake_payee_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(STAKE_PAYEE_TAG.len() + id.len());
    input.extend_from_slice(STAKE_PAYEE_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn stake_bond_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(STAKE_BOND_TAG.len() + id.len());
    input.extend_from_slice(STAKE_BOND_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn stake_rewards_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(STAKE_REWARDS_TAG.len() + id.len());
    input.extend_from_slice(STAKE_REWARDS_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RewardBook {
    pub tranches: Vec<qtv_staking::RewardTranche>,
    pub period_anchor: u64,
    pub paid_in_period: u64,
}

impl Encode for RewardBook {
    fn encode(&self, encoder: &mut Encoder) {
        (self.tranches.len() as u64).encode(encoder);
        for tranche in &self.tranches {
            tranche.encode(encoder);
        }
        self.period_anchor.encode(encoder);
        self.paid_in_period.encode(encoder);
    }
}

impl Decode for RewardBook {
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        let count = u64::decode(decoder)?;
        let mut tranches = Vec::new();
        for _ in 0..count {
            tranches.push(qtv_staking::RewardTranche::decode(decoder)?);
        }
        let period_anchor = u64::decode(decoder).unwrap_or(0);
        let paid_in_period = u64::decode(decoder).unwrap_or(0);
        Ok(RewardBook {
            tranches,
            period_anchor,
            paid_in_period,
        })
    }
}

fn stake_singleton_key(tag: &[u8]) -> Key {
    sha3::sha3_256(tag)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QAsset {
    pub supply: u128,
    pub cap: u128,
    pub epoch_cap: u128,
    pub requires_stark: bool,
}

impl Encode for QAsset {
    fn encode(&self, encoder: &mut Encoder) {
        self.supply.encode(encoder);
        self.cap.encode(encoder);
        self.epoch_cap.encode(encoder);
        encoder.put_u8(self.requires_stark as u8);
    }
}

impl Decode for QAsset {
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        Ok(QAsset {
            supply: u128::decode(decoder)?,
            cap: u128::decode(decoder)?,
            epoch_cap: u128::decode(decoder)?,
            requires_stark: decoder.get_u8()? != 0,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutstandingBurn {
    pub asset_id: [u8; 16],
    pub amount: u128,
    pub beneficiary: [u8; 32],
    pub destination: [u8; 32],
}

impl Encode for OutstandingBurn {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.put_bytes(&self.asset_id);
        self.amount.encode(encoder);
        encoder.put_bytes(&self.beneficiary);
        encoder.put_bytes(&self.destination);
    }
}

impl Decode for OutstandingBurn {
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        let asset_bytes = decoder.get_bytes()?;
        let asset_id = <[u8; 16]>::try_from(asset_bytes).map_err(|_| Error::Truncated {
            needed: 16,
            found: asset_bytes.len(),
        })?;
        let amount = u128::decode(decoder)?;
        let beneficiary_bytes = decoder.get_bytes()?;
        let beneficiary =
            <[u8; 32]>::try_from(beneficiary_bytes).map_err(|_| Error::Truncated {
                needed: 32,
                found: beneficiary_bytes.len(),
            })?;
        let destination_bytes = decoder.get_bytes()?;
        let destination =
            <[u8; 32]>::try_from(destination_bytes).map_err(|_| Error::Truncated {
                needed: 32,
                found: destination_bytes.len(),
            })?;
        Ok(OutstandingBurn {
            asset_id,
            amount,
            beneficiary,
            destination,
        })
    }
}

const BRIDGE_ASSET_TAG: &[u8] = b"qtv/bridge/asset/";
const BRIDGE_BALANCE_TAG: &[u8] = b"qtv/bridge/bal/";
const ASSET_BALANCE_TAG: &[u8] = b"qtv/asset/bal/";
const ASSET_SUPPLY_TAG: &[u8] = b"qtv/asset/supply/";
const ASSET_ID_DOMAIN: &[u8] = b"qtv/asset/id/v1";
const ASSET_MINT_SELECTOR: [u8; 4] = *b"MINT";
const BRIDGE_SEEN_TAG: &[u8] = b"qtv/bridge/seen/";
const BRIDGE_EPOCHMINT_TAG: &[u8] = b"qtv/bridge/epochmint/";
const BRIDGE_OPERATORS_TAG: &[u8] = b"qtv/bridge/operators";
const GUARDIAN_ENACT_NONCE_TAG: &[u8] = b"qtv/guardian/enact-nonce";
const GUARDIAN_PENDING_ENACT_TAG: &[u8] = b"qtv/guardian/pending-enact";
const GUARDIAN_ENACT_DELAY_SECONDS: u64 = 24 * 60 * 60;
const BRIDGE_VAULTBAL_TAG: &[u8] = b"qtv/bridge/vaultbal/";
const BRIDGE_ASSET_LIST_TAG: &[u8] = b"qtv/bridge/assetlist";
const BRIDGE_DESTCHAIN_TAG: &[u8] = b"qtv/bridge/destchain";
const BRIDGE_ERA_TAG: &[u8] = b"qtv/bridge/era";
const BRIDGE_BTC_ANCHOR_TAG: &[u8] = b"qtv/bridge/btcanchor";
const BRIDGE_BTC_BEST_WORK_TAG: &[u8] = b"qtv/bridge/btcbestwork";
const BRIDGE_ETH_ANCHOR_TAG: &[u8] = b"qtv/bridge/ethanchor/";
const BRIDGE_COSMOS_ANCHOR_TAG: &[u8] = b"qtv/bridge/cosmosanchor/";
const CHAIN_GENESIS_TIME_TAG: &[u8] = b"qtv/chain/genesistime";
const CHAIN_GENESIS_HASH_TAG: &[u8] = b"qtv/chain/genesishash";
const BRIDGE_EPOCH_TAG: &[u8] = b"qtv/bridge/epoch";
const BRIDGE_BURN_REF_DOMAIN: &[u8] = b"qtv/bridge/burn-ref/v2";

const BRIDGE_EXIT_SEEN_TAG: &[u8] = b"qtv/bridge/exitseen/";
const BRIDGE_OUTSTANDING_TAG: &[u8] = b"qtv/bridge/outstanding/";
const BRIDGE_EPOCHPAY_TAG: &[u8] = b"qtv/bridge/epochpay/";
const BRIDGE_EPOCHPAYG_TAG: &[u8] = b"qtv/bridge/epochpayglobal/";

fn bridge_asset_key(asset_id: &[u8; 16]) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_ASSET_TAG.len() + asset_id.len());
    input.extend_from_slice(BRIDGE_ASSET_TAG);
    input.extend_from_slice(asset_id);
    sha3::sha3_256(&input)
}

fn bridge_balance_key(asset_id: &[u8; 16], holder: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_BALANCE_TAG.len() + asset_id.len() + holder.len());
    input.extend_from_slice(BRIDGE_BALANCE_TAG);
    input.extend_from_slice(asset_id);
    input.extend_from_slice(holder);
    sha3::sha3_256(&input)
}

fn asset_balance_key(asset_id: &[u8; 16], holder: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(ASSET_BALANCE_TAG.len() + asset_id.len() + holder.len());
    input.extend_from_slice(ASSET_BALANCE_TAG);
    input.extend_from_slice(asset_id);
    input.extend_from_slice(holder);
    sha3::sha3_256(&input)
}

const ASSET_MINT_CEILING_TAG: &[u8] = b"qtv/asset/mint-ceiling";

fn asset_mint_ceiling_key(asset_id: &[u8; 16]) -> Key {
    let mut input = Vec::with_capacity(ASSET_MINT_CEILING_TAG.len() + asset_id.len());
    input.extend_from_slice(ASSET_MINT_CEILING_TAG);
    input.extend_from_slice(asset_id);
    sha3::sha3_256(&input)
}

fn asset_supply_key(asset_id: &[u8; 16]) -> Key {
    let mut input = Vec::with_capacity(ASSET_SUPPLY_TAG.len() + asset_id.len());
    input.extend_from_slice(ASSET_SUPPLY_TAG);
    input.extend_from_slice(asset_id);
    sha3::sha3_256(&input)
}

pub fn asset_id_of(issuer: &[u8; 32]) -> [u8; 16] {
    let mut input = Vec::with_capacity(ASSET_ID_DOMAIN.len() + issuer.len());
    input.extend_from_slice(ASSET_ID_DOMAIN);
    input.extend_from_slice(issuer);
    let digest = sha3::sha3_256(&input);
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

fn bridge_seen_key(source_chain: u32, source_ref: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_SEEN_TAG.len() + 4 + source_ref.len());
    input.extend_from_slice(BRIDGE_SEEN_TAG);
    input.extend_from_slice(&source_chain.to_le_bytes());
    input.extend_from_slice(source_ref);
    sha3::sha3_256(&input)
}

fn feature_gate_key(feature: &[u8]) -> Key {
    let mut input = Vec::with_capacity(GOV_FEATURE_TAG.len() + feature.len());
    input.extend_from_slice(GOV_FEATURE_TAG);
    input.extend_from_slice(feature);
    sha3::sha3_256(&input)
}

fn bridge_vault_custody_key(vault: &[u8; 32], asset_id: &[u8; 16]) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_VAULTBAL_TAG.len() + vault.len() + asset_id.len());
    input.extend_from_slice(BRIDGE_VAULTBAL_TAG);
    input.extend_from_slice(vault);
    input.extend_from_slice(asset_id);
    sha3::sha3_256(&input)
}

const GOV_MINT_PERIOD_TAG: &[u8] = b"qtv/gov/mint-period/";

fn gov_mint_period_key(period: u64) -> Key {
    let mut input = Vec::with_capacity(GOV_MINT_PERIOD_TAG.len() + 8);
    input.extend_from_slice(GOV_MINT_PERIOD_TAG);
    input.extend_from_slice(&period.to_le_bytes());
    sha3::sha3_256(&input)
}

fn bridge_epochmint_key(asset_id: &[u8; 16], epoch: u64) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_EPOCHMINT_TAG.len() + asset_id.len() + 8);
    input.extend_from_slice(BRIDGE_EPOCHMINT_TAG);
    input.extend_from_slice(asset_id);
    input.extend_from_slice(&epoch.to_le_bytes());
    sha3::sha3_256(&input)
}

fn bridge_exit_seen_key(burn_ref: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_EXIT_SEEN_TAG.len() + burn_ref.len());
    input.extend_from_slice(BRIDGE_EXIT_SEEN_TAG);
    input.extend_from_slice(burn_ref);
    sha3::sha3_256(&input)
}

fn bridge_outstanding_key(burn_ref: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_OUTSTANDING_TAG.len() + burn_ref.len());
    input.extend_from_slice(BRIDGE_OUTSTANDING_TAG);
    input.extend_from_slice(burn_ref);
    sha3::sha3_256(&input)
}

fn bridge_epochpay_key(asset_id: &[u8; 16], epoch: u64) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_EPOCHPAY_TAG.len() + asset_id.len() + 8);
    input.extend_from_slice(BRIDGE_EPOCHPAY_TAG);
    input.extend_from_slice(asset_id);
    input.extend_from_slice(&epoch.to_le_bytes());
    sha3::sha3_256(&input)
}

fn bridge_epochpay_global_key(epoch: u64) -> Key {
    let mut input = Vec::with_capacity(BRIDGE_EPOCHPAYG_TAG.len() + 8);
    input.extend_from_slice(BRIDGE_EPOCHPAYG_TAG);
    input.extend_from_slice(&epoch.to_le_bytes());
    sha3::sha3_256(&input)
}

#[allow(clippy::too_many_arguments)]
pub fn bridge_burn_ref(
    chain_id: u64,
    genesis: &[u8; 32],
    asset_id: &[u8; 16],
    holder: &[u8; 32],
    amount: u128,
    destination: &[u8; 32],
    sender_nonce: u64,
    event_index: u64,
) -> [u8; 32] {
    let mut encoder = Encoder::new();
    encoder.put_bytes(BRIDGE_BURN_REF_DOMAIN);
    encoder.put_u64(chain_id);
    encoder.put_bytes(genesis);
    encoder.put_bytes(asset_id);
    encoder.put_bytes(holder);
    encoder.put_u128(amount);
    encoder.put_bytes(destination);
    encoder.put_u64(sender_nonce);
    encoder.put_u64(event_index);
    sha3::sha3_256(&encoder.into_bytes())
}

const STAKE_BANNED_TAG: &[u8] = b"qtv/stake/banned/";

fn stake_banned_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(STAKE_BANNED_TAG.len() + id.len());
    input.extend_from_slice(STAKE_BANNED_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

const STAKE_ATTEST_TAG: &[u8] = b"qtv/stake/attest/";

fn stake_attest_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(STAKE_ATTEST_TAG.len() + id.len());
    input.extend_from_slice(STAKE_ATTEST_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn cached_address(cell: &'static OnceLock<String>, tag: &[u8]) -> String {
    cell.get_or_init(|| {
        qtv_idfmt::render_address(&sha3::sha3_256(tag))
            .expect("a full hash reaches the address floor")
    })
    .clone()
}

pub fn evidence_address() -> String {
    static EVIDENCE_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&EVIDENCE_ADDRESS, b"qtv/evidence")
}

pub fn registration_address() -> String {
    static REGISTRATION_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&REGISTRATION_ADDRESS, b"qtv/registration")
}

fn address_id(address: &str) -> Option<[u8; 32]> {
    let payload = qtv_idfmt::parse_address(address).ok()?;
    if payload.len() != KEY_LEN {
        return None;
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&payload);
    Some(id)
}

pub fn stake_system_address() -> String {
    static STAKE_SYSTEM_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&STAKE_SYSTEM_ADDRESS, b"qtv/stake/system")
}

#[cfg(test)]
pub(crate) fn fault_probe_address() -> String {
    static FAULT_PROBE_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&FAULT_PROBE_ADDRESS, b"qtv/native/fault-probe")
}

pub fn stake_claim_address() -> String {
    static STAKE_CLAIM_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&STAKE_CLAIM_ADDRESS, b"qtv/stake/claim")
}

pub fn stake_exit_address() -> String {
    static STAKE_EXIT_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&STAKE_EXIT_ADDRESS, b"qtv/stake/exit")
}

pub fn stake_payee_address() -> String {
    static STAKE_PAYEE_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&STAKE_PAYEE_ADDRESS, b"qtv/stake/payee")
}

pub fn stake_withdraw_address() -> String {
    static STAKE_WITHDRAW_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&STAKE_WITHDRAW_ADDRESS, b"qtv/stake/withdraw")
}

pub fn grants_address() -> String {
    static GRANTS_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&GRANTS_ADDRESS, b"qtv/gov/grants")
}

pub fn stake_treasury_address() -> String {
    static STAKE_TREASURY_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&STAKE_TREASURY_ADDRESS, STAKE_TREASURY_TAG)
}

const GOV_NEXT_TAG: &[u8] = b"qtv/gov/next";
const GOV_LOCKED_TAG: &[u8] = b"qtv/gov/locked";
const GOV_REF_TAG: &[u8] = b"qtv/gov/ref/";
const GOV_ACTION_TAG: &[u8] = b"qtv/gov/action/";
const GOV_BALLOT_TAG: &[u8] = b"qtv/gov/ballot/";
const GOV_LOCK_TAG: &[u8] = b"qtv/gov/lock/";
const GOV_BLACKLIST_TAG: &[u8] = b"qtv/gov/blacklist/";
const GOV_FREEZE_TAG: &[u8] = b"qtv/gov/freeze/";
const GOV_STOPPED_ASSET_TAG: &[u8] = b"qtv/gov/stopped/asset/";
const GOV_FEATURE_TAG: &[u8] = b"qtv/gov/feature/";
const GOV_GUARDIAN_TAG: &[u8] = b"qtv/gov/guardians";
const GOV_GUARDIAN_EPOCH_TAG: &[u8] = b"qtv/gov/guardian/epoch";
const GOV_GUARDIAN_FREEZE_TARGETS_TAG: &[u8] = b"qtv/gov/guardian/freeze/targets";
const GUARDIAN_FREEZE_WINDOW_SECONDS: u64 = 7 * 86_400;
const GOV_RECEIPT_TAG: &[u8] = b"qtv/gov/receipt/";
const GOV_ELECTORATE_TAG: &[u8] = b"qtv/gov/electorate/";

const BRIDGE_FREEZE_TAG: &[u8] = b"qtv/bridge/freeze";
const BRIDGE_LAST_LIFT_TAG: &[u8] = b"qtv/bridge/lastlift";
const BRIDGE_LAST_FREEZER_TAG: &[u8] = b"qtv/bridge/lastfreezer";
const BRIDGE_VAULT_TAG: &[u8] = b"qtv/bridge/vault";
const BRIDGE_GATEWAY_TAG: &[u8] = b"qtv/bridge/gateway";
const BRIDGE_EXITS_TAG: &[u8] = b"qtv/bridge/exits";
const BRIDGE_EXIT_MAX_TAG: &[u8] = b"qtv/bridge/exit-max";
const BRIDGE_FEDERATED_TAG: &[u8] = b"qtv/bridge/federated";
const BRIDGE_PAYOUTCAP_TAG: &[u8] = b"qtv/bridge/payoutcap";

pub const FEDERATED_CORRIDOR_ENABLED: bool = false;

fn is_reserved_pot(id: &[u8; 32]) -> bool {
    const POTS: &[&[u8]] = &[
        b"qtv/gov/grants",
        b"qtv/stake/treasury",
        b"qtv/stake/pool",
        b"qtv/stake/system",
        b"qtv/gov/system",
        b"qtv/bridge/bond",
        b"qtv/ecosystem/marketing",
        b"qtv/ecosystem/market-maker",
        b"qtv/ecosystem/foundation",
        b"qtv/vesting/escrow",
    ];
    POTS.iter().any(|tag| sha3::sha3_256(tag) == *id)
}

fn gov_blacklist_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(GOV_BLACKLIST_TAG.len() + id.len());
    input.extend_from_slice(GOV_BLACKLIST_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn gov_freeze_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(GOV_FREEZE_TAG.len() + id.len());
    input.extend_from_slice(GOV_FREEZE_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn gov_stopped_asset_key(asset_id: &[u8; 16]) -> Key {
    let mut input = Vec::with_capacity(GOV_STOPPED_ASSET_TAG.len() + asset_id.len());
    input.extend_from_slice(GOV_STOPPED_ASSET_TAG);
    input.extend_from_slice(asset_id);
    sha3::sha3_256(&input)
}

fn gov_receipt_key(id: u64) -> Key {
    let mut input = Vec::with_capacity(GOV_RECEIPT_TAG.len() + 8);
    input.extend_from_slice(GOV_RECEIPT_TAG);
    input.extend_from_slice(&id.to_le_bytes());
    sha3::sha3_256(&input)
}

fn gov_referendum_key(id: u64) -> Key {
    let mut input = Vec::with_capacity(GOV_REF_TAG.len() + 8);
    input.extend_from_slice(GOV_REF_TAG);
    input.extend_from_slice(&id.to_le_bytes());
    sha3::sha3_256(&input)
}

fn gov_action_key(id: u64) -> Key {
    let mut input = Vec::with_capacity(GOV_ACTION_TAG.len() + 8);
    input.extend_from_slice(GOV_ACTION_TAG);
    input.extend_from_slice(&id.to_le_bytes());
    sha3::sha3_256(&input)
}

fn gov_deposit_key(code: u8) -> Key {
    let mut input = Vec::with_capacity(GOV_DEPOSIT_TAG.len() + 1);
    input.extend_from_slice(GOV_DEPOSIT_TAG);
    input.push(code);
    sha3::sha3_256(&input)
}

fn gov_electorate_key(id: u64) -> Key {
    let mut input = Vec::with_capacity(GOV_ELECTORATE_TAG.len() + 8);
    input.extend_from_slice(GOV_ELECTORATE_TAG);
    input.extend_from_slice(&id.to_le_bytes());
    sha3::sha3_256(&input)
}

fn gov_ballot_key(referendum: u64, voter: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(GOV_BALLOT_TAG.len() + 8 + voter.len());
    input.extend_from_slice(GOV_BALLOT_TAG);
    input.extend_from_slice(&referendum.to_le_bytes());
    input.extend_from_slice(voter);
    sha3::sha3_256(&input)
}

fn gov_lock_key(voter: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(GOV_LOCK_TAG.len() + voter.len());
    input.extend_from_slice(GOV_LOCK_TAG);
    input.extend_from_slice(voter);
    sha3::sha3_256(&input)
}

fn vesting_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(VESTING_TAG.len() + id.len());
    input.extend_from_slice(VESTING_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn balance_lock_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(BALANCE_LOCK_TAG.len() + id.len());
    input.extend_from_slice(BALANCE_LOCK_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn vesting_vested(grant: &VestingGrant, now: u64) -> u64 {
    let lockable = grant.total.saturating_sub(grant.liquid_at_tge);
    if lockable == 0 || now >= grant.end_time {
        return grant.total;
    }
    if now < grant.cliff_time || grant.end_time <= grant.cliff_time {
        return grant.liquid_at_tge;
    }
    let span = u128::from(grant.end_time - grant.cliff_time);
    let elapsed = u128::from(now - grant.cliff_time);
    let vested_lockable =
        (u128::from(lockable).saturating_mul(elapsed) / span).min(u128::from(lockable)) as u64;
    grant.liquid_at_tge.saturating_add(vested_lockable)
}

pub fn vesting_escrow_address() -> String {
    static VESTING_ESCROW_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&VESTING_ESCROW_ADDRESS, b"qtv/vesting/escrow")
}

pub fn vesting_claim_address() -> String {
    static VESTING_CLAIM_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&VESTING_CLAIM_ADDRESS, b"qtv/vesting/claim")
}

pub fn gov_system_address() -> String {
    static GOV_SYSTEM_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&GOV_SYSTEM_ADDRESS, b"qtv/gov/system")
}

pub fn key_register_address() -> String {
    static KEY_REGISTER_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&KEY_REGISTER_ADDRESS, b"qtv/key/register")
}

pub fn bridge_freeze_address() -> String {
    static BRIDGE_FREEZE_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_FREEZE_ADDRESS, b"qtv/bridge/freeze/system")
}

pub fn bridge_unfreeze_address() -> String {
    static BRIDGE_UNFREEZE_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_UNFREEZE_ADDRESS, b"qtv/bridge/unfreeze/system")
}

pub fn bridge_bond_address() -> String {
    static BRIDGE_BOND_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_BOND_ADDRESS, b"qtv/bridge/bond")
}

pub fn bridge_guardian_address() -> String {
    static BRIDGE_GUARDIAN_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_GUARDIAN_ADDRESS, b"qtv/bridge/guardian/system")
}

pub fn bridge_mint_address() -> String {
    static BRIDGE_MINT_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_MINT_ADDRESS, b"qtv/bridge/mint/system")
}

pub fn bridge_exit_address() -> String {
    static BRIDGE_EXIT_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_EXIT_ADDRESS, b"qtv/bridge/exit/system")
}

pub fn bridge_settle_address() -> String {
    static BRIDGE_SETTLE_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&BRIDGE_SETTLE_ADDRESS, b"qtv/bridge/settle/system")
}

const VM_CODE_TAG: &[u8] = b"qtv/vm/code/";
const VM_CONTEXT_VERSION_TAG: &[u8] = b"qtv/vm/ctxver/";
const VM_STORE_TAG: &[u8] = b"qtv/vm/store/";
const VM_SLOT_TAG: &[u8] = b"qtv/vm/slot/";
const SLOT_PREFIX_BYTES: usize = 8;

fn contract_slot_prefix(id: &[u8; 32]) -> [u8; SLOT_PREFIX_BYTES] {
    let mut input = Vec::with_capacity(VM_SLOT_TAG.len() + id.len());
    input.extend_from_slice(VM_SLOT_TAG);
    input.extend_from_slice(id);
    let digest = sha3::sha3_256(&input);
    let mut prefix = [0u8; SLOT_PREFIX_BYTES];
    prefix.copy_from_slice(&digest[..SLOT_PREFIX_BYTES]);
    prefix
}

fn contract_slot_key(id: &[u8; 32], slot: &StorageKey) -> Key {
    let mut input = Vec::with_capacity(VM_SLOT_TAG.len() + id.len() + slot.len());
    input.extend_from_slice(VM_SLOT_TAG);
    input.extend_from_slice(id);
    input.extend_from_slice(slot);
    let tail = sha3::sha3_256(&input);
    let mut key = [0u8; KEY_LEN];
    key[..SLOT_PREFIX_BYTES].copy_from_slice(&contract_slot_prefix(id));
    key[SLOT_PREFIX_BYTES..].copy_from_slice(&tail[SLOT_PREFIX_BYTES..]);
    key
}

fn contract_slot_range(id: &[u8; 32]) -> (Key, Key) {
    let prefix = contract_slot_prefix(id);
    let mut low = [0u8; KEY_LEN];
    low[..SLOT_PREFIX_BYTES].copy_from_slice(&prefix);
    let mut high = [0xffu8; KEY_LEN];
    high[..SLOT_PREFIX_BYTES].copy_from_slice(&prefix);
    (low, high)
}

fn encode_slot_leaf(id: &[u8; 32], slot: &StorageKey, value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(72);
    out.extend_from_slice(id);
    out.extend_from_slice(slot);
    out.extend_from_slice(&value.to_be_bytes());
    out
}

fn decode_slot_leaf(bytes: &[u8]) -> Option<([u8; 32], StorageKey, u64)> {
    if bytes.len() != 72 {
        return None;
    }
    let mut id = [0u8; 32];
    id.copy_from_slice(&bytes[..32]);
    let mut slot = [0u8; 32];
    slot.copy_from_slice(&bytes[32..64]);
    let value = u64::from_be_bytes(bytes[64..72].try_into().ok()?);
    Some((id, slot, value))
}

pub fn vm_deploy_address() -> String {
    static VM_DEPLOY_ADDRESS: OnceLock<String> = OnceLock::new();
    cached_address(&VM_DEPLOY_ADDRESS, b"qtv/vm/deploy")
}

pub fn contract_address(deployer: &str, nonce: u64) -> Option<String> {
    let id = address_id(deployer)?;
    let mut input = Vec::with_capacity(16 + id.len() + 8);
    input.extend_from_slice(b"qtv/vm/contract/");
    input.extend_from_slice(&id);
    input.extend_from_slice(&nonce.to_le_bytes());
    qtv_idfmt::render_address(&sha3::sha3_256(&input)).ok()
}

fn contract_code_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(VM_CODE_TAG.len() + id.len());
    input.extend_from_slice(VM_CODE_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn contract_store_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(VM_STORE_TAG.len() + id.len());
    input.extend_from_slice(VM_STORE_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

fn contract_context_version_key(id: &[u8; 32]) -> Key {
    let mut input = Vec::with_capacity(VM_CONTEXT_VERSION_TAG.len() + id.len());
    input.extend_from_slice(VM_CONTEXT_VERSION_TAG);
    input.extend_from_slice(id);
    sha3::sha3_256(&input)
}

pub const CONTRACT_CONTEXT_BYTES: usize = 152;

pub const LEGACY_CONTRACT_CONTEXT_BYTES: usize = 120;

const CONTRACT_CONTEXT_VERSION: u64 = 2;

pub fn address_word(address: &str) -> Option<u64> {
    let id = address_id(address)?;
    Some(u64::from_be_bytes(id[..8].try_into().expect("eight bytes")))
}

type StorageKey = [u8; 32];

fn encode_storage(storage: &std::collections::BTreeMap<StorageKey, u64>) -> Vec<u8> {
    let mut encoder = qtv_codec::Encoder::new();
    (storage.len() as u64).encode(&mut encoder);
    for (key, value) in storage {
        encoder.put_bytes(key);
        value.encode(&mut encoder);
    }
    encoder.into_bytes()
}

const MAX_RPC_STORAGE_BYTES: usize = 512 * 1024;

fn decode_storage(bytes: &[u8]) -> std::collections::BTreeMap<StorageKey, u64> {
    let mut decoder = qtv_codec::Decoder::new(bytes);
    let mut storage = std::collections::BTreeMap::new();
    let count = u64::decode(&mut decoder).unwrap_or(0);
    for _ in 0..count {
        let key = match decoder.get_bytes() {
            Ok(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(bytes);
                key
            }
            _ => break,
        };
        match u64::decode(&mut decoder) {
            Ok(value) => {
                storage.insert(key, value);
            }
            _ => break,
        }
    }
    storage
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnactError {
    Unknown,
    NotApproved,
    Constitution(Violation),
    BadAddress,
    UnknownParameter,
    BadValue,
    BridgeNotFrozen,
    BridgeFreezeMismatch,
    NoCommittee,
    NotImplemented,
    Overflow,
    Expired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FreezeLift {
    Refund,
    Slash,
}

fn id_bytes_to_address(id: &[u8]) -> Option<String> {
    if id.len() != KEY_LEN {
        return None;
    }
    qtv_idfmt::render_address(id).ok()
}

fn id_from_slice(id: &[u8]) -> Option<[u8; 32]> {
    if id.len() != KEY_LEN {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(id);
    Some(out)
}

fn u64_from_le(bytes: &[u8]) -> Option<u64> {
    bytes.try_into().ok().map(u64::from_le_bytes)
}

fn action_is_enactable(action: &Action) -> bool {
    match action {
        Action::Activate { feature, .. } => !feature.is_empty(),
        Action::BridgeAnchorSet { .. } => false,
        _ => true,
    }
}

fn u128_from_le(bytes: &[u8]) -> Option<u128> {
    bytes.try_into().ok().map(u128::from_le_bytes)
}

impl Ledger {
    pub fn stake_bond(&self, id: &[u8; 32]) -> Option<Bond> {
        match self.trie.get(&stake_bond_key(id)) {
            Some(bytes) if !bytes.is_empty() => {
                Some(from_bytes(bytes).expect("state holds a canonical bond record"))
            }
            _ => None,
        }
    }

    pub fn set_stake_bond(&mut self, id: &[u8; 32], bond: &Bond) {
        self.write_leaf(stake_bond_key(id), to_bytes(bond));
    }

    pub fn clear_stake_bond(&mut self, id: &[u8; 32]) {
        self.write_leaf(stake_bond_key(id), Vec::new());
    }

    pub fn bonded_stake(&self, address: &str) -> u128 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return 0;
        }
        self.stake_bond(&id)
            .map(|bond| u128::from(bond.amount))
            .unwrap_or(0)
    }

    pub fn staked_weight(&self, address: &str) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return 0;
        }
        self.stake_bond(&id)
            .map(|bond| bond.amount / qtv_staking::NATIVE_UNIT as u64)
            .unwrap_or(0)
    }

    pub fn current_epoch(&self) -> u64 {
        self.execution_height
            .checked_div(self.heights_per_epoch)
            .unwrap_or(0)
    }

    pub fn governance_stake_in_epoch(&self, address: &str, epoch: u64) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return 0;
        }
        self.stake_bond(&id)
            .map(|bond| {
                bond.amount_in_epoch(epoch, self.heights_per_epoch)
                    / qtv_staking::NATIVE_UNIT as u64
            })
            .unwrap_or(0)
    }

    pub fn staked_weight_in_epoch(&self, address: &str, epoch: u64) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return 0;
        }
        self.stake_bond(&id)
            .map(|bond| {
                bond.weight_in_epoch(epoch, self.heights_per_epoch)
                    / qtv_staking::NATIVE_UNIT as u64
            })
            .unwrap_or(0)
    }

    pub fn seed_validator_bond(&mut self, address: &str, amount: u64) -> Option<(Key, Vec<u8>)> {
        self.seed_validator_bond_at(address, amount, 0)
    }

    pub fn seed_validator_bond_at(
        &mut self,
        address: &str,
        amount: u64,
        bonded_at_day: u64,
    ) -> Option<(Key, Vec<u8>)> {
        let id = address_id(address)?;
        let bond = Bond {
            amount,
            bonded_at_day,
            exit_requested_at: None,
            active_amount: amount,
            raised_at_height: 0,
        };
        let existing = self.stake_bond(&id).map(|b| b.amount).unwrap_or(0);
        self.set_stake_bond(&id, &bond);
        if amount >= existing {
            self.credit_staked(amount - existing);
        } else {
            self.debit_staked(existing - amount);
        }
        if self.execution_height == 0 {
            let seeded = self.total_staked();
            self.set_total_staked_active(seeded);
        }
        Some((stake_bond_key(&id), to_bytes(&bond)))
    }

    pub fn stake_pool(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(STAKE_POOL_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical pool balance"))
            .unwrap_or(0)
    }

    pub fn set_stake_pool(&mut self, amount: u64) {
        self.write_leaf(stake_singleton_key(STAKE_POOL_TAG), to_bytes(&amount));
    }

    pub fn seed_stake_pool(&mut self, amount: u64) -> (Key, Vec<u8>) {
        self.set_stake_pool(amount);
        (stake_singleton_key(STAKE_POOL_TAG), to_bytes(&amount))
    }

    pub fn stake_treasury(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(STAKE_TREASURY_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical treasury balance"))
            .unwrap_or(0)
    }

    pub fn set_stake_treasury(&mut self, amount: u64) {
        self.write_leaf(stake_singleton_key(STAKE_TREASURY_TAG), to_bytes(&amount));
    }

    pub fn total_staked(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(STAKE_TOTAL_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical staked total"))
            .unwrap_or(0)
    }

    fn set_total_staked(&mut self, amount: u64) {
        self.write_leaf(stake_singleton_key(STAKE_TOTAL_TAG), to_bytes(&amount));
    }

    fn total_staked_active(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(STAKE_TOTAL_ACTIVE_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical staked total"))
            .unwrap_or(0)
    }

    fn set_total_staked_active(&mut self, amount: u64) {
        self.write_leaf(
            stake_singleton_key(STAKE_TOTAL_ACTIVE_TAG),
            to_bytes(&amount),
        );
    }

    fn total_staked_raised_at(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(STAKE_TOTAL_RAISED_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical raise height"))
            .unwrap_or(0)
    }

    fn set_total_staked_raised_at(&mut self, height: u64) {
        self.write_leaf(
            stake_singleton_key(STAKE_TOTAL_RAISED_TAG),
            to_bytes(&height),
        );
    }

    pub fn matured_total_staked(&self) -> u64 {
        let total = self.total_staked();
        if self.heights_per_epoch == 0 {
            return total;
        }
        let raised_epoch = self
            .total_staked_raised_at()
            .checked_div(self.heights_per_epoch)
            .unwrap_or(0);
        if raised_epoch < self.current_epoch() {
            total
        } else {
            self.total_staked_active().min(total)
        }
    }

    fn credit_staked(&mut self, amount: u64) {
        if amount == 0 {
            return;
        }
        let active = self.matured_total_staked();
        let next = self.total_staked().saturating_add(amount);
        self.set_total_staked_active(active);
        self.set_total_staked_raised_at(self.execution_height);
        self.set_total_staked(next);
    }

    fn debit_staked(&mut self, amount: u64) {
        if amount == 0 {
            return;
        }
        let next = self.total_staked().saturating_sub(amount);
        let active = self.total_staked_active().min(next);
        self.set_total_staked_active(active);
        self.set_total_staked(next);
    }

    pub fn total_supply(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(SUPPLY_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical supply"))
            .unwrap_or(0)
    }

    fn set_total_supply(&mut self, amount: u64) {
        self.write_leaf(stake_singleton_key(SUPPLY_TAG), to_bytes(&amount));
    }

    pub fn credit_supply(&mut self, amount: u64) {
        if amount == 0 {
            return;
        }
        let next = self.total_supply().saturating_add(amount);
        self.set_total_supply(next);
    }

    pub fn debit_supply(&mut self, amount: u64) {
        if amount == 0 {
            return;
        }
        let next = self.total_supply().saturating_sub(amount);
        self.set_total_supply(next);
    }

    pub fn seed_supply(&mut self, amount: u64) -> (Key, Vec<u8>) {
        self.set_total_supply(amount);
        (stake_singleton_key(SUPPLY_TAG), to_bytes(&amount))
    }

    pub fn set_round_proposer(&mut self, address: &str) {
        self.round_proposer = if address.is_empty() {
            None
        } else {
            Some(address.to_string())
        };
    }

    pub fn round_proposer(&self) -> Option<&str> {
        self.round_proposer.as_deref()
    }

    pub fn set_heights_per_epoch(&mut self, heights: u64) {
        self.heights_per_epoch = heights;
    }

    pub fn heights_per_epoch(&self) -> u64 {
        self.heights_per_epoch
    }

    pub fn set_execution_height(&mut self, height: u64) {
        self.execution_height = height;
    }

    pub fn set_current_tx(&mut self, id: &str) {
        self.current_tx.clear();
        self.current_tx.push_str(id);
    }

    pub fn execution_height(&self) -> u64 {
        self.execution_height
    }

    pub fn set_execution_time(&mut self, now_seconds: u64) {
        self.execution_time = now_seconds;
    }

    pub fn execution_time(&self) -> u64 {
        if self.execution_time > 0 {
            self.execution_time
        } else {
            self.chain_genesis_time()
        }
    }

    fn credit_account(&mut self, address: &str, amount: u64) {
        if amount == 0 {
            return;
        }
        let mut account = self.account(address);
        account.balance = account.balance.saturating_add(amount);
        self.set_account(address, &account);
    }

    fn apply_balance_delta(&mut self, address: &str, delta: i128) {
        if delta == 0 {
            return;
        }
        let mut account = self.account(address);
        let updated = i128::from(account.balance) + delta;
        assert!(updated >= 0, "balance delta underflows the account");
        account.balance = u64::try_from(updated).expect("balance delta overflows a u64 balance");
        self.set_account(address, &account);
    }

    pub fn apply_fee_split(&mut self, split: FeeSplit) {
        let grants = grants_address();
        match self.round_proposer.clone() {
            Some(proposer) => self.credit_account(&proposer, split.proposer),
            None => self.credit_account(&grants, split.proposer),
        }
        self.credit_account(&grants, split.grants);
        self.debit_supply(split.burn);
    }

    pub fn collect_fee(&mut self, fee: u64) {
        if fee == 0 {
            return;
        }
        self.apply_fee_split(FeeSplit::of(fee));
    }

    pub fn seed_grants_account(&mut self) -> Vec<(Key, Vec<u8>)> {
        let address = grants_address();
        let account = self.account(&address);
        self.set_account(&address, &account);
        vec![(state_key(&address), to_bytes(&account))]
    }

    pub fn take_dirty_entries(&mut self) -> Vec<(Key, Option<Vec<u8>>)> {
        self.trie
            .take_persist_dirty()
            .into_iter()
            .map(|key| {
                let value = self.trie.get(&key).map(|v| v.to_vec());
                (key, value)
            })
            .collect()
    }

    pub fn clear_dirty(&mut self) {
        self.trie.clear_persist_dirty();
    }

    pub fn is_stake_banned(&self, id: &[u8; 32]) -> bool {
        matches!(self.trie.get(&stake_banned_key(id)), Some(bytes) if !bytes.is_empty())
    }

    pub fn set_stake_banned(&mut self, id: &[u8; 32]) {
        self.write_leaf(stake_banned_key(id), vec![1]);
    }

    pub fn is_validator_banned(&self, address: &str) -> bool {
        match address_id(address) {
            Some(id) => self.is_stake_banned(&id),
            None => false,
        }
    }

    pub fn validator_attest_key(&self, address: &str) -> Option<Vec<u8>> {
        let id = address_id(address)?;
        self.trie
            .get(&stake_attest_key(&id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| bytes.to_vec())
    }

    pub fn set_validator_attest_key(&mut self, address: &str, attest_pk: &[u8]) {
        if attest_key_degenerate(attest_pk) {
            return;
        }
        if let Some(id) = address_id(address) {
            self.write_leaf(stake_attest_key(&id), attest_pk.to_vec());
        }
    }

    pub fn seed_validator_attest_key(
        &mut self,
        address: &str,
        attest_pk: &[u8],
    ) -> Option<(Key, Vec<u8>)> {
        if attest_key_degenerate(attest_pk) {
            return None;
        }
        let id = address_id(address)?;
        let key = stake_attest_key(&id);
        self.write_leaf(key, attest_pk.to_vec());
        Some((key, attest_pk.to_vec()))
    }

    pub fn slash_validator(&mut self, address: &str) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        if self.is_stake_banned(&id) {
            return false;
        }
        self.set_stake_banned(&id);
        if let Some(bond) = self.stake_bond(&id) {
            self.debit_supply(bond.amount);
            self.debit_staked(bond.amount);
            self.clear_stake_bond(&id);
            self.record_slash_event(address, bond.amount);
            self.record_side_event(SideEvent::Slash {
                validator: address.to_string(),
                amount: bond.amount,
                disposition: SLASH_DISPOSITION_BURN,
            });
        }
        let forfeited = self.stake_rewards_outstanding(&id);
        if forfeited > 0 {
            self.debit_supply(forfeited);
        }
        self.clear_stake_rewards(&id);
        true
    }

    fn is_gov_blacklisted(&self, id: &[u8; 32]) -> bool {
        matches!(self.trie.get(&gov_blacklist_key(id)), Some(bytes) if !bytes.is_empty())
    }

    fn set_gov_blacklisted(&mut self, id: &[u8; 32]) {
        self.write_leaf(gov_blacklist_key(id), vec![1]);
        self.record_stopped(id);
    }

    pub fn is_blacklisted(&self, address: &str) -> bool {
        match address_id(address) {
            Some(id) => self.is_gov_blacklisted(&id),
            None => false,
        }
    }

    fn is_frozen_id(&self, id: &[u8; 32]) -> bool {
        matches!(self.trie.get(&gov_freeze_key(id)), Some(bytes) if !bytes.is_empty())
    }

    fn asset_issuer_is_stopped(&self, asset_id: &[u8; 16]) -> bool {
        matches!(self.trie.get(&gov_stopped_asset_key(asset_id)), Some(bytes) if !bytes.is_empty())
    }

    fn record_stopped(&mut self, id: &[u8; 32]) {
        self.write_leaf(gov_stopped_asset_key(&asset_id_of(id)), vec![1]);
    }

    fn forget_stopped(&mut self, id: &[u8; 32]) {
        self.write_leaf(gov_stopped_asset_key(&asset_id_of(id)), Vec::new());
    }

    fn set_frozen(&mut self, id: &[u8; 32]) {
        self.write_leaf(gov_freeze_key(id), vec![1]);
        self.record_stopped(id);
    }

    fn clear_frozen(&mut self, id: &[u8; 32]) {
        self.write_leaf(gov_freeze_key(id), Vec::new());
        if !self.is_gov_blacklisted(id) {
            self.forget_stopped(id);
        }
    }

    pub fn is_frozen(&self, address: &str) -> bool {
        match address_id(address) {
            Some(id) => self.is_frozen_id(&id),
            None => false,
        }
    }

    pub fn guardian_set(&self) -> qtv_governance::GuardianSet {
        self.trie
            .get(&stake_singleton_key(GOV_GUARDIAN_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical guardian set"))
            .unwrap_or_default()
    }

    pub fn set_guardian_set(&mut self, caucus: &qtv_governance::GuardianSet) {
        self.write_leaf(stake_singleton_key(GOV_GUARDIAN_TAG), to_bytes(caucus));
    }

    pub fn seed_guardian_set(&mut self, caucus: &qtv_governance::GuardianSet) -> (Key, Vec<u8>) {
        self.set_guardian_set(caucus);
        (stake_singleton_key(GOV_GUARDIAN_TAG), to_bytes(caucus))
    }

    pub fn guardian_freeze_epoch(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(GOV_GUARDIAN_EPOCH_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical guardian freeze epoch"))
            .unwrap_or(0)
    }

    fn set_guardian_freeze_epoch(&mut self, epoch: u64) {
        self.write_leaf(
            stake_singleton_key(GOV_GUARDIAN_EPOCH_TAG),
            to_bytes(&epoch),
        );
    }

    pub fn guardian_freeze(
        &mut self,
        bound: u64,
        targets: &[[u8; 32]],
        approvers: &[[u8; 32]],
        now: u64,
    ) -> bool {
        if targets.is_empty() || !self.guardian_set().authorizes(approvers) {
            return false;
        }
        if bound != self.guardian_freeze_epoch() {
            return false;
        }
        if targets
            .iter()
            .any(|target| self.is_protected_account(target))
        {
            return false;
        }
        let held = self.guardian_freeze_entries();
        if targets
            .iter()
            .any(|target| self.is_frozen_id(target) && !held.iter().any(|(id, _)| id == target))
        {
            return false;
        }
        let until = now.saturating_add(GUARDIAN_FREEZE_WINDOW_SECONDS);
        let mut entries = self.guardian_freeze_entries();
        for target in targets {
            self.set_frozen(target);
            if let Some(addr) = id_bytes_to_address(target) {
                self.record_side_event(SideEvent::GuardianFreeze {
                    target: addr,
                    bound,
                });
            }
            match entries.iter().position(|(id, _)| id == target) {
                Some(i) => entries[i].1 = until,
                None => entries.push((*target, until)),
            }
        }
        self.write_guardian_freeze_entries(&entries);
        self.set_guardian_freeze_epoch(bound.saturating_add(1));
        true
    }

    pub fn guardian_expire(&mut self, now: u64) {
        let entries = self.guardian_freeze_entries();
        if entries.is_empty() {
            return;
        }
        let mut survivors = Vec::with_capacity(entries.len());
        for (id, until) in entries {
            if now >= until {
                self.clear_frozen(&id);
            } else {
                survivors.push((id, until));
            }
        }
        self.write_guardian_freeze_entries(&survivors);
    }

    fn guardian_freeze_forget(&mut self, targets: &[[u8; 32]]) {
        let mut entries = self.guardian_freeze_entries();
        entries.retain(|(id, _)| !targets.contains(id));
        self.write_guardian_freeze_entries(&entries);
    }

    fn guardian_freeze_entries(&self) -> Vec<([u8; 32], u64)> {
        match self
            .trie
            .get(&stake_singleton_key(GOV_GUARDIAN_FREEZE_TARGETS_TAG))
        {
            Some(packed) if packed.len() >= 40 => packed
                .chunks_exact(40)
                .map(|chunk| {
                    let mut id = [0u8; 32];
                    id.copy_from_slice(&chunk[..32]);
                    let mut u = [0u8; 8];
                    u.copy_from_slice(&chunk[32..40]);
                    (id, u64::from_le_bytes(u))
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    fn write_guardian_freeze_entries(&mut self, entries: &[([u8; 32], u64)]) {
        let mut packed = Vec::with_capacity(entries.len() * 40);
        for (id, until) in entries {
            packed.extend_from_slice(id);
            packed.extend_from_slice(&until.to_le_bytes());
        }
        self.write_leaf(stake_singleton_key(GOV_GUARDIAN_FREEZE_TARGETS_TAG), packed);
    }

    pub fn bridge_freeze(&self) -> Option<BridgeFreeze> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_FREEZE_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical bridge freeze"))
    }

    fn set_bridge_freeze(&mut self, record: &BridgeFreeze) {
        self.write_leaf(stake_singleton_key(BRIDGE_FREEZE_TAG), to_bytes(record));
    }

    fn clear_bridge_freeze(&mut self) {
        self.write_leaf(stake_singleton_key(BRIDGE_FREEZE_TAG), Vec::new());
    }

    pub fn bridge_is_frozen(&self) -> bool {
        self.bridge_freeze().is_some()
    }

    pub fn bridge_last_lift(&self) -> Option<u64> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_LAST_LIFT_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical bridge last lift"))
    }

    fn set_bridge_last_lift(&mut self, now: u64) {
        self.write_leaf(stake_singleton_key(BRIDGE_LAST_LIFT_TAG), to_bytes(&now));
    }

    fn bridge_freezer_resting(&self, id: &[u8; 32], now: u64) -> bool {
        let Some(last) = self.bridge_last_lift() else {
            return false;
        };
        self.trie
            .get(&stake_singleton_key(BRIDGE_LAST_FREEZER_TAG))
            .is_some_and(|who| who[..] == id[..])
            && now < last.saturating_add(qtv_governance::BRIDGE_FREEZE_DURATION)
    }

    pub fn bridge_pool_vault(&self) -> Option<[u8; 32]> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_VAULT_TAG))
            .filter(|bytes| bytes.len() == KEY_LEN)
            .map(|bytes| {
                let mut vault = [0u8; 32];
                vault.copy_from_slice(bytes);
                vault
            })
    }

    fn set_bridge_pool_vault(&mut self, vault: &[u8; 32]) {
        self.write_leaf(stake_singleton_key(BRIDGE_VAULT_TAG), vault.to_vec());
    }

    pub fn seed_bridge_pool_vault(&mut self, vault: &[u8; 32]) -> (Key, Vec<u8>) {
        self.set_bridge_pool_vault(vault);
        (stake_singleton_key(BRIDGE_VAULT_TAG), vault.to_vec())
    }

    pub fn seed_bridge_vault_custody(
        &mut self,
        vault: &[u8; 32],
        asset_id: &[u8; 16],
        amount: u128,
    ) -> (Key, Vec<u8>) {
        self.set_bridge_vault_custody(vault, asset_id, amount);
        (bridge_vault_custody_key(vault, asset_id), to_bytes(&amount))
    }

    pub fn bridge_gateway(&self) -> Option<[u8; 32]> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_GATEWAY_TAG))
            .filter(|bytes| bytes.len() == KEY_LEN)
            .map(|bytes| {
                let mut gateway = [0u8; 32];
                gateway.copy_from_slice(bytes);
                gateway
            })
    }

    fn set_bridge_gateway(&mut self, gateway: &[u8; 32]) {
        self.write_leaf(stake_singleton_key(BRIDGE_GATEWAY_TAG), gateway.to_vec());
    }

    pub fn seed_bridge_gateway(&mut self, gateway: &[u8; 32]) -> (Key, Vec<u8>) {
        self.set_bridge_gateway(gateway);
        (stake_singleton_key(BRIDGE_GATEWAY_TAG), gateway.to_vec())
    }

    pub fn is_bridge_gateway(&self, address: &str) -> bool {
        match (self.bridge_gateway(), address_id(address)) {
            (Some(gateway), Some(id)) => gateway == id,
            _ => false,
        }
    }

    pub fn bridge_exits_enabled(&self) -> bool {
        matches!(
            self.trie.get(&stake_singleton_key(BRIDGE_EXITS_TAG)),
            Some(bytes) if bytes.first() == Some(&1)
        )
    }

    pub fn bridge_exit_max_amount(&self) -> u128 {
        self.trie
            .get(&stake_singleton_key(BRIDGE_EXIT_MAX_TAG))
            .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
            .map(u128::from_be_bytes)
            .unwrap_or(0)
    }

    pub fn seed_bridge_exit_max_amount(&mut self, amount: u128) -> (Key, Vec<u8>) {
        let key = stake_singleton_key(BRIDGE_EXIT_MAX_TAG);
        let value = amount.to_be_bytes().to_vec();
        self.write_leaf(key, value.clone());
        (key, value)
    }

    fn set_bridge_exits_enabled(&mut self, enabled: bool) {
        self.write_leaf(stake_singleton_key(BRIDGE_EXITS_TAG), vec![enabled as u8]);
    }

    pub fn seed_bridge_exits_enabled(&mut self, enabled: bool) -> (Key, Vec<u8>) {
        let bytes = vec![enabled as u8];
        self.write_leaf(stake_singleton_key(BRIDGE_EXITS_TAG), bytes.clone());
        (stake_singleton_key(BRIDGE_EXITS_TAG), bytes)
    }

    pub fn bridge_federated_enabled(&self) -> bool {
        match self.trie.get(&stake_singleton_key(BRIDGE_FEDERATED_TAG)) {
            Some(bytes) => bytes.first() == Some(&1),
            None => FEDERATED_CORRIDOR_ENABLED,
        }
    }

    pub fn seed_bridge_federated_enabled(&mut self, enabled: bool) -> (Key, Vec<u8>) {
        let bytes = vec![enabled as u8];
        self.write_leaf(stake_singleton_key(BRIDGE_FEDERATED_TAG), bytes.clone());
        (stake_singleton_key(BRIDGE_FEDERATED_TAG), bytes)
    }

    pub fn bridge_freeze_with_fee(&mut self, caller: &str, fee: u64, now: u64) -> bool {
        let id = match address_id(caller) {
            Some(id) => id,
            None => return false,
        };
        if self.is_gov_blacklisted(&id) {
            return false;
        }
        if self.bridge_freeze().is_some() {
            return false;
        }
        if let Some(last) = self.bridge_last_lift() {
            if now < last.saturating_add(qtv_governance::BRIDGE_FREEZE_COOLDOWN) {
                return false;
            }
        }
        if self.bridge_freezer_resting(&id, now) {
            return false;
        }
        let bond = qtv_governance::BRIDGE_FREEZE_BOND;
        let debit = match fee.checked_add(bond) {
            Some(debit) => debit,
            None => return false,
        };
        let mut account = self.account(caller);
        if account.balance < debit {
            return false;
        }
        account.balance -= debit;
        account.nonce += 1;
        self.set_account(caller, &account);
        self.collect_fee(fee);
        let pot_address = bridge_bond_address();
        let mut pot = self.account(&pot_address);
        pot.balance = pot.balance.saturating_add(bond);
        self.set_account(&pot_address, &pot);
        let until = now.saturating_add(qtv_governance::BRIDGE_FREEZE_DURATION);
        self.set_bridge_freeze(&BridgeFreeze {
            who: id,
            bond,
            until,
        });
        true
    }

    pub fn bridge_unfreeze_with_fee(&mut self, caller: &str, fee: u64, now: u64) -> bool {
        let id = match address_id(caller) {
            Some(id) => id,
            None => return false,
        };
        let record = match self.bridge_freeze() {
            Some(record) => record,
            None => return false,
        };
        if record.who != id {
            return false;
        }
        let mut account = self.account(caller);
        if account.balance < fee {
            return false;
        }
        account.balance -= fee;
        account.nonce += 1;
        self.set_account(caller, &account);
        self.collect_fee(fee);
        let started = record
            .until
            .saturating_sub(qtv_governance::BRIDGE_FREEZE_DURATION);
        let outcome = if now <= started.saturating_add(qtv_governance::BRIDGE_FREEZE_REFUND_GRACE) {
            FreezeLift::Refund
        } else {
            FreezeLift::Slash
        };
        self.lift_bridge_freeze(now, outcome);
        true
    }

    pub fn guardian_bridge_unfreeze(&mut self, approvers: &[[u8; 32]], now: u64) -> bool {
        if self.bridge_freeze().is_none() {
            return false;
        }
        if !self.guardian_set().authorizes(approvers) {
            return false;
        }
        self.lift_bridge_freeze(now, FreezeLift::Slash);
        true
    }

    pub fn gov_unfreeze_bridge(&mut self, now: u64) -> Result<(), EnactError> {
        if self.bridge_freeze().is_none() {
            return Err(EnactError::BridgeNotFrozen);
        }
        self.lift_bridge_freeze(now, FreezeLift::Slash);
        Ok(())
    }

    pub fn bridge_expire(&mut self, now: u64) {
        if let Some(record) = self.bridge_freeze() {
            if now >= record.until && !self.bridge_migration_pending(now) {
                self.lift_bridge_freeze(now, FreezeLift::Slash);
            }
        }
    }

    fn bridge_migration_pending(&self, now: u64) -> bool {
        let next = self.gov_next_id();
        (1..next).any(|id| {
            self.gov_referendum(id).is_some_and(|r| {
                !r.killed
                    && r.status != Status::Rejected
                    && !r.enactment_expired(now)
                    && matches!(
                        self.gov_action(id),
                        Some(qtv_governance::Action::BridgeMigration { .. })
                    )
            })
        })
    }

    fn lift_bridge_freeze(&mut self, now: u64, outcome: FreezeLift) {
        let record = match self.bridge_freeze() {
            Some(record) => record,
            None => return,
        };
        let pot_address = bridge_bond_address();
        let mut pot = self.account(&pot_address);
        pot.balance = pot.balance.saturating_sub(record.bond);
        self.set_account(&pot_address, &pot);
        match outcome {
            FreezeLift::Refund => {
                if let Some(depositor) = id_bytes_to_address(&record.who) {
                    let mut account = self.account(&depositor);
                    account.balance = account.balance.saturating_add(record.bond);
                    self.set_account(&depositor, &account);
                }
            }
            FreezeLift::Slash => {
                self.set_stake_treasury(self.stake_treasury().saturating_add(record.bond));
            }
        }
        self.clear_bridge_freeze();
        self.set_bridge_last_lift(now);
        self.write_leaf(
            stake_singleton_key(BRIDGE_LAST_FREEZER_TAG),
            record.who.to_vec(),
        );
    }

    pub fn bridged_asset(&self, asset_id: &[u8; 16]) -> Option<QAsset> {
        self.trie
            .get(&bridge_asset_key(asset_id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical bridged asset"))
    }

    fn set_bridged_asset(&mut self, asset_id: &[u8; 16], asset: &QAsset) {
        self.write_leaf(bridge_asset_key(asset_id), to_bytes(asset));
    }

    fn bridge_asset_ids(&self) -> Vec<[u8; 16]> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_ASSET_LIST_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| {
                bytes
                    .chunks_exact(16)
                    .map(|chunk| <[u8; 16]>::try_from(chunk).expect("a chunk is sixteen bytes"))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn record_bridge_asset_id(&mut self, asset_id: &[u8; 16]) {
        let mut ids = self.bridge_asset_ids();
        if ids.contains(asset_id) {
            return;
        }
        ids.push(*asset_id);
        let mut bytes = Vec::with_capacity(ids.len() * 16);
        for id in &ids {
            bytes.extend_from_slice(id);
        }
        self.write_leaf(stake_singleton_key(BRIDGE_ASSET_LIST_TAG), bytes);
    }

    pub fn register_bridged_asset(
        &mut self,
        asset_id: &[u8; 16],
        cap: u128,
        epoch_cap: u128,
        requires_stark: bool,
    ) -> (Key, Vec<u8>) {
        let supply = self.bridged_asset(asset_id).map(|a| a.supply).unwrap_or(0);
        let asset = QAsset {
            supply,
            cap,
            epoch_cap,
            requires_stark,
        };
        self.set_bridged_asset(asset_id, &asset);
        self.record_bridge_asset_id(asset_id);
        (bridge_asset_key(asset_id), to_bytes(&asset))
    }

    pub fn bridged_supply(&self, asset_id: &[u8; 16]) -> u128 {
        self.bridged_asset(asset_id).map(|a| a.supply).unwrap_or(0)
    }

    pub fn bridged_balance(&self, asset_id: &[u8; 16], holder: &[u8; 32]) -> u128 {
        self.trie
            .get(&bridge_balance_key(asset_id, holder))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical bridged balance"))
            .unwrap_or(0)
    }

    fn set_bridged_balance(&mut self, asset_id: &[u8; 16], holder: &[u8; 32], amount: u128) {
        self.write_leaf(bridge_balance_key(asset_id, holder), to_bytes(&amount));
    }

    pub fn asset_balance(&self, asset_id: &[u8; 16], holder: &[u8; 32]) -> u128 {
        self.trie
            .get(&asset_balance_key(asset_id, holder))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical asset balance"))
            .unwrap_or(0)
    }

    fn set_asset_balance(&mut self, asset_id: &[u8; 16], holder: &[u8; 32], amount: u128) {
        self.write_leaf(asset_balance_key(asset_id, holder), to_bytes(&amount));
    }

    pub fn asset_supply(&self, asset_id: &[u8; 16]) -> u128 {
        self.trie
            .get(&asset_supply_key(asset_id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical asset supply"))
            .unwrap_or(0)
    }

    fn set_asset_supply(&mut self, asset_id: &[u8; 16], supply: u128) {
        self.write_leaf(asset_supply_key(asset_id), to_bytes(&supply));
    }

    pub fn asset_balance_by_issuer(&self, issuer: &[u8; 32], holder: &[u8; 32]) -> u128 {
        self.asset_balance(&asset_id_of(issuer), holder)
    }

    pub fn asset_supply_by_issuer(&self, issuer: &[u8; 32]) -> u128 {
        self.asset_supply(&asset_id_of(issuer))
    }

    fn credit_asset(&mut self, asset_id: &[u8; 16], holder: &[u8; 32], amount: u128) -> bool {
        let updated = match self.asset_balance(asset_id, holder).checked_add(amount) {
            Some(sum) => sum,
            None => return false,
        };
        self.set_asset_balance(asset_id, holder, updated);
        true
    }

    fn debit_asset(&mut self, asset_id: &[u8; 16], holder: &[u8; 32], amount: u128) -> bool {
        let current = self.asset_balance(asset_id, holder);
        let updated = match current.checked_sub(amount) {
            Some(rest) => rest,
            None => return false,
        };
        self.set_asset_balance(asset_id, holder, updated);
        true
    }

    pub fn issue_asset(
        &mut self,
        issuer: &[u8; 32],
        holder: &[u8; 32],
        amount: u128,
    ) -> Option<[u8; 16]> {
        let asset_id = asset_id_of(issuer);
        if self.asset_supply(&asset_id) != 0 {
            return None;
        }
        if amount == 0 {
            return None;
        }
        self.set_asset_supply(&asset_id, amount);
        self.set_asset_balance(&asset_id, holder, amount);
        Some(asset_id)
    }

    pub fn mint_asset(&mut self, issuer: &[u8; 32], holder: &[u8; 32], amount: u128) -> bool {
        if amount == 0 {
            return false;
        }
        let asset_id = asset_id_of(issuer);
        let supply = match self.asset_supply(&asset_id).checked_add(amount) {
            Some(supply) => supply,
            None => return false,
        };
        if !self.credit_asset(&asset_id, holder, amount) {
            return false;
        }
        self.set_asset_supply(&asset_id, supply);
        true
    }

    #[cfg(test)]
    pub(crate) fn seed_outstanding_burn(
        &mut self,
        burn_ref: &[u8; 32],
        asset_id: &[u8; 16],
        amount: u128,
        beneficiary: &[u8; 32],
        destination: &[u8; 32],
    ) {
        self.record_outstanding_burn(burn_ref, asset_id, amount, beneficiary, destination);
    }

    pub fn bridge_reserve_state(&self, asset_id: &[u8; 16]) -> Option<(u128, u128)> {
        let vault = self.bridge_pool_vault()?;
        Some((
            self.bridge_vault_custody(&vault, asset_id),
            self.bridged_supply(asset_id),
        ))
    }

    pub fn bridge_reserves_conserved(&self, asset_id: &[u8; 16]) -> bool {
        match self.bridge_reserve_state(asset_id) {
            Some((custody, supply)) => custody >= supply,
            None => self.bridged_supply(asset_id) == 0,
        }
    }

    pub fn bridge_vault_custody(&self, vault: &[u8; 32], asset_id: &[u8; 16]) -> u128 {
        self.trie
            .get(&bridge_vault_custody_key(vault, asset_id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical vault custody"))
            .unwrap_or(0)
    }

    fn set_bridge_vault_custody(&mut self, vault: &[u8; 32], asset_id: &[u8; 16], amount: u128) {
        self.write_leaf(bridge_vault_custody_key(vault, asset_id), to_bytes(&amount));
    }

    fn credit_vault_custody(&mut self, asset_id: &[u8; 16], amount: u128) -> bool {
        if let Some(vault) = self.bridge_pool_vault() {
            let held = match self
                .bridge_vault_custody(&vault, asset_id)
                .checked_add(amount)
            {
                Some(held) => held,
                None => return false,
            };
            self.set_bridge_vault_custody(&vault, asset_id, held);
        }
        true
    }

    pub fn bridge_operator_set(&self) -> Option<crate::bridge::OperatorSet> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_OPERATORS_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical operator set"))
    }

    pub fn seed_bridge_operator_set(
        &mut self,
        set: &crate::bridge::OperatorSet,
    ) -> Option<(Key, Vec<u8>)> {
        if set.threshold < 2 {
            return None;
        }
        let key = stake_singleton_key(BRIDGE_OPERATORS_TAG);
        let bytes = to_bytes(set);
        self.write_leaf(key, bytes.clone());
        Some((key, bytes))
    }

    pub fn bridge_dest_chain(&self) -> Option<u32> {
        self.trie
            .get(&stake_singleton_key(BRIDGE_DESTCHAIN_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical bridge dest chain"))
    }

    pub fn seed_bridge_dest_chain(&mut self, dest_chain: u32) -> (Key, Vec<u8>) {
        let key = stake_singleton_key(BRIDGE_DESTCHAIN_TAG);
        let bytes = to_bytes(&dest_chain);
        self.write_leaf(key, bytes.clone());
        (key, bytes)
    }

    pub fn chain_genesis_time(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(CHAIN_GENESIS_TIME_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical genesis time"))
            .unwrap_or(0)
    }

    pub fn chain_genesis_hash(&self) -> [u8; 32] {
        self.trie
            .get(&stake_singleton_key(CHAIN_GENESIS_HASH_TAG))
            .filter(|bytes| bytes.len() == 32)
            .map(|bytes| {
                let mut hash = [0u8; 32];
                hash.copy_from_slice(bytes);
                hash
            })
            .unwrap_or([0u8; 32])
    }

    pub fn set_roster_commitment(&mut self, epoch: u64, commitment: &[u8; 32]) {
        self.write_leaf(
            qtv_block::light::roster_commitment_key(epoch),
            commitment.to_vec(),
        );
    }

    pub fn roster_commitment(&self, epoch: u64) -> Option<[u8; 32]> {
        self.trie
            .get(&qtv_block::light::roster_commitment_key(epoch))
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    }

    pub fn prove(&self, key: &Key) -> qtv_state::Proof {
        self.trie.prove(key)
    }

    pub fn seed_chain_genesis_hash(&mut self, hash: &[u8; 32]) -> (Key, Vec<u8>) {
        let key = stake_singleton_key(CHAIN_GENESIS_HASH_TAG);
        let bytes = hash.to_vec();
        self.write_leaf(key, bytes.clone());
        (key, bytes)
    }

    pub fn seed_chain_genesis_time(&mut self, genesis_time: u64) -> (Key, Vec<u8>) {
        let key = stake_singleton_key(CHAIN_GENESIS_TIME_TAG);
        let bytes = to_bytes(&genesis_time);
        self.write_leaf(key, bytes.clone());
        (key, bytes)
    }

    pub fn bridge_era(&self) -> [u8; 32] {
        self.trie
            .get(&stake_singleton_key(BRIDGE_ERA_TAG))
            .filter(|bytes| bytes.len() == 32)
            .map(|bytes| {
                let mut era = [0u8; 32];
                era.copy_from_slice(bytes);
                era
            })
            .unwrap_or([0u8; 32])
    }

    pub fn seed_bridge_era(&mut self, era: &[u8; 32]) -> (Key, Vec<u8>) {
        let key = stake_singleton_key(BRIDGE_ERA_TAG);
        let bytes = era.to_vec();
        self.write_leaf(key, bytes.clone());
        (key, bytes)
    }

    pub fn bridge_epoch(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(BRIDGE_EPOCH_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical bridge epoch"))
            .unwrap_or(0)
    }

    pub fn set_bridge_epoch(&mut self, epoch: u64) {
        self.write_leaf(stake_singleton_key(BRIDGE_EPOCH_TAG), to_bytes(&epoch));
    }

    pub fn bridge_reference_seen(&self, source_chain: u32, source_ref: &[u8; 32]) -> bool {
        matches!(self.trie.get(&bridge_seen_key(source_chain, source_ref)), Some(bytes) if !bytes.is_empty())
    }

    fn mark_bridge_reference(&mut self, source_chain: u32, source_ref: &[u8; 32]) {
        self.write_leaf(bridge_seen_key(source_chain, source_ref), vec![1]);
    }

    pub fn gov_minted_in_period(&self, period: u64) -> u128 {
        self.trie
            .get(&gov_mint_period_key(period))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical gov mint total"))
            .unwrap_or(0)
    }

    fn set_gov_minted_in_period(&mut self, period: u64, amount: u128) {
        self.write_leaf(gov_mint_period_key(period), to_bytes(&amount));
    }

    pub fn bridge_epoch_minted(&self, asset_id: &[u8; 16], epoch: u64) -> u128 {
        self.trie
            .get(&bridge_epochmint_key(asset_id, epoch))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical epoch mint total"))
            .unwrap_or(0)
    }

    fn set_bridge_epoch_minted(&mut self, asset_id: &[u8; 16], epoch: u64, amount: u128) {
        self.write_leaf(bridge_epochmint_key(asset_id, epoch), to_bytes(&amount));
    }

    pub fn asset_is_trustlessly_anchored(&self, asset_id: &[u8; 16]) -> bool {
        let _ = asset_id;
        false
    }

    pub fn bridge_mint_would_apply(&self, fact: &crate::bridge::Fact) -> bool {
        if fact.amount == 0 || self.execution_height() > fact.expiry_height {
            return false;
        }
        let Some(vault) = self.bridge_pool_vault() else {
            return false;
        };
        let Some(asset) = self.bridged_asset(&fact.asset_id) else {
            return false;
        };
        if self.bridge_reference_seen(fact.source_chain, &fact.source_ref) {
            return false;
        }
        let supply_ok = asset
            .supply
            .checked_add(fact.amount)
            .is_some_and(|supply| supply <= asset.cap);
        let epoch_ok = self
            .bridge_epoch_minted(&fact.asset_id, self.bridge_epoch())
            .checked_add(fact.amount)
            .is_some_and(|minted| minted <= asset.epoch_cap);
        supply_ok
            && epoch_ok
            && self
                .bridged_balance(&fact.asset_id, &fact.recipient)
                .checked_add(fact.amount)
                .is_some()
            && self
                .bridge_vault_custody(&vault, &fact.asset_id)
                .checked_add(fact.amount)
                .is_some()
    }

    pub fn bridge_mint(&mut self, fact: &crate::bridge::Fact) -> bool {
        if fact.amount == 0 {
            return false;
        }
        if self.bridge_pool_vault().is_none() {
            return false;
        }
        if self.execution_height() > fact.expiry_height {
            return false;
        }
        let asset = match self.bridged_asset(&fact.asset_id) {
            Some(asset) => asset,
            None => return false,
        };
        if self.bridge_reference_seen(fact.source_chain, &fact.source_ref) {
            return false;
        }
        let new_supply = match asset.supply.checked_add(fact.amount) {
            Some(supply) => supply,
            None => return false,
        };
        if new_supply > asset.cap {
            return false;
        }
        let epoch = self.bridge_epoch();
        let minted = self.bridge_epoch_minted(&fact.asset_id, epoch);
        let new_minted = match minted.checked_add(fact.amount) {
            Some(minted) => minted,
            None => return false,
        };
        if new_minted > asset.epoch_cap {
            return false;
        }
        let credited = match self
            .bridged_balance(&fact.asset_id, &fact.recipient)
            .checked_add(fact.amount)
        {
            Some(credited) => credited,
            None => return false,
        };
        if !self.credit_vault_custody(&fact.asset_id, fact.amount) {
            return false;
        }
        self.set_bridged_balance(&fact.asset_id, &fact.recipient, credited);
        self.set_bridged_asset(
            &fact.asset_id,
            &QAsset {
                supply: new_supply,
                ..asset
            },
        );
        self.mark_bridge_reference(fact.source_chain, &fact.source_ref);
        self.set_bridge_epoch_minted(&fact.asset_id, epoch, new_minted);
        self.record_bridge_mint_event(&fact.asset_id, &fact.recipient, fact.amount);
        self.record_side_event(SideEvent::BridgeMint {
            asset_id: fact.asset_id,
            recipient: fact.recipient,
            amount: fact.amount,
        });
        true
    }

    pub fn bridge_burn(
        &mut self,
        asset_id: &[u8; 16],
        holder: &[u8; 32],
        amount: u128,
        destination: &[u8; 32],
        chain_id: u64,
        sender_nonce: u64,
    ) -> bool {
        if amount == 0 {
            return false;
        }
        let asset = match self.bridged_asset(asset_id) {
            Some(asset) => asset,
            None => return false,
        };
        let balance = self.bridged_balance(asset_id, holder);
        if balance < amount {
            return false;
        }
        let new_supply = match asset.supply.checked_sub(amount) {
            Some(supply) => supply,
            None => return false,
        };
        self.set_bridged_balance(asset_id, holder, balance - amount);
        self.set_bridged_asset(
            asset_id,
            &QAsset {
                supply: new_supply,
                ..asset
            },
        );
        let event_index = self.block_events.len() as u64;
        let burn_ref = bridge_burn_ref(
            chain_id,
            &self.chain_genesis_hash(),
            asset_id,
            holder,
            amount,
            destination,
            sender_nonce,
            event_index,
        );
        self.record_outstanding_burn(&burn_ref, asset_id, amount, holder, destination);
        self.record_bridge_burn_event(
            asset_id,
            holder,
            amount,
            destination,
            chain_id,
            sender_nonce,
            event_index,
            &burn_ref,
        );
        self.record_side_event(SideEvent::BridgeBurn {
            asset_id: *asset_id,
            holder: *holder,
            amount,
            destination: *destination,
            chain_id,
            burn_ref,
        });
        true
    }

    pub fn bridge_exit_settled(&self, burn_ref: &[u8; 32]) -> bool {
        matches!(self.trie.get(&bridge_exit_seen_key(burn_ref)), Some(bytes) if !bytes.is_empty())
    }

    fn mark_bridge_exit_settled(&mut self, burn_ref: &[u8; 32]) {
        self.write_leaf(bridge_exit_seen_key(burn_ref), vec![1]);
    }

    pub fn bridge_outstanding_burn(&self, burn_ref: &[u8; 32]) -> Option<OutstandingBurn> {
        self.trie
            .get(&bridge_outstanding_key(burn_ref))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical outstanding burn"))
    }

    fn record_outstanding_burn(
        &mut self,
        burn_ref: &[u8; 32],
        asset_id: &[u8; 16],
        amount: u128,
        beneficiary: &[u8; 32],
        destination: &[u8; 32],
    ) {
        let record = OutstandingBurn {
            asset_id: *asset_id,
            amount,
            beneficiary: *beneficiary,
            destination: *destination,
        };
        self.write_leaf(bridge_outstanding_key(burn_ref), to_bytes(&record));
    }

    fn outstanding_burn_matches(
        &self,
        burn_ref: &[u8; 32],
        asset_id: &[u8; 16],
        amount: u128,
        beneficiary: &[u8; 32],
        destination: &[u8; 32],
    ) -> bool {
        matches!(
            self.bridge_outstanding_burn(burn_ref),
            Some(record)
                if record.asset_id == *asset_id
                    && record.amount == amount
                    && record.destination == *destination
                    && record.beneficiary == *beneficiary
        )
    }

    fn consume_outstanding_burn(&mut self, burn_ref: &[u8; 32]) {
        self.erase_leaf(&bridge_outstanding_key(burn_ref));
    }

    pub fn bridge_epoch_paid(&self, asset_id: &[u8; 16], epoch: u64) -> u128 {
        self.trie
            .get(&bridge_epochpay_key(asset_id, epoch))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical epoch payout total"))
            .unwrap_or(0)
    }

    fn set_bridge_epoch_paid(&mut self, asset_id: &[u8; 16], epoch: u64, amount: u128) {
        self.write_leaf(bridge_epochpay_key(asset_id, epoch), to_bytes(&amount));
    }

    pub fn bridge_epoch_paid_global(&self, epoch: u64) -> u128 {
        self.trie
            .get(&bridge_epochpay_global_key(epoch))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| {
                from_bytes(bytes).expect("state holds a canonical global epoch payout total")
            })
            .unwrap_or(0)
    }

    fn set_bridge_epoch_paid_global(&mut self, epoch: u64, amount: u128) {
        self.write_leaf(bridge_epochpay_global_key(epoch), to_bytes(&amount));
    }

    pub fn bridge_payout_cap(&self) -> u128 {
        self.trie
            .get(&stake_singleton_key(BRIDGE_PAYOUTCAP_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical payout cap"))
            .unwrap_or(0)
    }

    fn set_bridge_payout_cap(&mut self, cap: u128) {
        self.write_leaf(stake_singleton_key(BRIDGE_PAYOUTCAP_TAG), to_bytes(&cap));
    }

    pub fn seed_bridge_payout_cap(&mut self, cap: u128) -> (Key, Vec<u8>) {
        self.set_bridge_payout_cap(cap);
        (stake_singleton_key(BRIDGE_PAYOUTCAP_TAG), to_bytes(&cap))
    }

    pub fn bridge_settle(&mut self, fact: &crate::bridge::ExitFact) -> bool {
        if !self.bridge_exits_enabled() {
            return false;
        }
        if self.bridge_is_frozen() {
            return false;
        }
        let vault = match self.bridge_pool_vault() {
            Some(vault) => vault,
            None => return false,
        };
        if fact.amount == 0 {
            return false;
        }
        let asset = match self.bridged_asset(&fact.asset_id) {
            Some(asset) => asset,
            None => return false,
        };
        if self.bridge_exit_settled(&fact.burn_ref) {
            return false;
        }
        if !self.outstanding_burn_matches(
            &fact.burn_ref,
            &fact.asset_id,
            fact.amount,
            &fact.holder,
            &fact.destination,
        ) {
            return false;
        }
        let held = match self
            .bridge_vault_custody(&vault, &fact.asset_id)
            .checked_sub(fact.amount)
        {
            Some(held) => held,
            None => return false,
        };
        if held < asset.supply {
            return false;
        }
        self.mark_bridge_exit_settled(&fact.burn_ref);
        self.consume_outstanding_burn(&fact.burn_ref);
        self.set_bridge_vault_custody(&vault, &fact.asset_id, held);
        self.record_bridge_settle_event(
            &fact.asset_id,
            &fact.destination,
            fact.amount,
            &fact.burn_ref,
        );
        self.record_side_event(SideEvent::BridgeSettle {
            asset_id: fact.asset_id,
            beneficiary: fact.destination,
            amount: fact.amount,
            burn_ref: fact.burn_ref,
        });
        true
    }

    pub fn bridge_slash(&mut self, fact: &crate::bridge::ExitFact) -> bool {
        if !self.bridge_exits_enabled() {
            return false;
        }
        if self.bridge_is_frozen() {
            return false;
        }
        let vault = match self.bridge_pool_vault() {
            Some(vault) => vault,
            None => return false,
        };
        if fact.amount == 0 {
            return false;
        }
        let asset = match self.bridged_asset(&fact.asset_id) {
            Some(asset) => asset,
            None => return false,
        };
        if self.bridge_exit_settled(&fact.burn_ref) {
            return false;
        }
        if !self.outstanding_burn_matches(
            &fact.burn_ref,
            &fact.asset_id,
            fact.amount,
            &fact.holder,
            &fact.destination,
        ) {
            return false;
        }
        let epoch = self.bridge_epoch();
        let new_asset_paid = match self
            .bridge_epoch_paid(&fact.asset_id, epoch)
            .checked_add(fact.amount)
        {
            Some(total) => total,
            None => return false,
        };
        if new_asset_paid > asset.epoch_cap {
            return false;
        }
        let new_global_paid = match self
            .bridge_epoch_paid_global(epoch)
            .checked_add(fact.amount)
        {
            Some(total) => total,
            None => return false,
        };
        if new_global_paid > self.bridge_payout_cap() {
            return false;
        }
        let new_supply = match asset.supply.checked_add(fact.amount) {
            Some(supply) => supply,
            None => return false,
        };
        if new_supply > asset.cap {
            return false;
        }
        if new_supply > self.bridge_vault_custody(&vault, &fact.asset_id) {
            return false;
        }
        let credited = match self
            .bridged_balance(&fact.asset_id, &fact.holder)
            .checked_add(fact.amount)
        {
            Some(credited) => credited,
            None => return false,
        };
        self.mark_bridge_exit_settled(&fact.burn_ref);
        self.consume_outstanding_burn(&fact.burn_ref);
        self.set_bridged_balance(&fact.asset_id, &fact.holder, credited);
        self.set_bridged_asset(
            &fact.asset_id,
            &QAsset {
                supply: new_supply,
                ..asset
            },
        );
        self.set_bridge_epoch_paid(&fact.asset_id, epoch, new_asset_paid);
        self.set_bridge_epoch_paid_global(epoch, new_global_paid);
        self.record_bridge_slash_event(&fact.asset_id, &fact.holder, fact.amount, &fact.burn_ref);
        self.record_side_event(SideEvent::BridgeSlash {
            asset_id: fact.asset_id,
            beneficiary: fact.holder,
            amount: fact.amount,
            burn_ref: fact.burn_ref,
        });
        true
    }

    pub fn stake_price(&self) -> u128 {
        self.trie
            .get(&stake_singleton_key(STAKE_PRICE_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical price"))
            .unwrap_or(0)
    }

    pub fn set_stake_price(&mut self, rate_micro_usd_per_qtov: u128) {
        self.write_leaf(
            stake_singleton_key(STAKE_PRICE_TAG),
            to_bytes(&rate_micro_usd_per_qtov),
        );
    }

    pub fn stake_mainnet_start(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(STAKE_MAINNET_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical mainnet start"))
            .unwrap_or(u64::MAX)
    }

    pub fn set_stake_mainnet_start(&mut self, day: u64) {
        self.write_leaf(stake_singleton_key(STAKE_MAINNET_TAG), to_bytes(&day));
    }

    pub fn session_meter(&self) -> SessionMeter {
        self.trie
            .get(&stake_singleton_key(STAKE_METER_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical session meter"))
            .unwrap_or_else(|| SessionMeter::new(0))
    }

    pub fn set_session_meter(&mut self, meter: &SessionMeter) {
        self.write_leaf(stake_singleton_key(STAKE_METER_TAG), to_bytes(meter));
    }

    fn stake_rewards(&self, id: &[u8; 32]) -> RewardBook {
        self.trie
            .get(&stake_rewards_key(id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).unwrap_or_default())
            .unwrap_or_default()
    }

    fn set_stake_rewards(&mut self, id: &[u8; 32], book: &RewardBook) {
        self.write_leaf(stake_rewards_key(id), to_bytes(book));
    }

    fn clear_stake_rewards(&mut self, id: &[u8; 32]) {
        self.write_leaf(stake_rewards_key(id), Vec::new());
    }

    fn stake_rewards_outstanding(&self, id: &[u8; 32]) -> u64 {
        self.stake_rewards(id)
            .tranches
            .iter()
            .map(|tranche| tranche.amount.saturating_sub(tranche.claimed))
            .sum()
    }

    #[cfg(any(test, feature = "test-fixtures"))]
    pub fn accrue_reward(&mut self, address: &str, now_day: u64) -> u64 {
        match address_id(address) {
            Some(id) => {
                let denom = self.total_staked();
                self.accrue_reward_by_id(&id, now_day, denom)
            }
            None => 0,
        }
    }

    fn roster_reward_denominator(&self) -> u64 {
        let epoch = self.current_epoch();
        let len = self.heights_per_epoch;
        self.validator_ids()
            .iter()
            .filter(|id| !self.is_stake_banned(id) && !self.is_gov_blacklisted(id))
            .filter_map(|id| {
                self.stake_bond(id)
                    .map(|bond| bond.weight_in_epoch(epoch, len))
            })
            .sum()
    }

    fn accrue_reward_by_id(&mut self, id: &[u8; 32], now_day: u64, _denom: u64) -> u64 {
        if qtv_staking::in_blackout(now_day, self.stake_mainnet_start()) {
            return 0;
        }
        if self.is_stake_banned(id) || self.is_gov_blacklisted(id) {
            return 0;
        }
        let bond = match self.stake_bond(id) {
            Some(bond) => bond,
            None => return 0,
        };
        if bond.weight_in_epoch(self.current_epoch(), self.heights_per_epoch) == 0 {
            return 0;
        }
        if self
            .stake_rewards(id)
            .tranches
            .iter()
            .any(|t| t.earned_day == now_day)
        {
            return 0;
        }
        let height = self.execution_height();
        let mut book = self.stake_rewards(id);
        let anchor = book.period_anchor.max(bond.raised_at_height);
        if book.period_anchor != anchor {
            book.period_anchor = anchor;
            book.paid_in_period = 0;
        }
        let blocks = height.saturating_sub(book.period_anchor);
        let entitled = qtv_staking::validator_reward(blocks);
        let paid = entitled.saturating_sub(book.paid_in_period);
        if paid == 0 {
            self.set_stake_rewards(id, &book);
            return 0;
        }
        book.paid_in_period = book.paid_in_period.saturating_add(paid);
        let from_pool = paid.min(self.stake_pool());
        if from_pool > 0 {
            self.set_stake_pool(self.stake_pool() - from_pool);
        }
        if paid > from_pool {
            self.credit_supply(paid - from_pool);
        }
        book.tranches.push(qtv_staking::RewardTranche {
            earned_day: now_day,
            amount: paid,
            claimed: 0,
        });
        if blocks >= qtv_staking::REWARD_PERIOD_BLOCKS {
            book.period_anchor = height;
            book.paid_in_period = 0;
        }
        self.set_stake_rewards(id, &book);
        if let Some(address) = id_bytes_to_address(id) {
            self.record_reward_event(&address, paid);
            self.record_side_event(SideEvent::Reward {
                validator: address,
                amount: paid,
            });
        }
        paid
    }

    pub fn claimable_reward(&self, address: &str, now_day: u64) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return 0;
        }
        self.stake_rewards(&id)
            .tranches
            .iter()
            .map(|tranche| {
                qtv_staking::released(tranche.amount, now_day.saturating_sub(tranche.earned_day))
                    .saturating_sub(tranche.claimed)
            })
            .sum()
    }

    pub fn claim_reward(&mut self, address: &str, now_day: u64) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return 0;
        }
        let mut book = self.stake_rewards(&id);
        let mut credited = 0u64;
        for tranche in book.tranches.iter_mut() {
            let vested =
                qtv_staking::released(tranche.amount, now_day.saturating_sub(tranche.earned_day));
            credited += vested.saturating_sub(tranche.claimed);
            tranche.claimed = vested;
        }
        if credited == 0 {
            return 0;
        }
        book.tranches
            .retain(|tranche| tranche.claimed < tranche.amount);
        self.set_stake_rewards(&id, &book);
        let mut account = self.account(address);
        account.balance = account.balance.saturating_add(credited);
        self.set_account(address, &account);
        self.record_side_event(SideEvent::RewardClaim {
            validator: address.to_string(),
            amount: credited,
        });
        credited
    }

    pub fn claim_with_fee(&mut self, address: &str, fee: u64, now_day: u64) -> bool {
        let mut account = self.account(address);
        if account.balance < fee {
            return false;
        }
        account.balance -= fee;
        account.nonce += 1;
        self.set_account(address, &account);
        self.collect_fee(fee);
        self.claim_reward(address, now_day);
        true
    }

    pub fn request_exit_with_fee(&mut self, address: &str, fee: u64, now_day: u64) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        let ready = matches!(
            self.stake_bond(&id),
            Some(bond) if bond.exit_requested_at.is_none() && bond.can_request_exit(now_day)
        ) && !self.exit_vote_locked(&id, now_day);
        if !ready {
            return false;
        }
        let mut account = self.account(address);
        if account.balance < fee {
            return false;
        }
        account.balance -= fee;
        account.nonce += 1;
        self.set_account(address, &account);
        self.collect_fee(fee);
        self.request_stake_exit(address, now_day)
    }

    pub fn withdraw_with_fee(&mut self, address: &str, fee: u64, now_day: u64) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        let ready = matches!(self.stake_bond(&id), Some(bond) if bond.can_withdraw(now_day));
        if !ready {
            return false;
        }
        let mut account = self.account(address);
        if account.balance < fee {
            return false;
        }
        account.balance -= fee;
        account.nonce += 1;
        self.set_account(address, &account);
        self.collect_fee(fee);
        self.withdraw_stake(address, now_day)
    }

    pub fn record_session(&mut self, transactions: u64, now_day: u64) -> Option<Session> {
        let mut meter = self.session_meter();
        meter.record(transactions);
        let closed = meter.close(now_day);
        self.set_session_meter(&meter);
        closed
    }

    pub fn is_contract(&self, address: &str) -> bool {
        match address_id(address) {
            Some(id) => self.contract_code(&id).is_some(),
            None => false,
        }
    }

    pub fn contract_code_at(&self, address: &str) -> Option<Vec<u8>> {
        self.contract_code(&address_id(address)?)
    }

    pub fn contract_storage_at(
        &self,
        address: &str,
    ) -> std::collections::BTreeMap<StorageKey, u64> {
        match address_id(address) {
            Some(id) => self.contract_storage(&id),
            None => std::collections::BTreeMap::new(),
        }
    }

    pub fn contract_storage_at_capped(
        &self,
        address: &str,
    ) -> Option<std::collections::BTreeMap<StorageKey, u64>> {
        let id = match address_id(address) {
            Some(id) => id,
            None => return Some(std::collections::BTreeMap::new()),
        };
        let (low, high) = contract_slot_range(&id);
        let mut out = std::collections::BTreeMap::new();
        let mut bytes = 0usize;
        for (_key, leaf) in self.trie.leaves().range(low..=high) {
            let Some((owner, slot, value)) = decode_slot_leaf(leaf) else {
                continue;
            };
            if owner != id {
                continue;
            }
            bytes += leaf.len();
            if bytes > MAX_RPC_STORAGE_BYTES {
                return None;
            }
            out.insert(slot, value);
        }
        Some(out)
    }

    pub fn contract_code(&self, id: &[u8; 32]) -> Option<Vec<u8>> {
        self.trie
            .get(&contract_code_key(id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| bytes.to_vec())
    }

    pub fn set_contract_code(&mut self, id: &[u8; 32], code: &[u8]) {
        self.write_leaf(contract_code_key(id), code.to_vec());
        self.write_leaf(
            contract_context_version_key(id),
            to_bytes(&CONTRACT_CONTEXT_VERSION),
        );
    }

    pub fn clear_contract_code(&mut self, address: &str) {
        if let Some(id) = address_id(address) {
            self.erase_leaf(&contract_code_key(&id));
            self.erase_leaf(&contract_context_version_key(&id));
            self.erase_leaf(&asset_mint_ceiling_key(&asset_id_of(&id)));
        }
    }

    fn contract_context_bytes(&self, id: &[u8; 32]) -> usize {
        match self.trie.get(&contract_context_version_key(id)) {
            Some(bytes)
                if from_bytes::<u64>(bytes).is_ok_and(|v| v >= CONTRACT_CONTEXT_VERSION) =>
            {
                CONTRACT_CONTEXT_BYTES
            }
            _ => LEGACY_CONTRACT_CONTEXT_BYTES,
        }
    }

    pub fn declare_mint_ceiling(&mut self, contract: &str, ceiling: u128) -> bool {
        let Some(id) = address_id(contract) else {
            return false;
        };
        let key = asset_mint_ceiling_key(&asset_id_of(&id));
        if ceiling == 0 || self.trie.get(&key).is_some_and(|bytes| !bytes.is_empty()) {
            return false;
        }
        self.write_leaf(key, ceiling.to_be_bytes().to_vec());
        true
    }

    pub fn mint_ceiling(&self, contract_id: &[u8; 32]) -> u128 {
        self.trie
            .get(&asset_mint_ceiling_key(&asset_id_of(contract_id)))
            .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
            .map(u128::from_be_bytes)
            .unwrap_or(0)
    }

    fn mint_within_ceiling(
        &mut self,
        contract_id: &[u8; 32],
        holder: &[u8; 32],
        amount: u128,
    ) -> bool {
        let ceiling = self.mint_ceiling(contract_id);
        let issued = self.asset_supply(&asset_id_of(contract_id));
        let Some(total) = issued.checked_add(amount) else {
            return false;
        };
        if ceiling != 0 && total > ceiling {
            return false;
        }
        self.mint_asset(contract_id, holder, amount)
    }

    pub fn deploy_contract(&mut self, deployer: &str, nonce: u64, code: &[u8]) -> Option<String> {
        self.deploy_contract_under(deployer, nonce, code, false, false)
    }

    pub fn deploy_contract_under(
        &mut self,
        deployer: &str,
        nonce: u64,
        code: &[u8],
        legacy_testnet_key: bool,
        mainnet: bool,
    ) -> Option<String> {
        let container = crate::execution::decode_container(code)?;
        container.verify().ok()?;
        let canonical = if mainnet {
            self.provenance.admit_mainnet(code, &container)?
        } else if legacy_testnet_key {
            self.provenance.admit_legacy_testnet(code, &container)?
        } else {
            self.provenance.admit(code, &container)?
        };
        let contract = contract_address(deployer, nonce)?;
        let id = address_id(&contract)?;
        self.set_contract_code(&id, &canonical);
        Some(contract)
    }

    pub fn contract_slot(&self, id: &[u8; 32], slot: &StorageKey) -> u64 {
        match self.trie.get(&contract_slot_key(id, slot)) {
            Some(bytes) => decode_slot_leaf(bytes)
                .filter(|(owner, found, _)| owner == id && found == slot)
                .map(|(_, _, value)| value)
                .unwrap_or(0),
            None => 0,
        }
    }

    pub fn set_contract_slot(&mut self, id: &[u8; 32], slot: &StorageKey, value: u64) {
        let key = contract_slot_key(id, slot);
        if value == 0 {
            self.erase_leaf(&key);
        } else {
            self.write_leaf(key, encode_slot_leaf(id, slot, value));
        }
    }

    pub fn contract_storage(&self, id: &[u8; 32]) -> std::collections::BTreeMap<StorageKey, u64> {
        let (low, high) = contract_slot_range(id);
        self.trie
            .leaves()
            .range(low..=high)
            .filter_map(|(_key, bytes)| decode_slot_leaf(bytes))
            .filter(|(owner, _, _)| owner == id)
            .map(|(_, slot, value)| (slot, value))
            .collect()
    }

    pub fn set_contract_storage(
        &mut self,
        id: &[u8; 32],
        storage: &std::collections::BTreeMap<StorageKey, u64>,
    ) {
        for (slot, value) in storage {
            self.set_contract_slot(id, slot, *value);
        }
    }

    pub fn call_contract(
        &mut self,
        caller: &str,
        contract: &str,
        selector: [u8; 4],
        user_memory: &[u8],
        now_seconds: u64,
        meter: u64,
        value: u64,
        in_asset: Option<[u8; 32]>,
        chain_id: u64,
    ) -> bool {
        if selector == qtv_vm::container::selector(qtv_vm::container::GENESIS_SIGNATURE) {
            return false;
        }
        self.run_contract(
            caller,
            contract,
            selector,
            user_memory,
            now_seconds,
            meter,
            value,
            in_asset,
            chain_id,
        )
    }

    pub(crate) fn run_genesis(
        &mut self,
        deployer: &str,
        contract: &str,
        user_memory: &[u8],
        now_seconds: u64,
        meter: u64,
        value: u64,
        in_asset: Option<[u8; 32]>,
        chain_id: u64,
    ) -> bool {
        self.run_contract(
            deployer,
            contract,
            qtv_vm::container::selector(qtv_vm::container::GENESIS_SIGNATURE),
            user_memory,
            now_seconds,
            meter,
            value,
            in_asset,
            chain_id,
        )
    }

    fn run_contract(
        &mut self,
        caller: &str,
        contract: &str,
        selector: [u8; 4],
        user_memory: &[u8],
        now_seconds: u64,
        meter: u64,
        value: u64,
        in_asset: Option<[u8; 32]>,
        chain_id: u64,
    ) -> bool {
        self.call_failure = None;
        let contract_id = match address_id(contract) {
            Some(id) => id,
            None => return self.fail(qtv_vm::abort::Rule::NoContract),
        };
        let code = match self.contract_code(&contract_id) {
            Some(code) => code,
            None => return self.fail(qtv_vm::abort::Rule::NoContract),
        };
        let caller_id = match address_id(caller) {
            Some(id) => id,
            None => return self.fail(qtv_vm::abort::Rule::Unknown),
        };
        let in_asset_id = in_asset.map(|issuer| asset_id_of(&issuer));
        if value > 0 {
            match in_asset_id {
                None => {
                    if self.balance(caller) < value {
                        return self.fail(qtv_vm::abort::Rule::ValueExceedsBalance);
                    }
                }
                Some(asset) => {
                    if self.asset_balance(&asset, &caller_id) < u128::from(value) {
                        return self.fail(qtv_vm::abort::Rule::ValueExceedsBalance);
                    }
                }
            }
        }
        let context_bytes = self.contract_context_bytes(&contract_id);
        let mut memory = vec![0u8; user_memory.len().max(context_bytes)];
        if user_memory.len() > context_bytes {
            memory[context_bytes..user_memory.len()].copy_from_slice(&user_memory[context_bytes..]);
        }
        memory[0..32].copy_from_slice(&caller_id);
        memory[32..64].copy_from_slice(&contract_id);
        memory[64..72].copy_from_slice(&now_seconds.to_be_bytes());
        memory[72..80].copy_from_slice(&chain_id.to_be_bytes());
        memory[80..88].copy_from_slice(&value.to_be_bytes());
        memory[88..120].copy_from_slice(&in_asset.unwrap_or([0u8; 32]));
        if context_bytes >= CONTRACT_CONTEXT_BYTES {
            memory[120..152].copy_from_slice(&self.chain_genesis_hash());
        }
        let executed = {
            let trie = &self.trie;
            let owner = contract_id;
            let loader = move |slot: &StorageKey| -> u64 {
                match trie.get(&contract_slot_key(&owner, slot)) {
                    Some(bytes) => decode_slot_leaf(bytes)
                        .filter(|(who, found, _)| *who == owner && found == slot)
                        .map(|(_, _, value)| value)
                        .unwrap_or(0),
                    None => 0,
                }
            };
            crate::execution::execute_contract_call_lazy(&code, selector, &loader, &memory, meter)
        };
        match executed {
            Ok(outcome) => {
                self.last_vm_meter_used =
                    self.last_vm_meter_used.saturating_add(outcome.meter_used);
                self.last_vm_call_cost = Some(outcome.meter_used);
                let mut native_credits: Vec<(String, u64)> = Vec::new();
                let mut native_sent: u64 = 0;
                let mut asset_credits: Vec<([u8; 16], [u8; 32], u128)> = Vec::new();
                let mut asset_sent: std::collections::BTreeMap<[u8; 16], u128> =
                    std::collections::BTreeMap::new();
                for effect in &outcome.effects {
                    if let qtv_vm::interp::Effect::Transfer { to, amount } = effect {
                        if to.len() == 32 {
                            let target = match id_bytes_to_address(to) {
                                Some(address) => address,
                                None => return self.fail(qtv_vm::abort::Rule::TransferRejected),
                            };
                            native_sent = match native_sent.checked_add(*amount) {
                                Some(sum) => sum,
                                None => return self.fail(qtv_vm::abort::Rule::TransferRejected),
                            };
                            native_credits.push((target, *amount));
                        } else if to.len() == 64 {
                            let mut issuer = [0u8; 32];
                            issuer.copy_from_slice(&to[..32]);
                            let mut holder = [0u8; 32];
                            holder.copy_from_slice(&to[32..64]);
                            let asset = asset_id_of(&issuer);
                            let moved = u128::from(*amount);
                            let running = asset_sent.entry(asset).or_insert(0);
                            *running = match running.checked_add(moved) {
                                Some(sum) => sum,
                                None => return self.fail(qtv_vm::abort::Rule::TransferRejected),
                            };
                            asset_credits.push((asset, holder, moved));
                        } else {
                            return self.fail(qtv_vm::abort::Rule::TransferRejected);
                        }
                    }
                }
                let native_in = if in_asset_id.is_none() { value } else { 0 };
                let native_funded = match self.balance(contract).checked_add(native_in) {
                    Some(funded) => funded,
                    None => return self.fail(qtv_vm::abort::Rule::TransferRejected),
                };
                if native_funded < native_sent {
                    return self.fail(qtv_vm::abort::Rule::InsufficientFunds);
                }
                for (asset, sent) in &asset_sent {
                    let asset_in = match in_asset_id {
                        Some(a) if a == *asset => u128::from(value),
                        _ => 0,
                    };
                    let funded = match self
                        .asset_balance(asset, &contract_id)
                        .checked_add(asset_in)
                    {
                        Some(funded) => funded,
                        None => return self.fail(qtv_vm::abort::Rule::TransferRejected),
                    };
                    if funded < *sent {
                        return self.fail(qtv_vm::abort::Rule::AssetTooLow);
                    }
                }
                let mut projected_credit: std::collections::BTreeMap<([u8; 16], [u8; 32]), u128> =
                    std::collections::BTreeMap::new();
                for (asset, holder, amount) in &asset_credits {
                    let slot = projected_credit
                        .entry((*asset, *holder))
                        .or_insert_with(|| self.asset_balance(asset, holder));
                    match slot.checked_add(*amount) {
                        Some(sum) => *slot = sum,
                        None => return self.fail(qtv_vm::abort::Rule::TransferRejected),
                    }
                }
                if value > 0 {
                    match in_asset_id {
                        None => {
                            self.apply_balance_delta(caller, -i128::from(value));
                            self.apply_balance_delta(contract, i128::from(value));
                        }
                        Some(asset) => {
                            if self
                                .asset_balance(&asset, &contract_id)
                                .checked_add(u128::from(value))
                                .is_none()
                            {
                                return self.fail(qtv_vm::abort::Rule::TransferRejected);
                            }
                            if self.asset_issuer_is_stopped(&asset) {
                                return self.fail(qtv_vm::abort::Rule::AssetStopped);
                            }
                            if !self.debit_asset(&asset, &caller_id, u128::from(value)) {
                                return self.fail(qtv_vm::abort::Rule::ValueExceedsBalance);
                            }
                            if !self.credit_asset(&asset, &contract_id, u128::from(value)) {
                                return self.fail(qtv_vm::abort::Rule::TransferRejected);
                            }
                        }
                    }
                }
                for (target, amount) in &native_credits {
                    self.apply_balance_delta(contract, -i128::from(*amount));
                    self.apply_balance_delta(target, i128::from(*amount));
                    self.record_side_event(SideEvent::ContractTransfer {
                        contract: contract.to_string(),
                        to: target.clone(),
                        amount: *amount,
                    });
                }
                for (asset, holder, amount) in &asset_credits {
                    if self
                        .asset_balance(asset, holder)
                        .checked_add(*amount)
                        .is_none()
                    {
                        return self.fail(qtv_vm::abort::Rule::TransferRejected);
                    }
                    if self.asset_issuer_is_stopped(asset) {
                        return self.fail(qtv_vm::abort::Rule::AssetStopped);
                    }
                    if !self.debit_asset(asset, &contract_id, *amount) {
                        return self.fail(qtv_vm::abort::Rule::AssetTooLow);
                    }
                    if !self.credit_asset(asset, holder, *amount) {
                        return self.fail(qtv_vm::abort::Rule::TransferRejected);
                    }
                }
                for effect in &outcome.effects {
                    if let qtv_vm::interp::Effect::Event { selector, data } = effect {
                        if *selector == ASSET_MINT_SELECTOR && data.len() >= 40 {
                            let mut holder = [0u8; 32];
                            holder.copy_from_slice(&data[..32]);
                            let amount = u64::from_be_bytes(data[32..40].try_into().unwrap());
                            if !self.mint_within_ceiling(&contract_id, &holder, u128::from(amount))
                            {
                                return self.fail(qtv_vm::abort::Rule::MintCeiling);
                            }
                            continue;
                        }
                        self.block_events.push(BlockEvent {
                            contract: contract.to_string(),
                            selector: *selector,
                            data: data.clone(),
                            tx: self.current_tx.clone(),
                        });
                    }
                }
                for (slot, value) in &outcome.storage {
                    self.set_contract_slot(&contract_id, slot, *value);
                }
                true
            }
            Err(_) => {
                let (rule, line) = crate::execution::take_call_failure()
                    .unwrap_or((qtv_vm::abort::Rule::Unknown, 0));
                self.call_failure = Some((rule, line));
                false
            }
        }
    }

    pub fn validator_ids(&self) -> Vec<[u8; 32]> {
        let bytes = match self.trie.get(&stake_singleton_key(STAKE_VALIDATORS_TAG)) {
            Some(bytes) if !bytes.is_empty() => bytes,
            _ => return Vec::new(),
        };
        let mut ids = Vec::with_capacity(bytes.len() / KEY_LEN);
        for chunk in bytes.chunks_exact(KEY_LEN) {
            let mut id = [0u8; 32];
            id.copy_from_slice(chunk);
            ids.push(id);
        }
        ids
    }

    pub fn seed_validator_set(&mut self, ids: &[[u8; 32]]) -> (Key, Vec<u8>) {
        let mut sorted: Vec<[u8; 32]> = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut bytes = Vec::with_capacity(sorted.len() * KEY_LEN);
        for id in &sorted {
            bytes.extend_from_slice(id);
        }
        let key = stake_singleton_key(STAKE_VALIDATORS_TAG);
        self.write_leaf(key, bytes.clone());
        (key, bytes)
    }

    pub fn settle_session(&mut self, now_day: u64, transactions: u64) {
        if self.stake_mainnet_start() == u64::MAX {
            return;
        }
        if self.record_session(transactions, now_day).is_some() {
            let denom = self.roster_reward_denominator();
            for id in self.validator_ids() {
                self.accrue_reward_by_id(&id, now_day, denom);
            }
        }
    }

    fn gov_next_id(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(GOV_NEXT_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical referendum counter"))
            .unwrap_or(1)
    }

    fn set_gov_next_id(&mut self, id: u64) {
        self.write_leaf(stake_singleton_key(GOV_NEXT_TAG), to_bytes(&id));
    }

    pub fn gov_total_locked(&self) -> u128 {
        self.trie
            .get(&stake_singleton_key(GOV_LOCKED_TAG))
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical locked total"))
            .unwrap_or(0)
    }

    fn set_gov_total_locked(&mut self, amount: u128) {
        self.write_leaf(stake_singleton_key(GOV_LOCKED_TAG), to_bytes(&amount));
    }

    pub fn gov_referendum(&self, id: u64) -> Option<Referendum> {
        self.trie
            .get(&gov_referendum_key(id))
            .filter(|bytes| !bytes.is_empty())
            .and_then(|bytes| qtv_governance::referendum_from_stored(bytes))
    }

    pub fn gov_referenda(&self, limit: usize) -> Vec<Referendum> {
        let next = self.gov_next_id();
        let start = next.saturating_sub(limit as u64).max(1);
        let mut out = Vec::new();
        for id in start..next {
            if let Some(referendum) = self.gov_referendum(id) {
                out.push(referendum);
            }
        }
        out
    }

    fn set_gov_referendum(&mut self, id: u64, referendum: &Referendum) {
        self.write_leaf(gov_referendum_key(id), to_bytes(referendum));
    }

    fn gov_action(&self, id: u64) -> Option<Action> {
        self.trie
            .get(&gov_action_key(id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical action"))
    }

    fn set_gov_action(&mut self, id: u64, action: &Action) {
        self.write_leaf(gov_action_key(id), to_bytes(action));
    }

    fn clear_gov_action(&mut self, id: u64) {
        self.write_leaf(gov_action_key(id), Vec::new());
    }

    fn gov_electorate(&self, id: u64) -> Option<u64> {
        self.trie
            .get(&gov_electorate_key(id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical electorate snapshot"))
    }

    pub fn gov_track_deposit(&self, track: qtv_governance::Track) -> u64 {
        self.trie
            .get(&gov_deposit_key(track.code()))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical deposit"))
            .unwrap_or_else(|| track.deposit())
    }

    fn set_gov_track_deposit(&mut self, track: qtv_governance::Track, amount: u64) {
        self.write_leaf(gov_deposit_key(track.code()), to_bytes(&amount));
    }

    fn set_gov_electorate(&mut self, id: u64, amount: u64) {
        self.write_leaf(gov_electorate_key(id), to_bytes(&amount));
    }

    pub fn gov_receipt(&self, id: u64) -> Option<EnactmentReceipt> {
        self.trie
            .get(&gov_receipt_key(id))
            .filter(|bytes| !bytes.is_empty())
            .and_then(|bytes| qtv_governance::receipt_from_stored(bytes))
    }

    fn set_gov_receipt(&mut self, id: u64, receipt: &EnactmentReceipt) {
        self.write_leaf(gov_receipt_key(id), to_bytes(receipt));
    }

    pub fn gov_ballot(&self, referendum: u64, voter: &[u8; 32]) -> Option<Ballot> {
        self.trie
            .get(&gov_ballot_key(referendum, voter))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical ballot"))
    }

    fn set_gov_ballot(&mut self, referendum: u64, voter: &[u8; 32], ballot: &Ballot) {
        self.write_leaf(gov_ballot_key(referendum, voter), to_bytes(ballot));
    }

    pub fn gov_lock(&self, voter: &[u8; 32]) -> Option<Lock> {
        self.trie
            .get(&gov_lock_key(voter))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical lock"))
    }

    fn set_gov_lock(&mut self, voter: &[u8; 32], lock: &Lock) {
        self.write_leaf(gov_lock_key(voter), to_bytes(lock));
    }

    fn clear_gov_lock(&mut self, voter: &[u8; 32]) {
        self.write_leaf(gov_lock_key(voter), Vec::new());
    }

    pub fn vesting_grant(&self, address: &str) -> Option<VestingGrant> {
        let id = address_id(address)?;
        self.trie
            .get(&vesting_key(&id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical vesting grant"))
    }

    fn set_vesting_grant(&mut self, id: &[u8; 32], grant: &VestingGrant) {
        self.write_leaf(vesting_key(id), to_bytes(grant));
    }

    fn clear_vesting_grant(&mut self, id: &[u8; 32]) {
        self.write_leaf(vesting_key(id), Vec::new());
    }

    pub fn seed_vesting_grant(&mut self, address: &str, grant: &VestingGrant) -> bool {
        if self.execution_height != 0 {
            return false;
        }
        match address_id(address) {
            Some(id) => {
                self.set_vesting_grant(&id, grant);
                true
            }
            None => false,
        }
    }

    pub fn balance_lock(&self, address: &str) -> Option<VestingGrant> {
        let id = address_id(address)?;
        self.trie
            .get(&balance_lock_key(&id))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical balance lock"))
    }

    pub fn seed_balance_lock(&mut self, address: &str, lock: &VestingGrant) -> bool {
        if self.execution_height != 0 {
            return false;
        }
        match address_id(address) {
            Some(id) => {
                self.write_leaf(balance_lock_key(&id), to_bytes(lock));
                true
            }
            None => false,
        }
    }

    pub fn locked_balance(&self, address: &str) -> u64 {
        match self.balance_lock(address) {
            Some(lock) => lock
                .total
                .saturating_sub(vesting_vested(&lock, self.execution_time())),
            None => 0,
        }
    }

    pub fn spendable(&self, address: &str) -> u64 {
        self.account(address)
            .balance
            .saturating_sub(self.locked_balance(address))
    }

    pub fn seed_frozen(&mut self, address: &str) -> bool {
        if self.execution_height != 0 {
            return false;
        }
        match address_id(address) {
            Some(id) => {
                self.set_frozen(&id);
                true
            }
            None => false,
        }
    }

    pub fn claimable_vesting(&self, address: &str, now: u64) -> u64 {
        match self.vesting_grant(address) {
            Some(grant) => vesting_vested(&grant, now).saturating_sub(grant.claimed),
            None => 0,
        }
    }

    pub fn claim_vesting(&mut self, address: &str, now: u64) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        let mut grant = match self.vesting_grant(address) {
            Some(grant) => grant,
            None => return 0,
        };
        let amount = vesting_vested(&grant, now).saturating_sub(grant.claimed);
        if amount == 0 {
            return 0;
        }
        let escrow = vesting_escrow_address();
        if self.account(&escrow).balance < amount {
            return 0;
        }
        self.apply_balance_delta(&escrow, -(i128::from(amount)));
        self.apply_balance_delta(address, i128::from(amount));
        grant.claimed = grant.claimed.saturating_add(amount);
        if grant.claimed >= grant.total {
            self.clear_vesting_grant(&id);
        } else {
            self.set_vesting_grant(&id, &grant);
        }
        amount
    }

    pub fn claim_vesting_with_fee(&mut self, address: &str, fee: u64, now: u64) -> bool {
        debug_assert!(
            self.journal.is_some(),
            "claim_vesting_with_fee must run inside apply_atomic"
        );
        if self.vesting_grant(address).is_none() {
            return false;
        }
        let credited = self.claim_vesting(address, now);
        if credited == 0 {
            return false;
        }
        let mut account = self.account(address);
        if account.balance < fee {
            return false;
        }
        account.balance -= fee;
        account.nonce += 1;
        self.set_account(address, &account);
        self.collect_fee(fee);
        true
    }

    pub(crate) fn is_protected_account(&self, addr: &[u8]) -> bool {
        match id_from_slice(addr) {
            Some(id) => is_reserved_pot(&id),
            None => false,
        }
    }

    pub fn gov_propose(
        &mut self,
        proposer: &str,
        track: Track,
        action: Action,
        now: u64,
    ) -> Option<u64> {
        if action.track() != track {
            return None;
        }
        if !action_is_enactable(&action) {
            return None;
        }
        let proposer_id = address_id(proposer)?;
        let deposit = self.gov_track_deposit(track);
        let mut account = self.account(proposer);
        if account.balance < deposit {
            return None;
        }
        account.balance -= deposit;
        self.set_account(proposer, &account);
        let id = self.gov_next_id();
        let referendum = Referendum::open(id, track, proposer_id.to_vec(), now, deposit);
        self.set_gov_referendum(id, &referendum);
        self.set_gov_action(id, &action);
        self.set_gov_electorate(id, self.matured_total_staked());
        self.set_gov_next_id(id + 1);
        self.record_side_event(SideEvent::GovPropose {
            referendum: id,
            proposer: proposer.to_string(),
            track: track.code(),
            action: action_kind(&action),
            deposit,
        });
        Some(id)
    }

    pub fn gov_vote(
        &mut self,
        voter: &str,
        referendum_id: u64,
        aye: bool,
        conviction: Conviction,
        stake: u64,
        now: u64,
    ) -> bool {
        let voter_id = match address_id(voter) {
            Some(id) => id,
            None => return false,
        };
        let mut referendum = match self.gov_referendum(referendum_id) {
            Some(referendum) => referendum,
            None => return false,
        };
        if referendum.status != Status::Deciding || referendum.ready(now) {
            return false;
        }
        if self.gov_ballot(referendum_id, &voter_id).is_some() {
            return false;
        }
        if self
            .stake_bond(&voter_id)
            .is_some_and(|bond| bond.exit_requested_at.is_some())
        {
            return false;
        }
        let mut account = self.account(voter);
        if account.balance < stake {
            return false;
        }
        let bonded = self.governance_stake_in_epoch(voter, self.current_epoch()) as u128
            * qtv_staking::NATIVE_UNIT as u128;
        if u128::from(stake) > bonded {
            return false;
        }
        account.balance -= stake;
        self.set_account(voter, &account);
        let mut lock = self.gov_lock(&voter_id).unwrap_or(Lock {
            amount: 0,
            until: 0,
        });
        lock.amount = lock.amount.saturating_add(stake);
        let release = now
            .saturating_add(conviction.lock_seconds())
            .max(referendum.decides_at());
        if release > lock.until {
            lock.until = release;
        }
        self.set_gov_lock(&voter_id, &lock);
        self.set_gov_total_locked(self.gov_total_locked() + stake as u128);
        referendum.tally.record_conviction(aye, conviction, stake);
        self.set_gov_referendum(referendum_id, &referendum);
        self.set_gov_ballot(
            referendum_id,
            &voter_id,
            &Ballot {
                aye,
                conviction,
                stake,
            },
        );
        self.record_side_event(SideEvent::GovVote {
            referendum: referendum_id,
            voter: voter.to_string(),
            aye,
            conviction: conviction.code(),
            stake,
        });
        true
    }

    pub fn gov_conclude(&mut self, referendum_id: u64, now: u64) -> Option<Status> {
        let mut referendum = self.gov_referendum(referendum_id)?;
        if referendum.status != Status::Deciding {
            return Some(referendum.status);
        }
        let live = self.matured_total_staked();
        let electorate = u128::from(self.gov_electorate(referendum_id).unwrap_or(live).max(live));
        let status = referendum.resolve(now, electorate);
        if status == Status::Deciding {
            return Some(status);
        }
        if referendum.deposit_refunded(electorate) {
            if let Some(addr) = id_bytes_to_address(&referendum.proposer) {
                let mut account = self.account(&addr);
                account.balance = account.balance.saturating_add(referendum.deposit);
                self.set_account(&addr, &account);
            } else {
                self.set_stake_treasury(self.stake_treasury().saturating_add(referendum.deposit));
            }
        } else {
            self.set_stake_treasury(self.stake_treasury().saturating_add(referendum.deposit));
        }
        self.set_gov_referendum(referendum_id, &referendum);
        self.record_side_event(SideEvent::GovTally {
            referendum: referendum_id,
            status: status_kind(status),
            aye_stake: referendum.tally.aye_stake,
            nay_stake: referendum.tally.nay_stake,
        });
        Some(status)
    }

    pub fn gov_enact(
        &mut self,
        referendum_id: u64,
        now: u64,
        chain_id: u64,
    ) -> Result<(), EnactError> {
        let status = self
            .gov_conclude(referendum_id, now)
            .ok_or(EnactError::Unknown)?;
        if status != Status::Approved {
            return Err(EnactError::NotApproved);
        }
        let action = self.gov_action(referendum_id).ok_or(EnactError::Unknown)?;
        let referendum = self
            .gov_referendum(referendum_id)
            .ok_or(EnactError::Unknown)?;
        if referendum.enactment_expired(now) {
            self.clear_gov_action(referendum_id);
            return Err(EnactError::Expired);
        }
        if !referendum.enactable(now) {
            return Err(EnactError::NotApproved);
        }
        let scope_ok = match &action {
            Action::FreezeRecovery {
                scope,
                victim,
                seizures,
            } => {
                sha3::sha3_256(&Action::recovery_scope_preimage(chain_id, victim, seizures))
                    == *scope
            }
            _ => true,
        };
        check_enactment(referendum.track, &action, scope_ok, |addr| {
            self.is_protected_account(addr)
        })
        .map_err(EnactError::Constitution)?;
        if matches!(action, Action::BridgeUnfreeze) {
            let freeze = self.bridge_freeze().ok_or(EnactError::BridgeNotFrozen)?;
            let started = freeze
                .until
                .saturating_sub(qtv_governance::BRIDGE_FREEZE_DURATION);
            if let Some(last_lift) = self.bridge_last_lift() {
                if last_lift >= referendum.submitted_at && started >= last_lift {
                    return Err(EnactError::BridgeFreezeMismatch);
                }
            }
        }
        self.execute_action(&action, now, chain_id)?;
        let scope = match &action {
            Action::FreezeRecovery { scope, .. } => *scope,
            _ => [0u8; 32],
        };
        let receipt = EnactmentReceipt {
            referendum: referendum_id,
            proposal_hash: sha3::sha3_256(&to_bytes(&action)),
            scope,
            tally: referendum.tally,
            enacted_at: now,
        };
        self.set_gov_receipt(referendum_id, &receipt);
        self.clear_gov_action(referendum_id);
        self.record_side_event(SideEvent::GovEnact {
            referendum: referendum_id,
            action: action_kind(&action),
            proposal_hash: receipt.proposal_hash,
        });
        Ok(())
    }

    fn execute_action(
        &mut self,
        action: &Action,
        now: u64,
        chain_id: u64,
    ) -> Result<(), EnactError> {
        match action {
            Action::Mint { to, amount } => {
                let addr = id_bytes_to_address(to).ok_or(EnactError::BadAddress)?;
                let period = now / qtv_governance::YEAR_SECONDS;
                let already = self.gov_minted_in_period(period);
                let after_period = already
                    .checked_add(u128::from(*amount))
                    .ok_or(EnactError::Overflow)?;
                // by design governance mint has no per period or total cap and may issue any amount
                let mut account = self.account(&addr);
                account.balance = account
                    .balance
                    .checked_add(*amount)
                    .ok_or(EnactError::Overflow)?;
                let supply = self
                    .total_supply()
                    .checked_add(*amount)
                    .ok_or(EnactError::Overflow)?;
                self.set_account(&addr, &account);
                self.set_total_supply(supply);
                self.set_gov_minted_in_period(period, after_period);
                self.record_mint_event(&addr, *amount);
                self.record_side_event(SideEvent::Mint {
                    to: addr,
                    amount: *amount,
                });
                Ok(())
            }
            Action::Parameter { key, value } => {
                self.apply_parameter(key, value, now)?;
                self.record_side_event(SideEvent::Parameter {
                    key: key.clone(),
                    value: value.clone(),
                });
                Ok(())
            }
            Action::Spend { from, to, amount } => {
                let to_addr = id_bytes_to_address(to).ok_or(EnactError::BadAddress)?;
                let from_id = id_from_slice(from).ok_or(EnactError::BadAddress)?;
                if from_id == sha3::sha3_256(b"qtv/gov/grants") {
                    let grants = grants_address();
                    let mut pot = self.account(&grants);
                    if pot.balance < *amount {
                        return Err(EnactError::BadValue);
                    }
                    pot.balance -= *amount;
                    self.set_account(&grants, &pot);
                } else if from_id == stake_singleton_key(STAKE_TREASURY_TAG) {
                    let treasury = self.stake_treasury();
                    if treasury < *amount {
                        return Err(EnactError::BadValue);
                    }
                    self.set_stake_treasury(treasury - *amount);
                } else {
                    return Err(EnactError::BadAddress);
                }
                let mut account = self.account(&to_addr);
                account.balance = account.balance.saturating_add(*amount);
                self.set_account(&to_addr, &account);
                let source = if from_id == sha3::sha3_256(b"qtv/gov/grants") {
                    "gov/grants".to_string()
                } else {
                    "stake/treasury".to_string()
                };
                self.record_side_event(SideEvent::Spend {
                    source,
                    to: to_addr,
                    amount: *amount,
                });
                Ok(())
            }
            Action::Blacklist { target } => {
                if let Some(id) = id_from_slice(target) {
                    self.set_gov_blacklisted(&id);
                    if let Some(addr) = id_bytes_to_address(&id) {
                        self.record_side_event(SideEvent::Blacklist { target: addr });
                    }
                }
                Ok(())
            }
            Action::FreezeRecovery {
                victim,
                seizures,
                scope,
            } => {
                let victim_addr = id_bytes_to_address(victim).ok_or(EnactError::BadAddress)?;
                let mut recovered = 0u64;
                for seizure in seizures {
                    if let Some(from_addr) = id_bytes_to_address(&seizure.from) {
                        let mut from = self.account(&from_addr);
                        let mut take = from.balance.min(seizure.amount);
                        from.balance -= take;
                        self.set_account(&from_addr, &from);
                        let remaining = seizure.amount - take;
                        if remaining > 0 {
                            if let Some(from_id) = id_from_slice(&seizure.from) {
                                if self.is_frozen_id(&from_id) {
                                    if let Some(bond) = self.stake_bond(&from_id) {
                                        let from_bond = bond.amount.min(remaining);
                                        if from_bond > 0 {
                                            let residue = bond.amount - from_bond;
                                            self.clear_stake_bond(&from_id);
                                            self.debit_staked(bond.amount);
                                            if residue > 0 {
                                                let mut holder = self.account(&from_addr);
                                                holder.balance =
                                                    holder.balance.saturating_add(residue);
                                                self.set_account(&from_addr, &holder);
                                            }
                                            take = take.saturating_add(from_bond);
                                        }
                                    }
                                    let still = seizure.amount.saturating_sub(take);
                                    if still > 0 {
                                        if let Some(mut lock) = self.gov_lock(&from_id) {
                                            let from_lock = lock.amount.min(still);
                                            if from_lock > 0 {
                                                lock.amount -= from_lock;
                                                if lock.amount == 0 {
                                                    self.clear_gov_lock(&from_id);
                                                } else {
                                                    self.set_gov_lock(&from_id, &lock);
                                                }
                                                self.set_gov_total_locked(
                                                    self.gov_total_locked()
                                                        .saturating_sub(u128::from(from_lock)),
                                                );
                                                take = take.saturating_add(from_lock);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        recovered = recovered.saturating_add(take);
                        self.record_side_event(SideEvent::RecoverySeizure {
                            victim: victim_addr.clone(),
                            from: from_addr,
                            amount: take,
                            scope: *scope,
                        });
                    }
                }
                let mut account = self.account(&victim_addr);
                account.balance = account.balance.saturating_add(recovered);
                self.set_account(&victim_addr, &account);
                self.record_side_event(SideEvent::RecoveryCredit {
                    victim: victim_addr,
                    amount: recovered,
                    scope: *scope,
                });
                let handled: Vec<[u8; 32]> = seizures
                    .iter()
                    .filter_map(|seizure| <[u8; 32]>::try_from(seizure.from.as_slice()).ok())
                    .collect();
                self.guardian_freeze_forget(&handled);
                Ok(())
            }
            Action::Freeze { targets } => {
                let mut handled: Vec<[u8; 32]> = Vec::new();
                for target in targets {
                    if let Some(id) = id_from_slice(target) {
                        self.set_frozen(&id);
                        handled.push(id);
                        if let Some(addr) = id_bytes_to_address(&id) {
                            self.record_side_event(SideEvent::Freeze { target: addr });
                        }
                    }
                }
                self.guardian_freeze_forget(&handled);
                Ok(())
            }
            Action::Unfreeze { targets } => {
                let mut handled: Vec<[u8; 32]> = Vec::new();
                for target in targets {
                    if let Some(id) = id_from_slice(target) {
                        self.clear_frozen(&id);
                        handled.push(id);
                        if let Some(addr) = id_bytes_to_address(&id) {
                            self.record_side_event(SideEvent::Unfreeze { target: addr });
                        }
                    }
                }
                self.guardian_freeze_forget(&handled);
                Ok(())
            }
            Action::BridgeMigration { vault } => {
                if !self.bridge_is_frozen() {
                    return Err(EnactError::BridgeNotFrozen);
                }
                let vault_id = id_from_slice(vault).ok_or(EnactError::BadAddress)?;
                if let Some(old_vault) = self.bridge_pool_vault() {
                    if old_vault != vault_id {
                        for asset_id in self.bridge_asset_ids() {
                            let held = self.bridge_vault_custody(&old_vault, &asset_id);
                            if held == 0 {
                                continue;
                            }
                            self.set_bridge_vault_custody(&old_vault, &asset_id, 0);
                            let carried = self
                                .bridge_vault_custody(&vault_id, &asset_id)
                                .saturating_add(held);
                            self.set_bridge_vault_custody(&vault_id, &asset_id, carried);
                        }
                    }
                }
                self.set_bridge_pool_vault(&vault_id);
                if let Some(addr) = id_bytes_to_address(&vault_id) {
                    self.record_side_event(SideEvent::BridgeMigration { vault: addr });
                }
                Ok(())
            }
            Action::BridgeUnfreeze => {
                self.gov_unfreeze_bridge(now)?;
                self.record_side_event(SideEvent::BridgeUnfreeze);
                Ok(())
            }
            Action::GuardianRotate { set } => {
                if !set.well_formed() {
                    return Err(EnactError::BadValue);
                }
                self.set_guardian_set(set);
                self.record_side_event(SideEvent::GuardianRotate {
                    size: set.members.len() as u32,
                    threshold: set.threshold,
                });
                Ok(())
            }
            Action::CommitteeRotate { rotation } => {
                if rotation.threshold < 2 {
                    return Err(EnactError::BadValue);
                }
                let mut operators: Vec<(u32, Vec<u8>)> =
                    Vec::with_capacity(rotation.operators.len());
                for claim in &rotation.operators {
                    if operators.iter().any(|(id, _)| *id == claim.operator_id) {
                        return Err(EnactError::BadValue);
                    }
                    if operators.iter().any(|(_, key)| *key == claim.public_key) {
                        return Err(EnactError::BadValue);
                    }
                    if !crate::bridge::operator_pop_ok(
                        claim.operator_id,
                        &claim.public_key,
                        &claim.pop,
                        chain_id,
                    ) {
                        return Err(EnactError::BadValue);
                    }
                    operators.push((claim.operator_id, claim.public_key.clone()));
                }
                if (rotation.threshold as usize) > operators.len() {
                    return Err(EnactError::BadValue);
                }
                if (rotation.threshold as usize) * 3 <= operators.len() * 2 {
                    return Err(EnactError::BadValue);
                }
                let committee_size = operators.len() as u32;
                self.seed_bridge_operator_set(&crate::bridge::OperatorSet::new(
                    operators,
                    rotation.threshold,
                ));
                self.record_side_event(SideEvent::CommitteeRotate {
                    operators: committee_size,
                    threshold: rotation.threshold,
                });
                Ok(())
            }
            Action::OperatorRevoke { operator_id } => {
                let mut set = self.bridge_operator_set().ok_or(EnactError::NoCommittee)?;
                if !set.revoke(*operator_id) {
                    return Err(EnactError::BadValue);
                }
                self.seed_bridge_operator_set(&set);
                self.record_side_event(SideEvent::OperatorRevoke {
                    operator_id: *operator_id,
                });
                Ok(())
            }
            Action::AssetRegister {
                asset_id,
                cap,
                epoch_cap,
                requires_stark,
            } => {
                if *cap == 0 || *epoch_cap == 0 {
                    return Err(EnactError::BadValue);
                }
                if *requires_stark {
                    return Err(EnactError::BadValue);
                }
                self.register_bridged_asset(asset_id, *cap, *epoch_cap, *requires_stark);
                self.record_side_event(SideEvent::AssetRegister {
                    asset_id: *asset_id,
                    cap: *cap,
                    epoch_cap: *epoch_cap,
                    requires_stark: *requires_stark,
                });
                Ok(())
            }
            Action::BridgeAnchorSet { corridor, anchor } => {
                let _ = (corridor, anchor);
                Err(EnactError::BadValue)
            }
            Action::EpochAdvance => {
                let next = self
                    .bridge_epoch()
                    .checked_add(1)
                    .ok_or(EnactError::BadValue)?;
                self.set_bridge_epoch(next);
                self.record_side_event(SideEvent::EpochAdvance { epoch: next });
                Ok(())
            }
            Action::Activate { feature, version } => {
                if feature.is_empty() || *version <= self.feature_version(feature) {
                    return Err(EnactError::BadValue);
                }
                self.set_feature_version(feature, *version);
                self.record_side_event(SideEvent::Activate {
                    feature: feature.clone(),
                    version: *version,
                });
                Ok(())
            }
        }
    }

    pub fn guardian_enact_nonce(&self) -> u64 {
        self.trie
            .get(&stake_singleton_key(GUARDIAN_ENACT_NONCE_TAG))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical guardian enact nonce"))
            .unwrap_or(0)
    }

    fn set_guardian_enact_nonce(&mut self, nonce: u64) {
        let key = stake_singleton_key(GUARDIAN_ENACT_NONCE_TAG);
        self.write_leaf(key, to_bytes(&nonce));
    }

    pub fn guardian_enact_bridge_action(
        &mut self,
        action: &Action,
        enact_nonce: u64,
        now: u64,
        _chain_id: u64,
    ) -> bool {
        if self.guardian_enact_nonce() != enact_nonce {
            return false;
        }
        if !matches!(action, Action::BridgeAnchorSet { .. }) {
            return false;
        }
        if self.guardian_pending_enact().is_some() {
            return false;
        }
        let effective_at = now.saturating_add(GUARDIAN_ENACT_DELAY_SECONDS);
        let mut payload = effective_at.to_le_bytes().to_vec();
        payload.extend_from_slice(&to_bytes(action));
        self.write_leaf(stake_singleton_key(GUARDIAN_PENDING_ENACT_TAG), payload);
        self.set_guardian_enact_nonce(enact_nonce.saturating_add(1));
        true
    }

    pub fn guardian_pending_enact(&self) -> Option<(u64, Vec<u8>)> {
        self.trie
            .get(&stake_singleton_key(GUARDIAN_PENDING_ENACT_TAG))
            .filter(|bytes| bytes.len() > 8)
            .map(|bytes| {
                let mut when = [0u8; 8];
                when.copy_from_slice(&bytes[..8]);
                (u64::from_le_bytes(when), bytes[8..].to_vec())
            })
    }

    fn clear_guardian_pending_enact(&mut self) {
        self.write_leaf(stake_singleton_key(GUARDIAN_PENDING_ENACT_TAG), Vec::new());
    }

    pub fn guardian_apply_due_enact(&mut self, now: u64) {
        let Some((effective_at, action_bytes)) = self.guardian_pending_enact() else {
            return;
        };
        if now < effective_at {
            return;
        }
        self.clear_guardian_pending_enact();
        if self.bridge_freeze().is_some() {
            return;
        }
        let mut decoder = Decoder::new(&action_bytes);
        if let Ok(action) = Action::decode(&mut decoder) {
            if decoder.remaining() == 0 && matches!(action, Action::BridgeAnchorSet { .. }) {
                let _ = self.execute_action(&action, now, 0);
            }
        }
    }

    pub fn feature_version(&self, feature: &[u8]) -> u64 {
        self.trie
            .get(&feature_gate_key(feature))
            .filter(|bytes| !bytes.is_empty())
            .map(|bytes| from_bytes(bytes).expect("state holds a canonical feature version"))
            .unwrap_or(0)
    }

    pub fn feature_active(&self, feature: &[u8]) -> bool {
        self.feature_version(feature) > 0
    }

    fn set_feature_version(&mut self, feature: &[u8], version: u64) {
        self.write_leaf(feature_gate_key(feature), to_bytes(&version));
    }

    pub fn seed_feature_version(&mut self, feature: &[u8], version: u64) -> (Key, Vec<u8>) {
        let key = feature_gate_key(feature);
        let bytes = to_bytes(&version);
        self.write_leaf(key, bytes.clone());
        (key, bytes)
    }

    fn apply_parameter(&mut self, key: &[u8], value: &[u8], now: u64) -> Result<(), EnactError> {
        match key {
            b"price" => {
                self.set_stake_price(u128_from_le(value).ok_or(EnactError::BadValue)?);
                Ok(())
            }
            b"mainnet_start" => {
                let day = u64_from_le(value).ok_or(EnactError::BadValue)?;
                if self.stake_mainnet_start() != u64::MAX {
                    return Err(EnactError::BadValue);
                }
                if day < now / 86_400 {
                    return Err(EnactError::BadValue);
                }
                self.set_stake_mainnet_start(day);
                self.set_session_meter(&SessionMeter::new(day));
                Ok(())
            }
            b"bridge_gateway" => {
                let gateway = id_from_slice(value).ok_or(EnactError::BadValue)?;
                self.set_bridge_gateway(&gateway);
                Ok(())
            }
            b"bridge_exits" => {
                let enabled = match value {
                    [0] => false,
                    [1] => true,
                    _ => return Err(EnactError::BadValue),
                };
                self.set_bridge_exits_enabled(enabled);
                Ok(())
            }
            b"bridge_payout_cap" => {
                let cap = u128_from_le(value).ok_or(EnactError::BadValue)?;
                let ceiling = self
                    .bridge_asset_ids()
                    .iter()
                    .filter_map(|id| self.bridged_asset(id))
                    .fold(0u128, |sum, asset| sum.saturating_add(asset.epoch_cap));
                if cap > ceiling {
                    return Err(EnactError::BadValue);
                }
                self.set_bridge_payout_cap(cap);
                Ok(())
            }
            b"gov_deposit" => {
                if value.len() != 9 {
                    return Err(EnactError::BadValue);
                }
                let track =
                    qtv_governance::Track::from_code(value[0]).ok_or(EnactError::BadValue)?;
                let mut amount = [0u8; 8];
                amount.copy_from_slice(&value[1..9]);
                let amount = u64::from_le_bytes(amount);
                let (floor, ceiling) = qtv_governance::gov_deposit_bounds(self.total_supply());
                if amount < floor || amount > ceiling {
                    return Err(EnactError::BadValue);
                }
                self.set_gov_track_deposit(track, amount);
                Ok(())
            }
            _ => Err(EnactError::UnknownParameter),
        }
    }

    pub fn gov_release(&mut self, voter: &str, now: u64) -> u64 {
        let voter_id = match address_id(voter) {
            Some(id) => id,
            None => return 0,
        };
        let lock = match self.gov_lock(&voter_id) {
            Some(lock) if lock.withdrawable(now) => lock,
            _ => return 0,
        };
        self.clear_gov_lock(&voter_id);
        let locked = self.gov_total_locked();
        self.set_gov_total_locked(locked.saturating_sub(lock.amount as u128));
        let mut account = self.account(voter);
        account.balance = account.balance.saturating_add(lock.amount);
        self.set_account(voter, &account);
        lock.amount
    }

    pub fn bond(&mut self, address: &str, amount: u64, day: u64) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return false;
        }
        let mut account = self.account(address);
        if account.balance < amount {
            return false;
        }
        let existing = self.stake_bond(&id).map(|b| b.amount).unwrap_or(0);
        let total = match existing.checked_add(amount) {
            Some(total) => total,
            None => return false,
        };
        if !qtv_staking::eligible(total) {
            return false;
        }
        account.balance -= amount;
        self.set_account(address, &account);
        let mut bond = self.stake_bond(&id).unwrap_or(Bond {
            amount: 0,
            bonded_at_day: day,
            exit_requested_at: None,
            active_amount: 0,
            raised_at_height: 0,
        });
        bond.bonded_at_day = day;
        bond.rejoin(self.execution_height, self.heights_per_epoch);
        bond.raise_to(total, self.execution_height, self.heights_per_epoch);
        self.set_stake_bond(&id, &bond);
        self.credit_staked(amount);
        true
    }

    pub fn bond_admissible(&self, address: &str, amount: u64, fee: u64) -> bool {
        let Some(id) = address_id(address) else {
            return false;
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return false;
        }
        let Some(debit) = amount.checked_add(fee) else {
            return false;
        };
        if self.account(address).balance < debit {
            return false;
        }
        let existing = self.stake_bond(&id).map(|b| b.amount).unwrap_or(0);
        existing
            .checked_add(amount)
            .is_some_and(qtv_staking::eligible)
    }

    pub fn request_exit_admissible(&self, address: &str, fee: u64, now_day: u64) -> bool {
        let Some(id) = address_id(address) else {
            return false;
        };
        matches!(
            self.stake_bond(&id),
            Some(bond) if bond.exit_requested_at.is_none() && bond.can_request_exit(now_day)
        ) && !self.exit_vote_locked(&id, now_day)
            && self.account(address).balance >= fee
    }

    pub fn withdraw_admissible(&self, address: &str, fee: u64, now_day: u64) -> bool {
        let Some(id) = address_id(address) else {
            return false;
        };
        matches!(self.stake_bond(&id), Some(bond) if bond.can_withdraw(now_day))
            && self.account(address).balance >= fee
    }

    pub fn bridge_freeze_admissible(&self, caller: &str, fee: u64, now: u64) -> bool {
        let Some(id) = address_id(caller) else {
            return false;
        };
        if self.is_gov_blacklisted(&id) || self.bridge_freeze().is_some() {
            return false;
        }
        if let Some(last) = self.bridge_last_lift() {
            if now < last.saturating_add(qtv_governance::BRIDGE_FREEZE_COOLDOWN) {
                return false;
            }
        }
        if self.bridge_freezer_resting(&id, now) {
            return false;
        }
        fee.checked_add(qtv_governance::BRIDGE_FREEZE_BOND)
            .is_some_and(|debit| self.account(caller).balance >= debit)
    }

    pub fn bridge_unfreeze_admissible(&self, caller: &str, fee: u64) -> bool {
        let Some(id) = address_id(caller) else {
            return false;
        };
        matches!(self.bridge_freeze(), Some(record) if record.who == id)
            && self.account(caller).balance >= fee
    }

    pub fn bond_with_fee(&mut self, address: &str, amount: u64, fee: u64, day: u64) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        if self.is_stake_banned(&id) || self.is_gov_blacklisted(&id) {
            return false;
        }
        let debit = match amount.checked_add(fee) {
            Some(debit) => debit,
            None => return false,
        };
        let mut account = self.account(address);
        if account.balance < debit {
            return false;
        }
        let existing = self.stake_bond(&id).map(|b| b.amount).unwrap_or(0);
        let total = match existing.checked_add(amount) {
            Some(total) => total,
            None => return false,
        };
        if !qtv_staking::eligible(total) {
            return false;
        }
        account.balance -= debit;
        account.nonce += 1;
        self.set_account(address, &account);
        self.collect_fee(fee);
        let mut bond = self.stake_bond(&id).unwrap_or(Bond {
            amount: 0,
            bonded_at_day: day,
            exit_requested_at: None,
            active_amount: 0,
            raised_at_height: 0,
        });
        bond.bonded_at_day = day;
        bond.rejoin(self.execution_height, self.heights_per_epoch);
        bond.raise_to(total, self.execution_height, self.heights_per_epoch);
        self.set_stake_bond(&id, &bond);
        self.credit_staked(amount);
        self.record_bond_event(address, amount, fee);
        self.record_side_event(SideEvent::Bond {
            validator: address.to_string(),
            amount,
            fee,
        });
        true
    }

    pub fn slash_stake(&mut self, address: &str, fault: qtv_staking::Fault) -> u64 {
        let id = match address_id(address) {
            Some(id) => id,
            None => return 0,
        };
        let bond = match self.stake_bond(&id) {
            Some(bond) => bond,
            None => return 0,
        };
        let taken = qtv_staking::slash(bond.amount, fault).min(bond.amount);
        let treasury = self.stake_treasury().saturating_add(taken);
        self.set_stake_treasury(treasury);
        self.debit_staked(bond.amount);
        let residue = bond.amount - taken;
        if residue > 0 {
            let mut account = self.account(address);
            account.balance = account.balance.saturating_add(residue);
            self.set_account(address, &account);
        }
        if taken > 0 {
            self.record_slash_event(address, taken);
            self.record_side_event(SideEvent::Slash {
                validator: address.to_string(),
                amount: taken,
                disposition: SLASH_DISPOSITION_TREASURY,
            });
        }
        self.clear_stake_bond(&id);
        self.set_stake_banned(&id);
        let forfeited = self.stake_rewards_outstanding(&id);
        if forfeited > 0 {
            self.set_stake_treasury(self.stake_treasury().saturating_add(forfeited));
        }
        self.clear_stake_rewards(&id);
        taken
    }

    fn exit_vote_locked(&self, id: &[u8; 32], now_day: u64) -> bool {
        self.gov_lock(id)
            .is_some_and(|lock| lock.amount > 0 && lock.until > now_day.saturating_mul(86_400))
    }

    pub fn request_stake_exit(&mut self, address: &str, now_day: u64) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        let mut bond = match self.stake_bond(&id) {
            Some(bond) => bond,
            None => return false,
        };
        if self.exit_vote_locked(&id, now_day) {
            return false;
        }
        let height = self.execution_height();
        if bond.request_exit_at(now_day, height, self.heights_per_epoch) {
            self.set_stake_bond(&id, &bond);
            true
        } else {
            false
        }
    }

    pub fn stake_payee(&self, id: &[u8; 32]) -> Option<[u8; 32]> {
        self.trie
            .get(&stake_payee_key(id))
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    }

    pub fn designate_stake_payee_with_fee(
        &mut self,
        address: &str,
        payee: &[u8; 32],
        fee: u64,
    ) -> bool {
        let Some(id) = address_id(address) else {
            return false;
        };
        if self.stake_payee(&id).is_some() || *payee == [0u8; 32] {
            return false;
        }
        let mut account = self.account(address);
        if account.balance < fee {
            return false;
        }
        account.balance -= fee;
        account.nonce += 1;
        self.set_account(address, &account);
        self.collect_fee(fee);
        self.write_leaf(stake_payee_key(&id), payee.to_vec());
        true
    }

    pub fn withdraw_stake(&mut self, address: &str, now_day: u64) -> bool {
        let id = match address_id(address) {
            Some(id) => id,
            None => return false,
        };
        let bond = match self.stake_bond(&id) {
            Some(bond) if bond.can_withdraw(now_day) => bond,
            _ => return false,
        };
        self.clear_stake_bond(&id);
        self.debit_staked(bond.amount);
        let payee = self
            .stake_payee(&id)
            .and_then(|payee| id_bytes_to_address(&payee))
            .unwrap_or_else(|| address.to_string());
        let mut account = self.account(&payee);
        account.balance = account.balance.saturating_add(bond.amount);
        self.set_account(&payee, &account);
        self.record_unbond_event(address, bond.amount);
        self.record_side_event(SideEvent::Unbond {
            validator: address.to_string(),
            amount: bond.amount,
        });
        true
    }
}

#[cfg(test)]
mod stake_state_tests {
    use super::*;

    const TEST_CHAIN: u64 = qtv_tx::LOCAL_CHAIN_ID;

    fn gov_addr(tag: u8) -> String {
        qtv_idfmt::render_address(&[tag; 32]).unwrap()
    }

    fn fund(l: &mut Ledger, address: &str, amount: u64) {
        l.set_account(address, &Account::funded(amount, 1, vec![]));
    }

    fn operator_claim(index: u64, operator_id: u32) -> qtv_governance::OperatorClaim {
        let mut seed = [0u8; 32];
        seed[..8].copy_from_slice(&index.to_le_bytes());
        let (pk, sk) = qtv_crypto::ml_dsa::keygen(&seed);
        let pop = qtv_crypto::ml_dsa::sign(
            &sk,
            &crate::bridge::operator_pop_challenge(operator_id, &pk, TEST_CHAIN),
            crate::bridge::POP_DOMAIN,
            &[0u8; 32],
        )
        .expect("the pop challenge stays within the length bound")
        .to_vec();
        qtv_governance::OperatorClaim {
            operator_id,
            public_key: pk.to_vec(),
            pop,
        }
    }

    #[test]
    fn an_outsider_bond_does_not_change_what_the_roster_is_paid() {
        let paid = |with_outsider: bool| {
            let mut l = Ledger::new();
            let v1 = [1u8; 32];
            let v2 = [2u8; 32];
            let outsider = [9u8; 32];
            let a1 = qtv_idfmt::render_address(&v1).unwrap();
            let a2 = qtv_idfmt::render_address(&v2).unwrap();
            let ao = qtv_idfmt::render_address(&outsider).unwrap();
            l.seed_validator_set(&[v1, v2]);
            l.seed_stake_pool(700_000 * 1_000_000);
            l.credit_supply(700_000 * 1_000_000);
            l.seed_validator_bond(&a1, 3_000 * 1_000_000);
            l.seed_validator_bond(&a2, 2_000 * 1_000_000);
            if with_outsider {
                l.seed_validator_bond(&ao, 30_000 * 1_000_000);
            }
            l.set_stake_mainnet_start(0);
            l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
            l.settle_session(400, 1);
            l.stake_rewards_outstanding(&v1)
        };
        assert!(paid(false) > 0, "the roster is paid at all");
        assert_eq!(
            paid(false),
            paid(true),
            "a bond from outside the roster must not move what a validator is paid"
        );
    }

    #[test]
    fn a_non_roster_bond_does_not_dilute_the_roster_reward_split() {
        let mut l = Ledger::new();
        let v1 = [1u8; 32];
        let v2 = [2u8; 32];
        let outsider = [9u8; 32];
        let a1 = qtv_idfmt::render_address(&v1).unwrap();
        let a2 = qtv_idfmt::render_address(&v2).unwrap();
        let ao = qtv_idfmt::render_address(&outsider).unwrap();
        l.seed_validator_set(&[v1, v2]);
        l.seed_validator_bond(&a1, 3_000);
        l.seed_validator_bond(&a2, 2_000);
        l.seed_validator_bond(&ao, 30_000);
        assert_eq!(l.total_staked(), 35_000, "total staked counts every bond");
        assert_eq!(
            l.roster_reward_denominator(),
            5_000,
            "the reward split counts only the roster stake so an outsider cannot dilute it"
        );
    }

    #[test]
    fn a_duplicated_genesis_validator_is_recorded_once() {
        let mut l = Ledger::new();
        let a = [1u8; 32];
        let b = [2u8; 32];
        l.seed_validator_set(&[a, b, a]);
        assert_eq!(
            l.validator_ids(),
            vec![a, b],
            "a repeated validator id is recorded once so it cannot accrue twice"
        );
    }

    #[test]
    fn a_contract_far_past_the_old_size_ceiling_is_still_callable() {
        let code =
            qtv_vm::asm::assemble("LDI r1, 88\nMLOAD r0, r1\nLDI r2, 1024\nSSTORE r2, r0\nHALT")
                .expect("the program assembles");
        let selector = [4u8, 4, 4, 4];
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![0],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );
        let mut l = Ledger::new();
        let contract_id = [90u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(&contract_id, &container.canonical_bytes());

        let entries = 300_000u64;
        for i in 0..entries {
            let mut slot = [0u8; 32];
            slot[..8].copy_from_slice(&i.to_be_bytes());
            l.set_contract_slot(&contract_id, &slot, i + 1);
        }
        assert_eq!(
            l.contract_storage(&contract_id).len() as u64,
            entries,
            "every seeded slot is present"
        );

        let caller = qtv_idfmt::render_address(&[11u8; 32]).unwrap();
        assert!(
            l.call_contract(&caller, &contract, selector, &[], 0, 400_000, 0, None, 0),
            "a contract holding {entries} entries must still be callable"
        );
    }

    #[test]
    fn guardians_cannot_lift_a_governance_freeze_by_refreezing_it() {
        let mut l = Ledger::new();
        let target = [91u8; 32];
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            2,
        ));

        l.set_frozen(&target);
        l.guardian_freeze_forget(&[target]);
        assert!(l.is_frozen_id(&target), "governance froze it");

        let epoch = l.guardian_freeze_epoch();
        let took = l.guardian_freeze(epoch, &[target], &[[1u8; 32], [2u8; 32]], 1_000);
        assert!(
            !took,
            "guardians must not freeze over a freeze they did not place"
        );

        l.guardian_expire(1_000 + 30 * 86_400);
        assert!(
            l.is_frozen_id(&target),
            "the voted freeze must outlive any guardian window"
        );
    }

    #[test]
    fn a_frozen_issuers_asset_cannot_be_moved_by_any_contract() {
        let mut l = Ledger::new();
        let issuer = [0x5Eu8; 32];
        let asset = asset_id_of(&issuer);

        assert!(
            !l.asset_issuer_is_stopped(&asset),
            "nothing is stopped to begin with"
        );

        l.set_frozen(&issuer);
        assert!(
            l.asset_issuer_is_stopped(&asset),
            "freezing the issuer must stop its asset wherever it sits"
        );

        l.clear_frozen(&issuer);
        assert!(
            !l.asset_issuer_is_stopped(&asset),
            "clearing the freeze must release the asset"
        );

        l.set_gov_blacklisted(&issuer);
        l.set_frozen(&issuer);
        l.clear_frozen(&issuer);
        assert!(
            l.asset_issuer_is_stopped(&asset),
            "a blacklist must survive a freeze being lifted"
        );
    }

    #[test]
    fn every_side_event_survives_a_round_trip_through_its_encoding() {
        let all = vec![
            SideEvent::GovPropose {
                referendum: 7,
                proposer: "Q1PROPOSER".to_string(),
                track: 3,
                action: "asset_register",
                deposit: 1_000,
            },
            SideEvent::GovVote {
                referendum: 7,
                voter: "Q1VOTER".to_string(),
                aye: true,
                conviction: 2,
                stake: 5_000,
            },
            SideEvent::GovTally {
                referendum: 7,
                status: "approved",
                aye_stake: u128::MAX,
                nay_stake: 0,
            },
            SideEvent::GovEnact {
                referendum: 7,
                action: "unfreeze",
                proposal_hash: [9u8; 32],
            },
            SideEvent::Mint {
                to: "Q1TO".to_string(),
                amount: 42,
            },
            SideEvent::Spend {
                source: "Q1SRC".to_string(),
                to: "Q1DST".to_string(),
                amount: 43,
            },
            SideEvent::Parameter {
                key: vec![1, 2, 3],
                value: Vec::new(),
            },
            SideEvent::Blacklist {
                target: "Q1BAD".to_string(),
            },
            SideEvent::Freeze {
                target: "Q1FROZEN".to_string(),
            },
            SideEvent::Unfreeze {
                target: "Q1THAWED".to_string(),
            },
            SideEvent::RecoverySeizure {
                victim: "Q1VICTIM".to_string(),
                from: "Q1FROM".to_string(),
                amount: 44,
                scope: [3u8; 32],
            },
            SideEvent::RecoveryCredit {
                victim: "Q1VICTIM".to_string(),
                amount: 45,
                scope: [4u8; 32],
            },
            SideEvent::GuardianFreeze {
                target: "Q1HELD".to_string(),
                bound: 99,
            },
            SideEvent::GuardianRotate {
                size: 7,
                threshold: 4,
            },
            SideEvent::CommitteeRotate {
                operators: 9,
                threshold: 5,
            },
            SideEvent::OperatorRevoke { operator_id: 11 },
            SideEvent::AssetRegister {
                asset_id: [6u8; 16],
                cap: u128::MAX,
                epoch_cap: 1,
                requires_stark: true,
            },
            SideEvent::EpochAdvance { epoch: 12 },
            SideEvent::Activate {
                feature: b"qtv/feature".to_vec(),
                version: 2,
            },
            SideEvent::BridgeMigration {
                vault: "Q1VAULT".to_string(),
            },
            SideEvent::BridgeUnfreeze,
            SideEvent::Bond {
                validator: "Q1VAL".to_string(),
                amount: 100,
                fee: 5,
            },
            SideEvent::Unbond {
                validator: "Q1VAL".to_string(),
                amount: 100,
            },
            SideEvent::Slash {
                validator: "Q1VAL".to_string(),
                amount: 50,
                disposition: SLASH_DISPOSITION_TREASURY,
            },
            SideEvent::Reward {
                validator: "Q1VAL".to_string(),
                amount: 3,
            },
            SideEvent::RewardClaim {
                validator: "Q1VAL".to_string(),
                amount: 3,
            },
            SideEvent::ContractTransfer {
                contract: "Q1CONTRACT".to_string(),
                to: "Q1HOLDER".to_string(),
                amount: 8,
            },
            SideEvent::BridgeMint {
                asset_id: [1u8; 16],
                recipient: [2u8; 32],
                amount: 77,
            },
            SideEvent::BridgeBurn {
                asset_id: [1u8; 16],
                holder: [2u8; 32],
                amount: 78,
                destination: [3u8; 32],
                chain_id: 5,
                burn_ref: [4u8; 32],
            },
            SideEvent::BridgeSettle {
                asset_id: [1u8; 16],
                beneficiary: [2u8; 32],
                amount: 79,
                burn_ref: [4u8; 32],
            },
            SideEvent::BridgeSlash {
                asset_id: [1u8; 16],
                beneficiary: [2u8; 32],
                amount: 80,
                burn_ref: [4u8; 32],
            },
            SideEvent::CallFailed {
                tx: "QTX1".to_string(),
                contract: "Q1C".to_string(),
                selector: [1, 2, 3, 4],
                rule: 8,
                line: 21,
            },
        ];

        for event in &all {
            let decoded = SideEvent::decode(&event.encode())
                .unwrap_or_else(|| panic!("{} must decode", event.kind()));
            assert_eq!(decoded, *event, "{} did not return exactly", event.kind());
        }

        for event in &all {
            match event {
                SideEvent::GovPropose { .. }
                | SideEvent::GovVote { .. }
                | SideEvent::GovTally { .. }
                | SideEvent::GovEnact { .. }
                | SideEvent::Mint { .. }
                | SideEvent::Spend { .. }
                | SideEvent::Parameter { .. }
                | SideEvent::Blacklist { .. }
                | SideEvent::Freeze { .. }
                | SideEvent::Unfreeze { .. }
                | SideEvent::RecoverySeizure { .. }
                | SideEvent::RecoveryCredit { .. }
                | SideEvent::GuardianFreeze { .. }
                | SideEvent::GuardianRotate { .. }
                | SideEvent::CommitteeRotate { .. }
                | SideEvent::OperatorRevoke { .. }
                | SideEvent::AssetRegister { .. }
                | SideEvent::EpochAdvance { .. }
                | SideEvent::Activate { .. }
                | SideEvent::BridgeMigration { .. }
                | SideEvent::BridgeUnfreeze
                | SideEvent::Bond { .. }
                | SideEvent::Unbond { .. }
                | SideEvent::Slash { .. }
                | SideEvent::Reward { .. }
                | SideEvent::RewardClaim { .. }
                | SideEvent::ContractTransfer { .. }
                | SideEvent::BridgeMint { .. }
                | SideEvent::BridgeBurn { .. }
                | SideEvent::BridgeSettle { .. }
                | SideEvent::BridgeSlash { .. }
                | SideEvent::CallFailed { .. } => {}
            }
        }

        assert!(
            SideEvent::decode(&[99u8]).is_none(),
            "an unknown tag must not decode"
        );
        let mut trailing = all[0].encode();
        trailing.push(0);
        assert!(
            SideEvent::decode(&trailing).is_none(),
            "a record with trailing bytes must not decode"
        );
    }

    #[test]
    fn a_block_event_survives_a_round_trip_through_its_encoding() {
        for event in [
            BlockEvent {
                contract: "Q1EXAMPLE".to_string(),
                selector: [0xDE, 0xAD, 0xBE, 0xEF],
                data: vec![1, 2, 3, 4, 5],
                tx: "Q1TX".to_string(),
            },
            BlockEvent {
                contract: String::new(),
                selector: [0, 0, 0, 0],
                data: Vec::new(),
                tx: String::new(),
            },
            BlockEvent::native([0x51, 0x58, 0x46, 0x52], vec![0xFF; 300]),
        ] {
            let decoded = BlockEvent::decode(&event.encode()).expect("decodes");
            assert_eq!(decoded, event, "an event must return exactly as it went in");
        }

        assert!(
            BlockEvent::decode(&[0xFF, 0xFF, 0xFF]).is_none(),
            "a truncated record must not decode into a half filled event"
        );
    }

    #[test]
    fn a_long_blacklist_does_not_change_what_moving_an_asset_costs() {
        let mut l = Ledger::new();
        let stopped: Vec<[u8; 32]> = (0u16..512)
            .map(|i| {
                let mut id = [0u8; 32];
                id[..2].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect();
        for id in &stopped {
            l.set_frozen(id);
        }

        for id in &stopped {
            assert!(
                l.asset_issuer_is_stopped(&asset_id_of(id)),
                "every stopped issuer must still be found in a long list"
            );
        }

        let never_stopped = [0xA7u8; 32];
        assert!(
            !l.asset_issuer_is_stopped(&asset_id_of(&never_stopped)),
            "an issuer that was never stopped must not be caught by a neighbour's entry"
        );

        l.clear_frozen(&stopped[100]);
        assert!(
            !l.asset_issuer_is_stopped(&asset_id_of(&stopped[100])),
            "clearing one freeze must release exactly that asset"
        );
        assert!(
            l.asset_issuer_is_stopped(&asset_id_of(&stopped[101])),
            "clearing one freeze must not release its neighbour"
        );
    }

    #[test]
    fn a_genesis_run_does_not_wipe_a_price_armed_before_it() {
        let mut l = Ledger::new();
        let id = [0x6Cu8; 32];
        let contract = qtv_idfmt::render_address(&id).unwrap();
        let selector = [7u8, 7, 7, 7];
        let code = qtv_vm::asm::assemble("HALT").expect("assembles");
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );
        l.set_contract_code(&id, &container.canonical_bytes());
        let caller = qtv_idfmt::render_address(&[13u8; 32]).unwrap();

        const ARMED: u64 = 5_000_000;
        l.arm_vm_meter(ARMED);
        let ran = l.call_contract(&caller, &contract, selector, &[], 0, 8_000_000, 0, None, 0);
        assert!(ran, "the call runs");
        assert!(
            l.last_vm_meter_used() >= ARMED,
            "a price armed before the call must survive it: armed {ARMED}, charged {}",
            l.last_vm_meter_used()
        );
    }

    #[test]
    fn one_slot_can_be_read_out_of_a_contract_too_large_to_enumerate() {
        let mut l = Ledger::new();
        let id = [0x7Au8; 32];
        let wanted = qtv_vm::abi::scalar_key(42);
        l.set_contract_slot(&id, &wanted, 4242);

        for i in 1_000u64..12_000 {
            l.set_contract_slot(&id, &qtv_vm::abi::scalar_key(i), i);
        }

        let address = qtv_idfmt::render_address(&id).unwrap();
        assert!(
            l.contract_storage_at_capped(&address).is_none(),
            "the contract is now too large to enumerate, which is the whole point"
        );
        assert_eq!(
            l.contract_slot(&id, &wanted),
            4242,
            "a targeted read of one slot must still work"
        );
    }

    #[test]
    fn the_rpc_storage_reader_sees_what_a_call_actually_wrote() {
        let mut l = Ledger::new();
        let id = [0x5Au8; 32];
        let address = qtv_idfmt::render_address(&id).unwrap();
        let slot = qtv_vm::abi::scalar_key(9);
        l.set_contract_slot(&id, &slot, 4242);

        let direct = l.contract_storage(&id);
        assert_eq!(direct.get(&slot), Some(&4242), "the slot is written");

        let over_rpc = l
            .contract_storage_at_capped(&address)
            .expect("under the cap");
        assert_eq!(
            over_rpc.get(&slot),
            Some(&4242),
            "the RPC reader must see the same slot the call wrote, not an empty map"
        );
        assert_eq!(over_rpc, direct, "both readers must agree");
    }

    #[test]
    fn a_native_call_cannot_forge_the_paying_asset() {
        let mut prog = String::new();
        for (slot, off) in [(0u64, 88u64), (1, 96), (2, 104), (3, 112), (4, 152)] {
            let key = 1024 + slot * 32;
            prog.push_str(&format!(
                "LDI r3, {slot}\nLDI r2, {}\nMSTORE r2, r3\n\
                 LDI r1, {off}\nMLOAD r0, r1\nLDI r2, {key}\nSSTORE r2, r0\n",
                key + 24
            ));
        }
        prog.push_str("HALT");
        let code = qtv_vm::asm::assemble(&prog).expect("the program assembles");
        let selector = [9u8, 9, 9, 9];
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![0, 1, 2, 3, 4],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );

        let mut l = Ledger::new();
        let contract = qtv_idfmt::render_address(&[80u8; 32]).unwrap();
        let contract_id = [80u8; 32];
        l.set_contract_code(&contract_id, &container.canonical_bytes());
        let caller = qtv_idfmt::render_address(&[9u8; 32]).unwrap();

        const ARG: u64 = 0x1234_5678_9abc_def0;
        let mut forged = vec![0u8; CONTRACT_CONTEXT_BYTES + 8];
        forged[88..120].copy_from_slice(&[0xAB; 32]);
        forged[CONTRACT_CONTEXT_BYTES..CONTRACT_CONTEXT_BYTES + 8]
            .copy_from_slice(&ARG.to_be_bytes());

        assert!(l.call_contract(&caller, &contract, selector, &forged, 0, 400_000, 0, None, 0));
        macro_rules! word {
            ($i:expr) => {
                l.contract_slot(&contract_id, &qtv_vm::abi::scalar_key($i))
            };
        }
        for i in 0..4 {
            assert_eq!(
                word!(i),
                0,
                "word {i} of the paying asset window must be zero for a native call, \
                 not the caller's forged bytes"
            );
        }
        assert_eq!(
            word!(4),
            ARG,
            "the caller's own arguments above the context must survive untouched"
        );
        let issuer = [0xBBu8; 32];
        assert!(l.call_contract(
            &caller,
            &contract,
            selector,
            &forged,
            0,
            400_000,
            0,
            Some(issuer),
            0
        ));
        for i in 0..4 {
            assert_eq!(
                word!(i),
                u64::from_be_bytes([0xBB; 8]),
                "word {i} of the paying asset window must be the real issuer"
            );
        }
        assert_eq!(word!(4), ARG, "the arguments are still the caller's own");
    }

    #[test]
    fn an_ordinary_call_can_never_reach_genesis() {
        let code =
            qtv_vm::asm::assemble("LDI r1, 0\nMLOAD r0, r1\nLDI r2, 1024\nSSTORE r2, r0\nHALT")
                .expect("the program assembles");
        let genesis = qtv_vm::container::selector(qtv_vm::container::GENESIS_SIGNATURE);
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector: genesis,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![0],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );
        let mut l = Ledger::new();
        let contract = qtv_idfmt::render_address(&[72u8; 32]).unwrap();
        let contract_id = [72u8; 32];
        l.set_contract_code(&contract_id, &container.canonical_bytes());
        let stranger = qtv_idfmt::render_address(&[5u8; 32]).unwrap();
        assert!(!l.call_contract(&stranger, &contract, genesis, &[], 0, 100_000, 0, None, 0));
        assert!(l.contract_storage(&contract_id).is_empty());
        let deployer = qtv_idfmt::render_address(&[9u8; 32]).unwrap();
        assert!(l.run_genesis(&deployer, &contract, &[], 0, 100_000, 0, None, 0));
        assert_eq!(
            l.contract_storage(&contract_id)
                .get(&qtv_vm::abi::scalar_key(0)),
            Some(&u64::from_be_bytes([9u8; 8]))
        );
    }

    #[test]
    fn a_contract_call_injects_the_trusted_caller_and_persists_storage() {
        let code =
            qtv_vm::asm::assemble("LDI r1, 0\nMLOAD r0, r1\nLDI r2, 1024\nSSTORE r2, r0\nHALT")
                .expect("the program assembles");
        let selector = [1u8, 2, 3, 4];
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![0],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );

        let mut l = Ledger::new();
        let contract = qtv_idfmt::render_address(&[70u8; 32]).unwrap();
        let contract_id = [70u8; 32];
        l.set_contract_code(&contract_id, &container.canonical_bytes());

        let caller = qtv_idfmt::render_address(&[9u8; 32]).unwrap();
        assert!(l.call_contract(&caller, &contract, selector, &[], 0, 100_000, 0, None, 0));
        let expected = u64::from_be_bytes([9u8; 8]);
        assert_eq!(
            l.contract_storage(&contract_id)
                .get(&qtv_vm::abi::scalar_key(0)),
            Some(&expected)
        );

        let empty = qtv_idfmt::render_address(&[71u8; 32]).unwrap();
        assert!(!l.call_contract(&caller, &empty, selector, &[], 0, 100_000, 0, None, 0));
    }

    fn asset_sender_container(selector: [u8; 4]) -> qtv_vm::container::Container {
        let code =
            qtv_vm::asm::assemble("LDI r1, 152\nLDI r2, 64\nLDI r3, 40\nSEND r1, r2, r3\nHALT")
                .expect("the program assembles");
        qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        )
    }

    #[test]
    fn a_contract_swaps_one_asset_in_for_another_out_and_both_conserve() {
        let selector = [1u8, 2, 3, 4];
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(
            &contract_id,
            &asset_sender_container(selector).canonical_bytes(),
        );

        let caller_id = [9u8; 32];
        let caller = qtv_idfmt::render_address(&caller_id).unwrap();
        let issuer_a = [0xA1u8; 32];
        let issuer_b = [0xB2u8; 32];
        let asset_a = asset_id_of(&issuer_a);
        let asset_b = asset_id_of(&issuer_b);
        l.set_asset_balance(&asset_a, &caller_id, 50);
        l.set_asset_balance(&asset_b, &contract_id, 100);

        let mut payload = vec![0u8; 152];
        payload.extend_from_slice(&issuer_b);
        payload.extend_from_slice(&caller_id);

        assert!(l.call_contract(
            &caller,
            &contract,
            selector,
            &payload,
            0,
            1_000_000,
            10,
            Some(issuer_a),
            0
        ));

        assert_eq!(l.asset_balance(&asset_a, &caller_id), 40);
        assert_eq!(l.asset_balance(&asset_a, &contract_id), 10);
        assert_eq!(l.asset_balance(&asset_b, &contract_id), 60);
        assert_eq!(l.asset_balance(&asset_b, &caller_id), 40);
        assert_eq!(
            l.asset_balance(&asset_a, &caller_id) + l.asset_balance(&asset_a, &contract_id),
            50
        );
        assert_eq!(
            l.asset_balance(&asset_b, &caller_id) + l.asset_balance(&asset_b, &contract_id),
            100
        );
    }

    #[test]
    fn a_deposit_that_would_overflow_the_contract_asset_balance_strands_nothing() {
        let selector = [1u8, 2, 3, 4];
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(
            &contract_id,
            &asset_sender_container(selector).canonical_bytes(),
        );

        let caller_id = [9u8; 32];
        let caller = qtv_idfmt::render_address(&caller_id).unwrap();
        let issuer_a = [0xA1u8; 32];
        let issuer_b = [0xB2u8; 32];
        let asset_a = asset_id_of(&issuer_a);
        let asset_b = asset_id_of(&issuer_b);
        l.set_asset_balance(&asset_a, &contract_id, u128::MAX - 5);
        l.set_asset_balance(&asset_a, &caller_id, 10);
        l.set_asset_balance(&asset_b, &contract_id, 100);

        let mut payload = vec![0u8; 152];
        payload.extend_from_slice(&issuer_b);
        payload.extend_from_slice(&caller_id);

        assert!(!l.call_contract(
            &caller,
            &contract,
            selector,
            &payload,
            0,
            1_000_000,
            10,
            Some(issuer_a),
            0
        ));
        assert_eq!(
            l.asset_balance(&asset_a, &caller_id),
            10,
            "the caller keeps its asset, nothing is debited"
        );
        assert_eq!(
            l.asset_balance(&asset_a, &contract_id),
            u128::MAX - 5,
            "the contract balance is untouched"
        );
        assert_eq!(
            l.asset_balance(&asset_b, &contract_id),
            100,
            "no asset moved on the refused call"
        );
    }

    #[test]
    fn a_contract_cannot_send_more_of_an_asset_than_it_holds() {
        let selector = [1u8, 2, 3, 4];
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(
            &contract_id,
            &asset_sender_container(selector).canonical_bytes(),
        );

        let caller_id = [9u8; 32];
        let caller = qtv_idfmt::render_address(&caller_id).unwrap();
        let issuer_b = [0xB2u8; 32];
        let asset_b = asset_id_of(&issuer_b);
        l.set_asset_balance(&asset_b, &contract_id, 30);

        let mut payload = vec![0u8; 152];
        payload.extend_from_slice(&issuer_b);
        payload.extend_from_slice(&caller_id);

        assert!(!l.call_contract(&caller, &contract, selector, &payload, 0, 1_000_000, 0, None, 0));
        assert_eq!(l.asset_balance(&asset_b, &contract_id), 30);
        assert_eq!(l.asset_balance(&asset_b, &caller_id), 0);
    }

    #[test]
    fn a_call_that_carries_an_asset_the_caller_lacks_is_refused() {
        let selector = [1u8, 2, 3, 4];
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(
            &contract_id,
            &asset_sender_container(selector).canonical_bytes(),
        );
        let issuer_b = [0xB2u8; 32];
        let asset_b = asset_id_of(&issuer_b);
        l.set_asset_balance(&asset_b, &contract_id, 100);

        let caller_id = [9u8; 32];
        let caller = qtv_idfmt::render_address(&caller_id).unwrap();
        let issuer_a = [0xA1u8; 32];
        let asset_a = asset_id_of(&issuer_a);

        let mut payload = vec![0u8; 152];
        payload.extend_from_slice(&issuer_b);
        payload.extend_from_slice(&caller_id);

        assert!(!l.call_contract(
            &caller,
            &contract,
            selector,
            &payload,
            0,
            1_000_000,
            5,
            Some(issuer_a),
            0
        ));
        assert_eq!(l.asset_balance(&asset_a, &contract_id), 0);
        assert_eq!(l.asset_balance(&asset_b, &contract_id), 100);
    }

    #[test]
    fn a_contract_mints_its_own_asset_to_a_holder_and_grows_supply() {
        let mint_selector: u64 = u32::from_be_bytes(*b"MINT") as u64;
        let code = qtv_vm::asm::assemble(&format!(
            "LDI r1, 152\nLDI r2, 40\nLDI r3, {mint_selector}\nEMIT r1, r2, r3\nHALT"
        ))
        .expect("the program assembles");
        let selector = [1u8, 2, 3, 4];
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(&contract_id, &container.canonical_bytes());
        assert!(l.declare_mint_ceiling(&contract, 1_000));

        let caller = qtv_idfmt::render_address(&[9u8; 32]).unwrap();
        let holder = [0xCCu8; 32];
        let mut payload = vec![0u8; 152];
        payload.extend_from_slice(&holder);
        payload.extend_from_slice(&40u64.to_be_bytes());

        assert!(l.call_contract(&caller, &contract, selector, &payload, 0, 1_000_000, 0, None, 0));
        let asset = asset_id_of(&contract_id);
        assert_eq!(l.asset_balance(&asset, &holder), 40);
        assert_eq!(l.asset_supply(&asset), 40);
    }

    #[test]
    fn a_contracts_mint_can_only_ever_credit_its_own_asset() {
        let mint_selector: u64 = u32::from_be_bytes(*b"MINT") as u64;
        let code = qtv_vm::asm::assemble(&format!(
            "LDI r1, 152\nLDI r2, 40\nLDI r3, {mint_selector}\nEMIT r1, r2, r3\nHALT"
        ))
        .expect("the program assembles");
        let selector = [1u8, 2, 3, 4];
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(&contract_id, &container.canonical_bytes());
        assert!(l.declare_mint_ceiling(&contract, 1_000));
        let caller = qtv_idfmt::render_address(&[9u8; 32]).unwrap();

        let mut payload = vec![0u8; 152];
        payload.extend_from_slice(&[0xCCu8; 32]);
        payload.extend_from_slice(&500u64.to_be_bytes());
        assert!(l.call_contract(&caller, &contract, selector, &payload, 0, 1_000_000, 0, None, 0));

        let own = asset_id_of(&contract_id);
        let victim = asset_id_of(&[71u8; 32]);
        assert_eq!(
            l.asset_supply(&own),
            500,
            "the contract mints its own asset"
        );
        assert_eq!(
            l.asset_supply(&victim),
            0,
            "another contract's asset is untouched"
        );
        assert_eq!(l.asset_balance(&victim, &[0xCCu8; 32]), 0);
    }

    #[test]
    fn issue_asset_sets_supply_once_and_rejects_reissue_and_zero() {
        let mut l = Ledger::new();
        let issuer = [3u8; 32];
        let holder = [4u8; 32];
        let id = l
            .issue_asset(&issuer, &holder, 1_000)
            .expect("first issuance succeeds");
        assert_eq!(id, asset_id_of(&issuer));
        assert_eq!(l.asset_supply(&id), 1_000);
        assert_eq!(l.asset_balance(&id, &holder), 1_000);
        assert!(
            l.issue_asset(&issuer, &holder, 1).is_none(),
            "an asset id issues only once"
        );
        assert!(
            l.issue_asset(&[7u8; 32], &holder, 0).is_none(),
            "a zero supply is not an issuance"
        );
    }

    #[test]
    fn a_contract_sees_the_whole_caller_address_not_a_leading_word() {
        let code = qtv_vm::asm::assemble(
            "LDI r1, 24\nMLOAD r0, r1\nLDI r2, 1024\nSSTORE r2, r0\n\
             LDI r3, 32\nMLOAD r4, r3\nLDI r6, 1112\nLDI r7, 1\nMSTORE r6, r7\n\
             LDI r5, 1088\nSSTORE r5, r4\nHALT",
        )
        .expect("the program assembles");
        let selector = [1u8, 2, 3, 4];
        let container = qtv_vm::container::Container::new(
            code,
            vec![],
            vec![qtv_vm::container::Entry {
                selector,
                offset: 0,
                access: qtv_vm::container::StateAccess {
                    reads: vec![],
                    writes: vec![0, 1],
                    keyed_reads: vec![],
                    keyed_writes: vec![],
                },
            }],
        );
        let mut l = Ledger::new();
        let contract_id = [70u8; 32];
        let contract = qtv_idfmt::render_address(&contract_id).unwrap();
        l.set_contract_code(&contract_id, &container.canonical_bytes());

        let mut p1 = [5u8; 32];
        p1[24..].copy_from_slice(&[0xA1u8; 8]);
        let mut p2 = [5u8; 32];
        p2[24..].copy_from_slice(&[0xB2u8; 8]);
        let c1 = qtv_idfmt::render_address(&p1).unwrap();
        let c2 = qtv_idfmt::render_address(&p2).unwrap();

        assert!(l.call_contract(&c1, &contract, selector, &[], 0, 100_000, 0, None, 0));
        let seen1 = *l
            .contract_storage(&contract_id)
            .get(&qtv_vm::abi::scalar_key(0))
            .unwrap();
        assert_eq!(
            l.contract_storage(&contract_id)
                .get(&qtv_vm::abi::scalar_key(1)),
            Some(&u64::from_be_bytes([70u8; 8]))
        );

        assert!(l.call_contract(&c2, &contract, selector, &[], 0, 100_000, 0, None, 0));
        let seen2 = *l
            .contract_storage(&contract_id)
            .get(&qtv_vm::abi::scalar_key(0))
            .unwrap();

        assert_eq!(seen1, u64::from_be_bytes([0xA1u8; 8]));
        assert_eq!(seen2, u64::from_be_bytes([0xB2u8; 8]));
        assert_ne!(
            seen1, seen2,
            "two callers sharing a leading word are distinct to the contract"
        );
    }

    #[test]
    fn a_blacklisted_address_is_barred_from_staking_and_carries_no_weight() {
        let mut l = Ledger::new();
        let addr = gov_addr(50);
        let id = [50u8; 32];
        fund(&mut l, &addr, 10_000 * 1_000_000);
        l.set_gov_blacklisted(&id);
        assert!(l.is_blacklisted(&addr));
        assert!(!l.bond(&addr, 2_000 * 1_000_000, 0));
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);
        assert_eq!(l.staked_weight(&addr), 0);
    }

    #[test]
    fn a_deposit_returns_when_the_bar_is_met_and_a_missed_deposit_is_forfeit() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(21), 10_000 * 1_000_000);
        let proposer = gov_addr(20);
        fund(
            &mut l,
            &proposer,
            qtv_governance::Track::ChainUpgrade.deposit(),
        );
        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();
        assert_eq!(id, 1);
        assert_eq!(l.balance(&proposer), 0);

        let voter = gov_addr(21);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        assert!(l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0
        ));
        assert_eq!(l.balance(&voter), 2_000 * 1_000_000);
        assert_eq!(l.gov_total_locked(), 8_000 * 1_000_000);
        assert!(!l.gov_vote(&voter, id, true, qtv_governance::Conviction::Liquid, 100, 0));

        let close = 21 * 86_400 + 1;
        assert_eq!(
            l.gov_conclude(id, close),
            Some(qtv_governance::Status::Approved)
        );
        assert_eq!(
            l.balance(&proposer),
            qtv_governance::Track::ChainUpgrade.deposit()
        );

        let spam_action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 1u128.to_le_bytes().to_vec(),
        };
        let spam = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::ChainUpgrade,
                spam_action,
                0,
            )
            .unwrap();
        assert_eq!(
            l.gov_conclude(spam, close),
            Some(qtv_governance::Status::Rejected)
        );
        assert_eq!(l.balance(&proposer), 0);
        assert_eq!(
            l.stake_treasury(),
            qtv_governance::Track::ChainUpgrade.deposit()
        );
    }

    #[test]
    fn governance_enacts_a_parameter_change_that_sets_the_reward_price() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(23), 10_000 * 1_000_000);
        let proposer = gov_addr(22);
        fund(&mut l, &proposer, 2_250_000 * 1_000_000);
        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();
        let voter = gov_addr(23);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );

        assert_eq!(l.stake_price(), 0);
        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        l.gov_enact(id, 21 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert_eq!(l.stake_price(), 70_000_000);
        assert!(l.gov_enact(id, 21 * 86_400 + 1, TEST_CHAIN).is_err());
        let receipt = l.gov_receipt(id).unwrap();
        assert_eq!(receipt.referendum, id);
        assert_eq!(
            receipt.proposal_hash,
            sha3::sha3_256(&qtv_codec::to_bytes(&action))
        );
        assert_eq!(receipt.enacted_at, 21 * 86_400 + 1);
        assert!(receipt.tally.aye_stake > 0);
    }

    #[test]
    fn a_non_enactable_action_and_a_mis_routed_parameter_cannot_be_proposed() {
        let mut l = Ledger::new();
        let proposer = gov_addr(30);
        fund(&mut l, &proposer, 3_000_000 * 1_000_000);
        assert!(l
            .gov_propose(
                &proposer,
                qtv_governance::Track::ChainUpgrade,
                qtv_governance::Action::Activate {
                    feature: vec![],
                    version: 1
                },
                0,
            )
            .is_none());
        assert!(l
            .gov_propose(
                &proposer,
                qtv_governance::Track::Mint,
                qtv_governance::Action::Parameter {
                    key: b"price".to_vec(),
                    value: 70_000_000u128.to_le_bytes().to_vec(),
                },
                0,
            )
            .is_none());
        assert!(qtv_governance::Track::from_code(6).is_none());
        assert!(qtv_governance::Track::from_code(7).is_none());
        assert_eq!(l.balance(&proposer), 3_000_000 * 1_000_000);
    }

    #[test]
    fn a_governance_vote_activates_a_dormant_feature_without_a_fork() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(41), 10_000 * 1_000_000);
        let proposer = gov_addr(40);
        fund(&mut l, &proposer, 2_250_000 * 1_000_000);
        let voter = gov_addr(41);
        fund(&mut l, &voter, 10_000 * 1_000_000);

        assert!(!l.feature_active(b"parallel_state"));
        assert_eq!(l.feature_version(b"parallel_state"), 0);

        let action = qtv_governance::Action::Activate {
            feature: b"parallel_state".to_vec(),
            version: 2,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 21 * 86_400 + 1, TEST_CHAIN).unwrap();

        assert!(l.feature_active(b"parallel_state"));
        assert_eq!(l.feature_version(b"parallel_state"), 2);

        assert_eq!(
            l.execute_action(
                &qtv_governance::Action::Activate {
                    feature: b"parallel_state".to_vec(),
                    version: 1,
                },
                21 * 86_400 + 1,
                TEST_CHAIN,
            ),
            Err(EnactError::BadValue),
            "a feature version cannot be lowered by a passed vote"
        );
        assert_eq!(
            l.execute_action(
                &qtv_governance::Action::Activate {
                    feature: b"parallel_state".to_vec(),
                    version: 0,
                },
                21 * 86_400 + 1,
                TEST_CHAIN,
            ),
            Err(EnactError::BadValue),
            "a passed vote cannot deactivate a feature by setting version zero"
        );
        assert_eq!(
            l.feature_version(b"parallel_state"),
            2,
            "the version stays at its raised value"
        );
    }

    #[test]
    fn a_feature_activation_off_the_chain_upgrade_track_is_refused() {
        let mut l = Ledger::new();
        let proposer = gov_addr(42);
        fund(&mut l, &proposer, 3_000_000 * 1_000_000);
        assert!(l
            .gov_propose(
                &proposer,
                qtv_governance::Track::Mint,
                qtv_governance::Action::Activate {
                    feature: b"parallel_state".to_vec(),
                    version: 1
                },
                0,
            )
            .is_none());
        assert_eq!(l.balance(&proposer), 3_000_000 * 1_000_000);
    }

    #[test]
    fn a_parameter_change_is_only_enactable_through_the_chain_upgrade_track() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(32), 10_000 * 1_000_000);
        let proposer = gov_addr(31);
        fund(&mut l, &proposer, 2_250_000 * 1_000_000);
        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();
        let voter = gov_addr(32);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 21 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert_eq!(l.stake_price(), 70_000_000);
    }

    #[test]
    fn every_track_deposit_matches_the_published_transparency_figure() {
        let page: [(qtv_governance::Track, u64); 5] = [
            (qtv_governance::Track::ChainUpgrade, 225_000),
            (qtv_governance::Track::Mint, 400_000),
            (qtv_governance::Track::BridgeMigration, 150_000),
            (qtv_governance::Track::FreezeRecovery, 29_250),
            (qtv_governance::Track::BlacklistKill, 39_000),
        ];
        for (track, whole_qtov) in page {
            assert_eq!(track.deposit(), whole_qtov * qtv_governance::NATIVE_UNIT);
        }
        assert_eq!(
            qtv_governance::BRIDGE_FREEZE_BOND,
            qtv_governance::Track::BlacklistKill.deposit()
        );
    }

    #[test]
    fn a_vote_can_retune_a_deposit_without_a_coordinated_restart() {
        let mut l = Ledger::new();
        l.credit_supply(10_000_000 * 1_000_000);
        let track = qtv_governance::Track::ChainUpgrade;
        assert_eq!(
            l.gov_track_deposit(track),
            track.deposit(),
            "the compiled figure is only the starting point"
        );

        let raised = 500_000 * 1_000_000u64;
        let mut value = vec![track.code()];
        value.extend_from_slice(&raised.to_le_bytes());
        l.execute_action(
            &Action::Parameter {
                key: b"gov_deposit".to_vec(),
                value,
            },
            0,
            TEST_CHAIN,
        )
        .expect("a deposit inside the band is accepted");

        assert_eq!(
            l.gov_track_deposit(track),
            raised,
            "the next proposal pays the retuned figure"
        );
        assert_eq!(
            l.gov_track_deposit(qtv_governance::Track::Mint),
            qtv_governance::Track::Mint.deposit(),
            "retuning one track leaves the others alone"
        );
    }

    #[test]
    fn a_deposit_outside_the_band_is_refused_so_a_vote_cannot_lock_a_track_shut() {
        let mut l = Ledger::new();
        l.credit_supply(10_000_000 * 1_000_000);
        let track = qtv_governance::Track::Mint;
        let (floor, ceiling) = qtv_governance::gov_deposit_bounds(l.total_supply());
        for bad in [floor - 1, ceiling + 1] {
            let mut value = vec![track.code()];
            value.extend_from_slice(&bad.to_le_bytes());
            assert_eq!(
                l.execute_action(
                    &Action::Parameter {
                        key: b"gov_deposit".to_vec(),
                        value,
                    },
                    0,
                    TEST_CHAIN,
                ),
                Err(EnactError::BadValue),
                "a deposit of {bad} is outside the band and must be refused"
            );
        }
        assert_eq!(
            l.gov_track_deposit(track),
            track.deposit(),
            "a refused change leaves the deposit where it was"
        );
    }

    #[test]
    fn no_track_deposit_is_large_enough_to_lock_governance_shut() {
        let lockout = 1_000_000 * qtv_governance::NATIVE_UNIT;
        for track in qtv_governance::Track::all() {
            assert!(
                track.deposit() < lockout,
                "{track:?} deposit {} is a lockout, not a barrier to frivolity",
                track.deposit()
            );
        }
    }

    #[test]
    fn a_freeze_reaches_an_ordinary_or_bonded_account_but_never_a_reserved_pot() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(99), 5_000 * 1_000_000);
        let bond_before = l.stake_bond(&[99u8; 32]).unwrap().amount;
        let proposer = gov_addr(40);
        fund(&mut l, &proposer, 400_000 * 1_000_000);
        let ordinary = gov_addr(41);
        let bonded = gov_addr(99);
        let voter = gov_addr(42);
        fund(&mut l, &voter, 40_000 * 1_000_000);
        l.seed_validator_bond(&voter, 16_000 * 1_000_000);

        let hit = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::Freeze {
                    targets: vec![[41u8; 32].to_vec(), [99u8; 32].to_vec()],
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            hit,
            true,
            qtv_governance::Conviction::Liquid,
            16_000 * 1_000_000,
            0,
        );
        assert!(!l.is_frozen(&ordinary));
        assert!(!l.is_frozen(&bonded));
        l.gov_enact(hit, 3 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert!(l.is_frozen(&ordinary));
        assert!(
            l.is_frozen(&bonded),
            "a bond is not a shield against a freeze"
        );
        assert_eq!(
            l.stake_bond(&[99u8; 32]).unwrap().amount,
            bond_before,
            "the freeze never confiscates the consensus bond"
        );
        assert_eq!(l.total_staked(), 21_000 * 1_000_000);

        let pot = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::Freeze {
                    targets: vec![sha3::sha3_256(STAKE_TREASURY_TAG).to_vec()],
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            pot,
            true,
            qtv_governance::Conviction::Liquid,
            16_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(pot, 3 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::Constitution(
                qtv_governance::Violation::FreezeTouchesProtected
            ))
        );
        assert!(!l.is_frozen(&stake_treasury_address()));
    }

    #[test]
    fn governance_mints_up_to_the_ceiling_on_the_mint_track() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(25), 10_000 * 1_000_000);
        let proposer = gov_addr(24);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let target = gov_addr(30);
        let action = qtv_governance::Action::Mint {
            to: [30u8; 32].to_vec(),
            amount: 100_000 * 1_000_000,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::Mint, action, 0)
            .unwrap();
        let voter = gov_addr(25);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 10 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert_eq!(l.balance(&target), 100_000 * 1_000_000);
    }

    #[test]
    fn a_governance_enactment_leaves_a_side_trace_and_no_side_event_moves_a_consensus_root() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(25), 10_000 * 1_000_000);
        let proposer = gov_addr(24);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let action = qtv_governance::Action::Mint {
            to: [30u8; 32].to_vec(),
            amount: 100_000 * 1_000_000,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::Mint, action, 0)
            .unwrap();
        let voter = gov_addr(25);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 10 * 86_400 + 1, TEST_CHAIN).unwrap();

        let kinds: Vec<&str> = l.side_events().iter().map(SideEvent::kind).collect();
        assert!(
            kinds.contains(&"gov_propose"),
            "the proposal reaches the side log"
        );
        assert!(kinds.contains(&"gov_vote"), "the vote reaches the side log");
        assert!(
            kinds.contains(&"gov_enact"),
            "the enactment reaches the side log"
        );
        assert!(
            kinds.contains(&"mint"),
            "the enacted mint reaches the side log"
        );

        let q_before = l.q_root();
        let leaves_before: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        let event_root_before = qtv_block::event_root(&leaves_before);
        let side_before = l.side_events().len();

        for tag in 0..16u8 {
            l.record_side_event(SideEvent::Freeze {
                target: gov_addr(tag),
            });
        }

        let leaves_after: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        assert_eq!(
            q_before,
            l.q_root(),
            "recording side events must not move the state root"
        );
        assert_eq!(
            event_root_before,
            qtv_block::event_root(&leaves_after),
            "recording side events must not move the block event root"
        );
        assert!(
            l.side_events().len() > side_before,
            "the side log carries the extra observability records"
        );
    }

    #[test]
    fn bridge_side_events_are_root_invariant_and_reach_the_side_log() {
        let mut l = Ledger::new();
        l.record_transfer_event("qtv1payer", "qtv1payee", 10, 1);
        l.record_transfer_event("qtv1other", "qtv1sink", 5, 1);

        let q_before = l.q_root();
        let leaves_before: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        let event_root_before = qtv_block::event_root(&leaves_before);
        let committed_before = l.block_events().len();
        let side_before = l.side_events().len();

        let asset_id = [7u8; 16];
        let party = [9u8; 32];
        let burn_ref = [3u8; 32];
        l.record_side_event(SideEvent::BridgeMint {
            asset_id,
            recipient: party,
            amount: 1_000,
        });
        l.record_side_event(SideEvent::BridgeBurn {
            asset_id,
            holder: party,
            amount: 400,
            destination: [1u8; 32],
            chain_id: 2,
            burn_ref,
        });
        l.record_side_event(SideEvent::BridgeSettle {
            asset_id,
            beneficiary: party,
            amount: 400,
            burn_ref,
        });
        l.record_side_event(SideEvent::BridgeSlash {
            asset_id,
            beneficiary: party,
            amount: 400,
            burn_ref,
        });

        let leaves_after: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        assert_eq!(
            q_before,
            l.q_root(),
            "recording bridge side events must not move the state root"
        );
        assert_eq!(
            event_root_before,
            qtv_block::event_root(&leaves_after),
            "recording bridge side events must not move the block event root"
        );
        assert_eq!(
            committed_before,
            l.block_events().len(),
            "the side log adds no leaf to the committed event log"
        );
        let kinds: Vec<&str> = l.side_events()[side_before..]
            .iter()
            .map(SideEvent::kind)
            .collect();
        assert_eq!(
            kinds,
            vec![
                "bridge_mint",
                "bridge_burn",
                "bridge_settle",
                "bridge_slash"
            ],
            "every bridge economic transition reaches the node local side log"
        );
    }

    #[test]
    fn a_lone_voter_cannot_carry_a_proposal_against_a_real_governance_electorate() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(90), 10_000_000 * 1_000_000);
        let action = || qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let proposer = gov_addr(80);
        fund(&mut l, &proposer, 5_000_000 * 1_000_000);
        let close = 21 * 86_400 + 1;

        let lone = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action(), 0)
            .unwrap();
        let solo = gov_addr(81);
        fund(&mut l, &solo, 10_000 * 1_000_000);
        l.seed_validator_bond(&solo, 2_000 * 1_000_000);
        assert!(l.gov_vote(
            &solo,
            lone,
            true,
            qtv_governance::Conviction::Liquid,
            2_000 * 1_000_000,
            0
        ));
        assert!(
            {
                let r = l.gov_referendum(lone).unwrap();
                r.tally
                    .approved(l.gov_total_locked(), r.track.threshold_bps())
            },
            "the lone vote would have carried under a self referential electorate"
        );
        assert_eq!(
            l.gov_conclude(lone, close),
            Some(qtv_governance::Status::Rejected),
            "against the bonded electorate the lone vote cannot carry"
        );

        let real = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action(), 0)
            .unwrap();
        let backer = gov_addr(90);
        fund(&mut l, &backer, 8_000_000 * 1_000_000);
        assert!(l.gov_vote(
            &backer,
            real,
            true,
            qtv_governance::Conviction::Liquid,
            7_000_000 * 1_000_000,
            0
        ));
        assert_eq!(
            l.gov_conclude(real, close),
            Some(qtv_governance::Status::Approved)
        );
    }

    #[test]
    fn collapsing_the_live_electorate_after_a_minority_vote_does_not_lower_the_bar() {
        let mut l = Ledger::new();
        let whale = gov_addr(70);
        l.seed_validator_bond(&whale, 10_000_000 * 1_000_000);
        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let proposer = gov_addr(71);
        fund(&mut l, &proposer, 5_000_000 * 1_000_000);
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();

        let attacker = gov_addr(72);
        fund(&mut l, &attacker, 3_000_000 * 1_000_000);
        l.seed_validator_bond(&attacker, 3_000_000 * 1_000_000);
        assert!(l.gov_vote(
            &attacker,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            3_000_000 * 1_000_000,
            0
        ));

        l.slash_stake(&whale, qtv_staking::Fault::Attributable);
        assert!(
            l.total_staked() <= 3_000_000 * 1_000_000,
            "the live stake collapsed"
        );
        assert!(
            {
                let r = l.gov_referendum(id).unwrap();
                r.tally
                    .approved(u128::from(l.total_staked()), r.track.threshold_bps())
            },
            "against the collapsed live electorate the minority would have carried"
        );

        let close = 21 * 86_400 + 1;
        assert_eq!(
            l.gov_conclude(id, close),
            Some(qtv_governance::Status::Rejected),
            "the max of the propose snapshot and the live total keeps the bar at the larger electorate"
        );
    }

    #[test]
    fn a_guardian_caucus_freezes_ahead_of_a_vote_and_a_vote_reverses_it() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(62), 10_000 * 1_000_000);
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));

        let target_id = [60u8; 32];
        let target = qtv_idfmt::render_address(&target_id).unwrap();

        assert!(!l.guardian_freeze(0, &[target_id], &[[201u8; 32]], 0));
        assert!(!l.is_frozen(&target));

        assert!(l.guardian_freeze(0, &[target_id], &[[201u8; 32], [202u8; 32]], 0));
        assert!(l.is_frozen(&target));

        let treasury_id = sha3::sha3_256(STAKE_TREASURY_TAG);
        assert!(!l.guardian_freeze(1, &[treasury_id], &[[201u8; 32], [202u8; 32]], 0));
        assert!(!l.is_frozen(&stake_treasury_address()));

        let proposer = gov_addr(61);
        fund(&mut l, &proposer, 400_000 * 1_000_000);
        let voter = gov_addr(62);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        let id = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::Unfreeze {
                    targets: vec![target_id.to_vec()],
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 3 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert!(
            !l.is_frozen(&target),
            "the full vote reversed the emergency freeze"
        );
    }

    #[test]
    fn a_governance_freeze_survives_the_guardian_windows_expiry() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(62), 10_000 * 1_000_000);
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));

        let target_id = [60u8; 32];
        let target = qtv_idfmt::render_address(&target_id).unwrap();

        assert!(l.guardian_freeze(0, &[target_id], &[[201u8; 32], [202u8; 32]], 0));
        assert!(l.is_frozen(&target));

        let proposer = gov_addr(61);
        fund(&mut l, &proposer, 400_000 * 1_000_000);
        let voter = gov_addr(62);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        let id = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::Freeze {
                    targets: vec![target_id.to_vec()],
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 3 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert!(l.is_frozen(&target));

        l.guardian_expire(100 * 86_400);
        assert!(
            l.is_frozen(&target),
            "the governance freeze outlives the guardian window"
        );
    }

    #[test]
    fn a_voter_cannot_shrink_the_electorate_by_unbonding_after_a_vote() {
        let mut l = Ledger::new();
        let attacker = gov_addr(1);
        fund(&mut l, &attacker, 3_000_000 * 1_000_000);
        l.seed_validator_bond(&attacker, 30_000 * 1_000_000);
        l.seed_validator_bond(&gov_addr(2), 70_000 * 1_000_000);

        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let id = l
            .gov_propose(&attacker, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();
        assert!(l.gov_vote(
            &attacker,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            30_000 * 1_000_000,
            0
        ));

        assert!(l.request_stake_exit(&attacker, 90));
        assert!(l.withdraw_stake(&attacker, 111));
        assert_eq!(l.total_staked(), 70_000 * 1_000_000);

        assert_eq!(
            l.gov_conclude(id, 200 * 86_400),
            Some(qtv_governance::Status::Rejected),
            "a post vote unbond must not shrink the electorate into an approval"
        );
    }

    #[test]
    fn a_consumed_guardian_freeze_act_cannot_be_replayed_past_a_vote() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(72), 10_000 * 1_000_000);
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));

        let target_id = [0x71u8; 32];
        let target = qtv_idfmt::render_address(&target_id).unwrap();

        assert_eq!(l.guardian_freeze_epoch(), 0);
        assert!(l.guardian_freeze(0, &[target_id], &[[201u8; 32], [202u8; 32]], 0));
        assert!(l.is_frozen(&target));
        assert_eq!(
            l.guardian_freeze_epoch(),
            1,
            "the freeze consumes its epoch"
        );

        let proposer = gov_addr(71);
        fund(&mut l, &proposer, 400_000 * 1_000_000);
        let voter = gov_addr(72);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        let id = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::Unfreeze {
                    targets: vec![target_id.to_vec()],
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 3 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert!(!l.is_frozen(&target), "a vote clears the account freeze");

        assert!(
            !l.guardian_freeze(0, &[target_id], &[[201u8; 32], [202u8; 32]], 0),
            "the consumed act replayed at the old epoch is refused"
        );
        assert!(
            !l.is_frozen(&target),
            "the replayed act never re-freezes the account"
        );

        assert!(
            l.guardian_freeze(1, &[target_id], &[[201u8; 32], [202u8; 32]], 0),
            "a fresh quorum signing the current epoch can still freeze"
        );
        assert!(l.is_frozen(&target));
        assert_eq!(l.guardian_freeze_epoch(), 2);
    }

    #[test]
    fn a_guardian_freeze_lifts_itself_when_its_window_passes() {
        let mut l = Ledger::new();
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));
        let target_id = [0x44u8; 32];
        let target = qtv_idfmt::render_address(&target_id).unwrap();
        let now = 1_000_000u64;
        assert!(l.guardian_freeze(0, &[target_id], &[[201u8; 32], [202u8; 32]], now));
        assert!(l.is_frozen(&target), "the caucus freeze takes effect");
        l.guardian_expire(now + GUARDIAN_FREEZE_WINDOW_SECONDS - 1);
        assert!(l.is_frozen(&target), "the freeze holds inside its window");
        l.guardian_expire(now + GUARDIAN_FREEZE_WINDOW_SECONDS);
        assert!(
            !l.is_frozen(&target),
            "the freeze lifts itself once the window passes with no confirming vote"
        );
    }

    #[test]
    fn a_confirmed_guardian_freeze_is_not_lifted_by_the_window_sweep() {
        let mut l = Ledger::new();
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));
        let target_id = [0x45u8; 32];
        let target = qtv_idfmt::render_address(&target_id).unwrap();
        let now = 2_000_000u64;
        assert!(l.guardian_freeze(0, &[target_id], &[[201u8; 32], [202u8; 32]], now));
        l.guardian_freeze_forget(&[target_id]);
        l.guardian_expire(now + GUARDIAN_FREEZE_WINDOW_SECONDS + 1);
        assert!(
            l.is_frozen(&target),
            "a confirmed freeze is not lifted by the window sweep"
        );
    }

    #[test]
    fn two_concurrent_guardian_freezes_each_expire_on_their_own_window() {
        let mut l = Ledger::new();
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[201u8; 32], [202u8; 32], [203u8; 32]],
            2,
        ));
        let a_id = [0x51u8; 32];
        let b_id = [0x52u8; 32];
        let a = qtv_idfmt::render_address(&a_id).unwrap();
        let b = qtv_idfmt::render_address(&b_id).unwrap();
        let t0 = 1_000_000u64;
        assert!(l.guardian_freeze(0, &[a_id], &[[201u8; 32], [202u8; 32]], t0));
        let t1 = t0 + 3 * 86_400;
        assert!(l.guardian_freeze(1, &[b_id], &[[201u8; 32], [202u8; 32]], t1));
        assert!(l.is_frozen(&a) && l.is_frozen(&b), "both freezes are live");
        l.guardian_expire(t0 + GUARDIAN_FREEZE_WINDOW_SECONDS);
        assert!(!l.is_frozen(&a), "the first freeze lifts on its own window");
        assert!(
            l.is_frozen(&b),
            "the second freeze is untouched by the first expiring"
        );
        l.guardian_expire(t1 + GUARDIAN_FREEZE_WINDOW_SECONDS);
        assert!(
            !l.is_frozen(&b),
            "the second freeze lifts on its own window"
        );
    }

    #[test]
    fn a_passed_vote_pays_out_of_the_keyless_pots_and_nothing_else_can() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(51), 10_000 * 1_000_000);
        let proposer = gov_addr(50);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let voter = gov_addr(51);
        fund(&mut l, &voter, 30_000 * 1_000_000);

        let grants = grants_address();
        fund(&mut l, &grants, 40_000 * 1_000_000);
        l.set_stake_treasury(5_000 * 1_000_000);
        assert!(
            !l.account(&grants).has_key(),
            "the grants pot carries no key to sign a spend"
        );
        assert!(
            !l.account(&stake_treasury_address()).has_key(),
            "the treasury pot carries no key to sign a spend"
        );

        let recipient = gov_addr(52);
        let pass = |l: &mut Ledger, action: qtv_governance::Action, stake: u64| {
            let id = l
                .gov_propose(&proposer, qtv_governance::Track::Mint, action, 0)
                .unwrap();
            l.gov_vote(
                &voter,
                id,
                true,
                qtv_governance::Conviction::Liquid,
                stake,
                0,
            );
            id
        };

        let from_grants = pass(
            &mut l,
            qtv_governance::Action::Spend {
                from: sha3::sha3_256(b"qtv/gov/grants").to_vec(),
                to: [52u8; 32].to_vec(),
                amount: 12_000 * 1_000_000,
            },
            8_000 * 1_000_000,
        );
        l.gov_enact(from_grants, 10 * 86_400 + 1, TEST_CHAIN)
            .unwrap();
        assert_eq!(l.balance(&recipient), 12_000 * 1_000_000);
        assert_eq!(l.balance(&grants), 28_000 * 1_000_000);

        let from_treasury = pass(
            &mut l,
            qtv_governance::Action::Spend {
                from: stake_singleton_key(STAKE_TREASURY_TAG).to_vec(),
                to: [52u8; 32].to_vec(),
                amount: 5_000 * 1_000_000,
            },
            8_000 * 1_000_000,
        );
        l.gov_enact(from_treasury, 10 * 86_400 + 1, TEST_CHAIN)
            .unwrap();
        assert_eq!(l.balance(&recipient), 17_000 * 1_000_000);
        assert_eq!(l.stake_treasury(), 0);

        let user = gov_addr(53);
        fund(&mut l, &user, 9_000 * 1_000_000);
        let steal = pass(
            &mut l,
            qtv_governance::Action::Spend {
                from: [53u8; 32].to_vec(),
                to: [52u8; 32].to_vec(),
                amount: 9_000 * 1_000_000,
            },
            10_000 * 1_000_000,
        );
        assert_eq!(
            l.gov_enact(steal, 10 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BadAddress)
        );
        assert_eq!(l.balance(&user), 9_000 * 1_000_000);
    }

    #[test]
    fn a_recovery_reaches_a_frozen_holders_governance_vote_lock() {
        let mut l = Ledger::new();
        let proposer = gov_addr(26);
        fund(&mut l, &proposer, 800_000 * 1_000_000);

        let holder = gov_addr(41);
        l.seed_validator_bond(&holder, 5_000 * 1_000_000);
        fund(&mut l, &holder, 6_000 * 1_000_000);
        let shelter = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::ChainUpgrade,
                qtv_governance::Action::Parameter {
                    key: b"price".to_vec(),
                    value: 70_000_000u128.to_le_bytes().to_vec(),
                },
                0,
            )
            .unwrap();
        assert!(l.gov_vote(
            &holder,
            shelter,
            true,
            qtv_governance::Conviction::Liquid,
            4_000 * 1_000_000,
            0
        ));
        assert_eq!(
            l.gov_lock(&[41u8; 32]).map(|lock| lock.amount),
            Some(4_000 * 1_000_000)
        );
        assert_eq!(l.balance(&holder), 2_000 * 1_000_000);

        l.set_frozen(&[41u8; 32]);
        let victim = gov_addr(40);

        let seizures = vec![qtv_governance::Seizure {
            from: [41u8; 32].to_vec(),
            amount: 11_000 * 1_000_000,
        }];
        let scope = sha3::sha3_256(&qtv_governance::Action::recovery_scope_preimage(
            TEST_CHAIN,
            &[40u8; 32],
            &seizures,
        ));
        let action = qtv_governance::Action::FreezeRecovery {
            scope,
            victim: [40u8; 32].to_vec(),
            seizures,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::FreezeRecovery, action, 0)
            .unwrap();
        let voter = gov_addr(27);
        fund(&mut l, &voter, 30_000 * 1_000_000);
        l.seed_validator_bond(&voter, 20_000 * 1_000_000);
        assert!(l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            20_000 * 1_000_000,
            0
        ));
        l.gov_enact(id, 7 * 3_600 + 1, TEST_CHAIN).unwrap();

        assert!(
            l.gov_lock(&[41u8; 32]).is_none(),
            "the holder's governance vote lock is emptied by the recovery"
        );
        assert_eq!(
            l.balance(&victim),
            11_000 * 1_000_000,
            "the victim is made whole from free balance, bond, and the vote lock"
        );
        assert_eq!(
            l.balance(&holder),
            0,
            "nothing the holder held is left sheltered"
        );
    }

    #[test]
    fn a_recovery_reaches_a_holders_free_balance_and_its_staked_bond() {
        let mut l = Ledger::new();
        let proposer = gov_addr(26);
        fund(&mut l, &proposer, 300_000 * 1_000_000);
        let holder = gov_addr(41);
        l.seed_validator_bond(&holder, 2_000 * 1_000_000);
        fund(&mut l, &holder, 5_000 * 1_000_000);
        l.set_frozen(&[41u8; 32]);
        let victim = gov_addr(40);
        let supply_before = l.total_supply();

        let seizures = vec![qtv_governance::Seizure {
            from: [41u8; 32].to_vec(),
            amount: 7_000 * 1_000_000,
        }];
        let scope = sha3::sha3_256(&qtv_governance::Action::recovery_scope_preimage(
            TEST_CHAIN,
            &[40u8; 32],
            &seizures,
        ));
        let action = qtv_governance::Action::FreezeRecovery {
            scope,
            victim: [40u8; 32].to_vec(),
            seizures,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::FreezeRecovery, action, 0)
            .unwrap();
        let voter = gov_addr(27);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.seed_validator_bond(&voter, 8_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 7 * 3_600 + 1, TEST_CHAIN).unwrap();

        assert_eq!(
            l.balance(&holder),
            0,
            "the holder's free balance is recovered"
        );
        assert!(
            l.stake_bond(&[41u8; 32]).is_none(),
            "the staked loot is recovered so it can never buy consensus"
        );
        assert_eq!(
            l.balance(&victim),
            7_000 * 1_000_000,
            "the victim is made whole from the free balance and the bond"
        );
        assert_eq!(
            l.total_staked(),
            8_000 * 1_000_000,
            "only the honest voter's bond remains staked"
        );
        assert_eq!(
            l.total_supply(),
            supply_before,
            "the recovery moves value between buckets and conserves supply"
        );
    }

    #[test]
    fn a_recovery_pulls_funds_back_out_of_a_validators_bond() {
        let mut l = Ledger::new();
        let proposer = gov_addr(26);
        fund(&mut l, &proposer, 300_000 * 1_000_000);
        let validator = gov_addr(42);
        l.seed_validator_bond(&validator, 2_000 * 1_000_000);
        l.seed_validator_set(&[[42u8; 32]]);
        fund(&mut l, &validator, 1_000 * 1_000_000);
        l.set_frozen(&[42u8; 32]);

        let seizures = vec![qtv_governance::Seizure {
            from: [42u8; 32].to_vec(),
            amount: 3_000 * 1_000_000,
        }];
        let scope = sha3::sha3_256(&qtv_governance::Action::recovery_scope_preimage(
            TEST_CHAIN,
            &[40u8; 32],
            &seizures,
        ));
        let action = qtv_governance::Action::FreezeRecovery {
            scope,
            victim: [40u8; 32].to_vec(),
            seizures,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::FreezeRecovery, action, 0)
            .unwrap();
        let voter = gov_addr(27);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.seed_validator_bond(&voter, 8_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 7 * 3_600 + 1, TEST_CHAIN).unwrap();

        assert!(l.stake_bond(&[42u8; 32]).is_none());
        assert_eq!(l.balance(&validator), 0);
        let victim = id_bytes_to_address(&[40u8; 32]).unwrap();
        assert_eq!(l.balance(&victim), 3_000 * 1_000_000);
    }

    #[test]
    fn a_recovery_still_cannot_seize_a_reserved_protocol_pot() {
        let mut l = Ledger::new();
        let proposer = gov_addr(26);
        fund(&mut l, &proposer, 300_000 * 1_000_000);
        let pot = sha3::sha3_256(b"qtv/stake/treasury");
        let seizures = vec![qtv_governance::Seizure {
            from: pot.to_vec(),
            amount: 1_000,
        }];
        let scope = sha3::sha3_256(&qtv_governance::Action::recovery_scope_preimage(
            TEST_CHAIN,
            &[40u8; 32],
            &seizures,
        ));
        let action = qtv_governance::Action::FreezeRecovery {
            scope,
            victim: [40u8; 32].to_vec(),
            seizures,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::FreezeRecovery, action, 0)
            .unwrap();
        let voter = gov_addr(27);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.seed_validator_bond(&voter, 5_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            5_000 * 1_000_000,
            0,
        );
        assert!(
            l.gov_enact(id, 7 * 3_600 + 1, TEST_CHAIN).is_err(),
            "a recovery aimed at a reserved protocol pot is refused"
        );
    }

    #[test]
    fn a_recovery_cannot_reach_the_stake_of_a_validator_that_was_never_frozen() {
        let mut l = Ledger::new();
        let proposer = gov_addr(26);
        fund(&mut l, &proposer, 300_000 * 1_000_000);
        let honest = gov_addr(41);
        l.seed_validator_bond(&honest, 2_000 * 1_000_000);
        fund(&mut l, &honest, 5_000 * 1_000_000);
        let victim = gov_addr(40);

        let seizures = vec![qtv_governance::Seizure {
            from: [41u8; 32].to_vec(),
            amount: 7_000 * 1_000_000,
        }];
        let scope = sha3::sha3_256(&qtv_governance::Action::recovery_scope_preimage(
            TEST_CHAIN,
            &[40u8; 32],
            &seizures,
        ));
        let action = qtv_governance::Action::FreezeRecovery {
            scope,
            victim: [40u8; 32].to_vec(),
            seizures,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::FreezeRecovery, action, 0)
            .unwrap();
        let voter = gov_addr(27);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.seed_validator_bond(&voter, 8_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 7 * 3_600 + 1, TEST_CHAIN).unwrap();

        assert_eq!(l.balance(&honest), 0, "the free balance is still recovered");
        assert_eq!(
            l.stake_bond(&[41u8; 32]).unwrap().amount,
            2_000 * 1_000_000,
            "the stake of a validator that was never frozen is untouched"
        );
        assert_eq!(
            l.balance(&victim),
            5_000 * 1_000_000,
            "the victim receives only the free balance"
        );
    }

    #[test]
    fn a_partial_bond_recovery_dissolves_the_whole_bond_and_returns_the_residue() {
        let mut l = Ledger::new();
        let proposer = gov_addr(26);
        fund(&mut l, &proposer, 300_000 * 1_000_000);
        let holder = gov_addr(41);
        l.seed_validator_bond(&holder, 2_000 * 1_000_000);
        fund(&mut l, &holder, 5_000 * 1_000_000);
        l.set_frozen(&[41u8; 32]);
        let victim = gov_addr(40);
        let supply_before = l.total_supply();

        let seizures = vec![qtv_governance::Seizure {
            from: [41u8; 32].to_vec(),
            amount: 5_500 * 1_000_000,
        }];
        let scope = sha3::sha3_256(&qtv_governance::Action::recovery_scope_preimage(
            TEST_CHAIN,
            &[40u8; 32],
            &seizures,
        ));
        let action = qtv_governance::Action::FreezeRecovery {
            scope,
            victim: [40u8; 32].to_vec(),
            seizures,
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::FreezeRecovery, action, 0)
            .unwrap();
        let voter = gov_addr(27);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.seed_validator_bond(&voter, 8_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(id, 7 * 3_600 + 1, TEST_CHAIN).unwrap();

        assert!(
            l.stake_bond(&[41u8; 32]).is_none(),
            "the whole bond is dissolved so no dust weight lingers"
        );
        assert_eq!(
            l.balance(&victim),
            5_500 * 1_000_000,
            "the victim gets the free balance plus the seized bond part"
        );
        assert_eq!(
            l.balance(&holder),
            1_500 * 1_000_000,
            "the unseized bond residue returns to the holder free balance"
        );
        assert_eq!(
            l.total_staked(),
            8_000 * 1_000_000,
            "the whole bond left the stake, only the voter remains"
        );
        assert_eq!(
            l.total_supply(),
            supply_before,
            "the recovery conserves supply"
        );
    }

    #[test]
    fn a_governance_lock_returns_to_balance_only_after_its_conviction_expires() {
        let mut l = Ledger::new();
        let proposer = gov_addr(28);
        fund(&mut l, &proposer, 2_250_000 * 1_000_000);
        let action = qtv_governance::Action::Parameter {
            key: b"price".to_vec(),
            value: 70_000_000u128.to_le_bytes().to_vec(),
        };
        let id = l
            .gov_propose(&proposer, qtv_governance::Track::ChainUpgrade, action, 0)
            .unwrap();
        let voter = gov_addr(29);
        fund(&mut l, &voter, 10_000 * 1_000_000);
        l.seed_validator_bond(&voter, 4_000 * 1_000_000);
        l.gov_vote(
            &voter,
            id,
            true,
            qtv_governance::Conviction::Year,
            4_000 * 1_000_000,
            0,
        );
        assert_eq!(l.balance(&voter), 6_000 * 1_000_000);
        assert_eq!(l.gov_release(&voter, 100), 0);
        assert_eq!(l.balance(&voter), 6_000 * 1_000_000);
        let year = 365 * 86_400;
        assert_eq!(l.gov_release(&voter, year), 4_000 * 1_000_000);
        assert_eq!(l.balance(&voter), 10_000 * 1_000_000);
        assert_eq!(l.gov_total_locked(), 0);
    }

    #[test]
    fn staking_keys_are_namespaced_off_the_account_space() {
        let id = [7u8; 32];
        assert_ne!(stake_bond_key(&id), id);
        assert_ne!(stake_bond_key(&id), stake_singleton_key(STAKE_POOL_TAG));
        assert_ne!(
            stake_singleton_key(STAKE_POOL_TAG),
            stake_singleton_key(STAKE_TREASURY_TAG)
        );
        assert_ne!(stake_bond_key(&[1u8; 32]), stake_bond_key(&[2u8; 32]));
    }

    #[test]
    fn a_bond_and_the_pool_persist_and_reload_from_the_trie() {
        let mut l = Ledger::new();
        let id = [9u8; 32];
        assert!(l.stake_bond(&id).is_none());
        let bond = Bond::new(2_000 * 1_000_000, 5).unwrap();
        l.set_stake_bond(&id, &bond);
        assert_eq!(l.stake_bond(&id), Some(bond));
        l.set_stake_pool(685_714 * 1_000_000);
        assert_eq!(l.stake_pool(), 685_714 * 1_000_000);
        l.set_stake_treasury(1_000);
        assert_eq!(l.stake_treasury(), 1_000);
        l.clear_stake_bond(&id);
        assert!(l.stake_bond(&id).is_none());
    }

    #[test]
    fn rewards_accrue_vest_and_claim_only_after_the_blackout() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[12u8; 32]).unwrap();
        l.seed_stake_pool(700_000 * 1_000_000);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);

        assert_eq!(l.accrue_reward(&addr, 400), 0);
        assert_eq!(l.stake_pool(), 700_000 * 1_000_000);

        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        let emission = qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS);
        assert_eq!(l.accrue_reward(&addr, 400), emission);
        assert_eq!(l.stake_pool(), 700_000 * 1_000_000 - emission);

        assert_eq!(l.claimable_reward(&addr, 400 + 364), 0);
        assert_eq!(l.claimable_reward(&addr, 400 + 365), emission);
        assert_eq!(l.claim_reward(&addr, 400 + 365), emission);
        assert_eq!(l.balance(&addr), emission);
        assert_eq!(l.claim_reward(&addr, 400 + 365), 0);
        assert_eq!(l.claimable_reward(&addr, 400 + 365 + 1_000), 0);
    }

    #[test]
    fn a_gov_blacklisted_validator_accrues_nothing_and_does_not_drain_the_pool() {
        let mut l = Ledger::new();
        let id = [77u8; 32];
        let addr = qtv_idfmt::render_address(&id).unwrap();
        l.seed_stake_pool(700_000 * 1_000_000);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);
        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        l.set_gov_blacklisted(&id);
        assert_eq!(l.accrue_reward(&addr, 400), 0);
        assert_eq!(l.stake_pool(), 700_000 * 1_000_000);
    }

    #[test]
    fn a_reward_claim_records_the_spendable_credit_as_a_root_invariant_side_event() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[21u8; 32]).unwrap();
        l.seed_stake_pool(700_000 * 1_000_000);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);
        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        let emission = qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS);
        assert_eq!(l.accrue_reward(&addr, 400), emission);

        assert_eq!(l.balance(&addr), 0);
        let after_accrual: Vec<&str> = l.side_events().iter().map(SideEvent::kind).collect();
        assert!(after_accrual.contains(&"reward"));
        assert!(!after_accrual.contains(&"reward_claim"));

        let leaves_before: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        let event_root_before = qtv_block::event_root(&leaves_before);
        let committed_before = l.block_events().len();

        let credited = l.claim_reward(&addr, 400 + 365);
        assert_eq!(credited, emission);
        assert_eq!(
            l.balance(&addr),
            emission,
            "the claim credits the spendable balance"
        );

        let claim = l
            .side_events()
            .iter()
            .find(|event| event.kind() == "reward_claim")
            .expect("the claim records a reward_claim side event");
        match claim {
            SideEvent::RewardClaim { validator, amount } => {
                assert_eq!(validator, &addr);
                assert_eq!(
                    *amount, credited,
                    "the side event carries the exact spendable credit"
                );
            }
            other => panic!("expected a reward_claim, got {other:?}"),
        }

        let leaves_after: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        assert_eq!(l.block_events().len(), committed_before);
        assert_eq!(event_root_before, qtv_block::event_root(&leaves_after));

        let q_fixed = l.q_root();
        for tag in 0..8u8 {
            l.record_side_event(SideEvent::Freeze {
                target: gov_addr(tag),
            });
        }
        let leaves_marker: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        assert_eq!(q_fixed, l.q_root(), "a side event moves no state root");
        assert_eq!(event_root_before, qtv_block::event_root(&leaves_marker));
    }

    #[test]
    fn a_slash_side_event_names_its_supply_disposition_and_the_field_stays_off_every_root() {
        let mut burn = Ledger::new();
        let v1 = qtv_idfmt::render_address(&[31u8; 32]).unwrap();
        burn.credit_supply(5_000 * 1_000_000);
        burn.seed_validator_bond(&v1, 2_000 * 1_000_000);
        let supply_before = burn.total_supply();
        assert!(burn.slash_validator(&v1));
        assert_eq!(
            burn.total_supply(),
            supply_before - 2_000 * 1_000_000,
            "a burn slash removes the bond from the supply",
        );
        let burn_event = burn
            .side_events()
            .iter()
            .find(|event| event.kind() == "slash")
            .expect("a burn slash records a slash side event");
        let burn_leaf = match burn
            .block_events()
            .iter()
            .find(|event| event.selector == EVENT_SLASH)
        {
            Some(event) => event.encode(),
            None => panic!("a burn slash records a committed slash event"),
        };
        match burn_event {
            SideEvent::Slash {
                disposition,
                amount,
                ..
            } => {
                assert_eq!(*disposition, SLASH_DISPOSITION_BURN);
                assert_eq!(*amount, 2_000 * 1_000_000);
            }
            other => panic!("expected a slash, got {other:?}"),
        }

        let mut treasury = Ledger::new();
        let v2 = qtv_idfmt::render_address(&[31u8; 32]).unwrap();
        treasury.credit_supply(5_000 * 1_000_000);
        treasury.set_account(&v2, &Account::funded(3_000 * 1_000_000, 1, vec![]));
        treasury.credit_supply(3_000 * 1_000_000);
        assert!(treasury.bond(&v2, 2_000 * 1_000_000, 0));
        let supply_held = treasury.total_supply();
        assert_eq!(
            treasury.slash_stake(&v2, qtv_staking::Fault::Attributable),
            2_000 * 1_000_000,
        );
        assert_eq!(
            treasury.total_supply(),
            supply_held,
            "a treasury slash leaves the supply fixed"
        );
        assert_eq!(
            treasury.stake_treasury(),
            2_000 * 1_000_000,
            "the bond lands in the treasury"
        );
        let treasury_event = treasury
            .side_events()
            .iter()
            .find(|event| event.kind() == "slash")
            .expect("a treasury slash records a slash side event");
        let treasury_leaf = match treasury
            .block_events()
            .iter()
            .find(|event| event.selector == EVENT_SLASH)
        {
            Some(event) => event.encode(),
            None => panic!("a treasury slash records a committed slash event"),
        };
        match treasury_event {
            SideEvent::Slash {
                disposition,
                amount,
                ..
            } => {
                assert_eq!(*disposition, SLASH_DISPOSITION_TREASURY);
                assert_eq!(*amount, 2_000 * 1_000_000);
            }
            other => panic!("expected a slash, got {other:?}"),
        }

        assert_eq!(
            burn_leaf, treasury_leaf,
            "the disposition never enters the committed slash event",
        );
    }

    #[test]
    fn an_attributable_slash_wipes_accrued_rewards_and_a_banned_validator_cannot_claim() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[16u8; 32]).unwrap();
        let id = [16u8; 32];
        l.seed_stake_pool(700_000 * 1_000_000);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);
        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        let emission = qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS);
        assert_eq!(l.accrue_reward(&addr, 400), emission);
        assert_eq!(l.claimable_reward(&addr, 400 + 365), emission);
        l.slash_stake(&addr, qtv_staking::Fault::Attributable);
        assert!(l.is_stake_banned(&id));
        assert_eq!(l.claimable_reward(&addr, 400 + 365), 0);
        assert_eq!(l.claim_reward(&addr, 400 + 365), 0);
        assert_eq!(l.balance(&addr), 0);
    }

    #[test]
    fn validator_reward_outlives_the_pot_and_mints_instead_of_stopping() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[41u8; 32]).unwrap();
        let seeded = 1_000u64;
        l.seed_stake_pool(seeded);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);
        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        let owed = qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS);
        let supply_before = l.total_supply();

        let first = l.accrue_reward(&addr, 400);
        assert_eq!(first, owed, "the validator is paid in full, pot or no pot");
        assert_eq!(
            l.stake_pool(),
            0,
            "the pot is spent before anything is minted"
        );
        assert_eq!(
            l.total_supply(),
            supply_before + owed - seeded,
            "only the part the pot could not cover is minted"
        );

        l.set_execution_height(2 * qtv_staking::REWARD_PERIOD_BLOCKS);
        let second = l.accrue_reward(&addr, 400 + qtv_staking::SESSION_DAYS);
        assert_eq!(
            second, owed,
            "reward does not stop once the pot is empty, that was the twelve year cliff"
        );
        assert_eq!(
            l.total_supply(),
            supply_before + 2 * owed - seeded,
            "the second session is minted in full"
        );
    }

    fn held_value(l: &Ledger, addresses: &[&str]) -> u128 {
        let balances: u128 = addresses.iter().map(|a| u128::from(l.balance(a))).sum();
        let rewards: u128 = addresses
            .iter()
            .filter_map(|a| address_id(a))
            .map(|id| u128::from(l.stake_rewards_outstanding(&id)))
            .sum();
        balances
            + rewards
            + u128::from(l.total_staked())
            + u128::from(l.stake_pool())
            + u128::from(l.stake_treasury())
    }

    #[test]
    fn value_is_conserved_across_a_fee_a_bond_a_reward_and_a_slash() {
        let mut l = Ledger::new();
        let alice = qtv_idfmt::render_address(&[21u8; 32]).unwrap();
        let bob = qtv_idfmt::render_address(&[22u8; 32]).unwrap();
        let grants = grants_address();
        let proposer = qtv_idfmt::render_address(&[23u8; 32]).unwrap();
        let tracked = [
            alice.as_str(),
            bob.as_str(),
            grants.as_str(),
            proposer.as_str(),
        ];

        let pool = 700_000 * 1_000_000u64;
        let funded = 10_000 * 1_000_000u64;
        l.credit_supply(pool + funded);
        l.seed_stake_pool(pool);
        l.credit_account(&alice, funded);
        l.set_round_proposer(&proposer);
        assert_eq!(
            held_value(&l, &tracked),
            u128::from(l.total_supply()),
            "the seeded ledger already fails to conserve, so nothing below would mean anything"
        );

        l.credit_account(&bob, 0);
        l.apply_balance_delta(&alice, -(5_000i128 * 1_000_000));
        l.credit_account(&bob, 5_000 * 1_000_000);
        assert_eq!(
            held_value(&l, &tracked),
            u128::from(l.total_supply()),
            "a plain transfer moved value without conserving it"
        );

        l.apply_balance_delta(&alice, -1_000i128);
        l.collect_fee(1_000);
        assert_eq!(
            held_value(&l, &tracked),
            u128::from(l.total_supply()),
            "a fee did not conserve, the burned share must leave the supply by exactly the \
             amount it left the balances"
        );

        assert!(l.bond(&bob, 2_000 * 1_000_000, 0), "bob bonds");
        assert_eq!(
            held_value(&l, &tracked),
            u128::from(l.total_supply()),
            "a bond moved value out of a balance without it arriving in the staked total"
        );

        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        let paid = l.accrue_reward(&bob, 400);
        assert!(
            paid > 0,
            "the reward is non zero or the step proves nothing"
        );
        assert_eq!(
            held_value(&l, &tracked),
            u128::from(l.total_supply()),
            "an emission raised the supply without the value arriving anywhere"
        );

        assert!(l.slash_validator(&bob), "bob is slashed");
        assert_eq!(
            held_value(&l, &tracked),
            u128::from(l.total_supply()),
            "a slash destroyed value on one side only"
        );
    }

    #[test]
    fn a_slash_disposes_the_forfeited_reward_and_conserves_supply() {
        let pool = 700_000 * 1_000_000;
        let bond = 2_000 * 1_000_000;
        let emission = qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS);

        let mut burn = Ledger::new();
        let v1 = qtv_idfmt::render_address(&[19u8; 32]).unwrap();
        burn.credit_supply(pool + bond);
        burn.seed_stake_pool(pool);
        burn.seed_validator_bond(&v1, bond);
        burn.set_stake_mainnet_start(0);
        burn.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        assert_eq!(burn.accrue_reward(&v1, 400), emission);
        let supply_before = burn.total_supply();
        assert!(burn.slash_validator(&v1));
        assert_eq!(
            burn.total_supply(),
            supply_before - bond - emission,
            "a burn slash removes the bond and the forfeited reward from the supply",
        );

        let mut treasury = Ledger::new();
        let v2 = qtv_idfmt::render_address(&[20u8; 32]).unwrap();
        treasury.credit_supply(pool + bond);
        treasury.seed_stake_pool(pool);
        treasury.seed_validator_bond(&v2, bond);
        treasury.set_stake_mainnet_start(0);
        treasury.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        assert_eq!(treasury.accrue_reward(&v2, 400), emission);
        let supply_held = treasury.total_supply();
        assert_eq!(
            treasury.slash_stake(&v2, qtv_staking::Fault::Attributable),
            bond
        );
        assert_eq!(
            treasury.total_supply(),
            supply_held,
            "a treasury slash leaves the supply fixed",
        );
        assert_eq!(
            treasury.stake_treasury(),
            bond + emission,
            "the treasury absorbs the bond and the forfeited reward",
        );
    }

    #[test]
    fn the_validator_reward_is_block_tiered_and_independent_of_supply() {
        let seed = |supply: u64, tag: u8, height: u64| {
            let mut l = Ledger::new();
            let addr = qtv_idfmt::render_address(&[tag; 32]).unwrap();
            l.seed_stake_pool(700_000 * 1_000_000);
            l.credit_supply(supply);
            l.seed_validator_bond(&addr, 2_000 * 1_000_000);
            l.set_stake_mainnet_start(0);
            l.set_execution_height(height);
            l.accrue_reward(&addr, 400)
        };
        let mid = seed(700_000 * 1_000_000, 51, qtv_staking::REWARD_BLOCKS_TIER_MID);
        assert_eq!(
            mid,
            qtv_staking::reward_usd_to_quon(50_000),
            "a validator that completed the mid tier of blocks earns the fifty thousand dollar tier"
        );
        assert_eq!(
            seed(
                50_000_000 * 1_000_000,
                52,
                qtv_staking::REWARD_BLOCKS_TIER_MID
            ),
            mid,
            "the same block count earns the same reward no matter the total supply"
        );
        assert_eq!(
            seed(700_000 * 1_000_000, 53, qtv_staking::REWARD_PERIOD_BLOCKS),
            qtv_staking::reward_usd_to_quon(100_000),
            "a full period earns the one hundred thousand dollar cap and never more"
        );
    }

    #[test]
    fn a_gov_blacklisted_validator_cannot_claim_accrued_rewards() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[17u8; 32]).unwrap();
        let id = [17u8; 32];
        l.seed_stake_pool(700_000 * 1_000_000);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000);
        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        l.accrue_reward(&addr, 400);
        assert_eq!(
            l.claimable_reward(&addr, 400 + 365),
            qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS)
        );
        l.set_gov_blacklisted(&id);
        assert_eq!(l.claimable_reward(&addr, 400 + 365), 0);
        assert_eq!(l.claim_reward(&addr, 400 + 365), 0);
        assert_eq!(l.balance(&addr), 0);
    }

    #[test]
    fn the_session_trigger_is_inert_until_mainnet_then_pays_after_the_blackout() {
        let mut l = Ledger::new();
        let v = gov_addr(60);
        let vid = [60u8; 32];
        l.seed_stake_pool(700_000 * 1_000_000);
        l.credit_supply(700_000 * 1_000_000);
        l.seed_validator_bond(&v, 2_000 * 1_000_000);
        l.seed_validator_set(&[vid]);

        l.settle_session(182, 5);
        l.settle_session(400, 5);
        assert_eq!(l.stake_pool(), 700_000 * 1_000_000);
        assert_eq!(l.claimable_reward(&v, 1_000), 0);

        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        l.set_stake_price(70 * 1_000_000);

        l.settle_session(182, 5);
        l.settle_session(364, 5);
        assert_eq!(l.stake_pool(), 700_000 * 1_000_000);

        l.settle_session(546, 5);
        assert_eq!(
            l.stake_pool(),
            700_000 * 1_000_000 - qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS)
        );
        assert_eq!(
            l.claimable_reward(&v, 546 + 365),
            qtv_staking::validator_reward(qtv_staking::REWARD_PERIOD_BLOCKS)
        );
    }

    #[test]
    fn the_session_meter_counts_across_blocks_and_closes_on_the_window() {
        let mut l = Ledger::new();
        assert_eq!(l.record_session(10, 100), None);
        assert_eq!(l.record_session(20, 150), None);
        assert_eq!(l.session_meter().count(), 30);
        assert_eq!(l.record_session(5, 182), Some(qtv_staking::Session::Low));
        assert_eq!(l.session_meter().count(), 0);
    }

    #[test]
    fn committee_weight_tracks_the_live_bond_in_whole_units() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[8u8; 32]).unwrap();
        let id = [8u8; 32];
        assert_eq!(l.staked_weight(&addr), 0);
        l.seed_validator_bond(&addr, 2_000 * 1_000_000).unwrap();
        assert_eq!(l.staked_weight(&addr), 2_000);
        l.set_stake_bond(&id, &Bond::new(2_000 * 1_000_000 + 999_999, 0).unwrap());
        assert_eq!(l.staked_weight(&addr), 2_000);
        l.slash_stake(&addr, qtv_staking::Fault::Attributable);
        assert_eq!(l.staked_weight(&addr), 0);
        assert!(l.is_stake_banned(&id));
    }

    #[test]
    fn bonding_debits_the_account_and_persists_the_bond() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[3u8; 32]).unwrap();
        let id = [3u8; 32];
        l.set_account(&addr, &Account::funded(5_000 * 1_000_000, 1, vec![]));
        assert!(!l.bond(&addr, 1_999 * 1_000_000, 0));
        assert_eq!(l.balance(&addr), 5_000 * 1_000_000);
        assert!(l.bond(&addr, 2_000 * 1_000_000, 0));
        assert_eq!(l.balance(&addr), 3_000 * 1_000_000);
        assert_eq!(l.stake_bond(&id).unwrap().amount, 2_000 * 1_000_000);
        assert!(!l.bond(&addr, 4_000 * 1_000_000, 0));
        assert!(l.bond(&addr, 1_000 * 1_000_000, 30));
        let bond = l.stake_bond(&id).unwrap();
        assert_eq!(bond.amount, 3_000 * 1_000_000);
        assert_eq!(bond.bonded_at_day, 30);
        assert_eq!(l.balance(&addr), 2_000 * 1_000_000);
        l.set_stake_banned(&id);
        assert!(!l.bond(&addr, 100 * 1_000_000, 0));
    }

    #[test]
    fn bond_rejects_an_addition_that_would_overflow_the_stake_word() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[15u8; 32]).unwrap();
        let id = [15u8; 32];
        l.set_account(&addr, &Account::funded(3_000 * 1_000_000, 1, vec![]));
        let ceiling = Bond {
            amount: u64::MAX - 1_000,
            bonded_at_day: 0,
            exit_requested_at: None,
            active_amount: u64::MAX - 1_000,
            raised_at_height: 0,
        };
        l.set_stake_bond(&id, &ceiling);
        assert!(!l.bond(&addr, 2_000 * 1_000_000, 0));
        assert_eq!(l.balance(&addr), 3_000 * 1_000_000);
        assert_eq!(l.stake_bond(&id).unwrap().amount, u64::MAX - 1_000);
    }

    #[test]
    fn the_bond_exit_lifecycle_keeps_balance_and_stake_in_step() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[4u8; 32]).unwrap();
        let id = [4u8; 32];
        l.set_account(&addr, &Account::funded(5_000 * 1_000_000, 1, vec![]));
        l.bond(&addr, 2_000 * 1_000_000, 0);
        assert_eq!(l.stake_bond(&id).unwrap().amount, 2_000 * 1_000_000);
        assert!(!l.request_stake_exit(&addr, 89));
        assert!(l.request_stake_exit(&addr, 90));
        assert!(!l.withdraw_stake(&addr, 90 + 20));
        assert!(l.withdraw_stake(&addr, 90 + 21));
        assert_eq!(l.balance(&addr), 5_000 * 1_000_000);
        assert!(l.stake_bond(&id).is_none());
    }

    #[test]
    fn an_attributable_slash_empties_the_bond_and_bans() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[5u8; 32]).unwrap();
        let id = [5u8; 32];
        l.set_account(&addr, &Account::funded(3_000 * 1_000_000, 1, vec![]));
        l.bond(&addr, 2_000 * 1_000_000, 0);
        assert_eq!(
            l.slash_stake(&addr, qtv_staking::Fault::Attributable),
            2_000 * 1_000_000
        );
        assert_eq!(l.stake_treasury(), 2_000 * 1_000_000);
        assert!(l.stake_bond(&id).is_none());
        assert!(l.is_stake_banned(&id));
        assert!(!l.bond(&addr, 1_000 * 1_000_000, 0));
    }

    #[test]
    fn bond_with_fee_charges_the_fee_and_bonds_atomically() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[6u8; 32]).unwrap();
        let id = [6u8; 32];
        l.set_account(&addr, &Account::funded(3_000 * 1_000_000, 1, vec![]));
        assert!(!l.bond_with_fee(&addr, 2_999 * 1_000_000, 2 * 1_000_000, 0));
        assert_eq!(l.balance(&addr), 3_000 * 1_000_000);
        assert_eq!(l.account(&addr).nonce, 0);
        assert!(l.bond_with_fee(&addr, 2_000 * 1_000_000, 1_000_000, 7));
        assert_eq!(l.balance(&addr), 999 * 1_000_000);
        assert_eq!(l.stake_bond(&id).unwrap().amount, 2_000 * 1_000_000);
        assert_eq!(l.stake_bond(&id).unwrap().bonded_at_day, 7);
        assert_eq!(l.account(&addr).nonce, 1);
    }

    #[test]
    fn exit_and_withdraw_run_through_the_fee_charging_wrappers() {
        let mut l = Ledger::new();
        let addr = qtv_idfmt::render_address(&[18u8; 32]).unwrap();
        let id = [18u8; 32];
        l.set_account(&addr, &Account::funded(5_000 * 1_000_000, 1, vec![]));
        assert!(l.bond(&addr, 2_000 * 1_000_000, 0));
        assert_eq!(l.total_staked(), 2_000 * 1_000_000);

        assert!(!l.request_exit_with_fee(&addr, 1_000_000, 89));
        assert_eq!(
            l.balance(&addr),
            3_000 * 1_000_000,
            "a refused exit charges no fee"
        );
        assert_eq!(l.account(&addr).nonce, 0);

        assert!(l.request_exit_with_fee(&addr, 1_000_000, 90));
        assert_eq!(l.balance(&addr), 3_000 * 1_000_000 - 1_000_000);
        assert_eq!(l.account(&addr).nonce, 1);

        assert!(!l.withdraw_with_fee(&addr, 1_000_000, 90 + 20));
        assert!(l.withdraw_with_fee(&addr, 1_000_000, 90 + 21));
        assert_eq!(
            l.balance(&addr),
            3_000 * 1_000_000 - 2_000_000 + 2_000 * 1_000_000
        );
        assert_eq!(l.account(&addr).nonce, 2);
        assert!(l.stake_bond(&id).is_none());
        assert_eq!(l.total_staked(), 0);
    }

    #[test]
    fn the_stake_system_address_is_fixed_and_reserved() {
        let a = stake_system_address();
        assert!(a.starts_with("Q1"));
        assert_eq!(stake_system_address(), a);
        assert!(qtv_idfmt::parse_address(&a).is_ok());
    }

    #[test]
    fn a_bridge_freeze_is_instant_and_the_deposit_returns_on_unfreeze() {
        let mut l = Ledger::new();
        let freezer = gov_addr(70);
        let bond = qtv_governance::BRIDGE_FREEZE_BOND;
        fund(&mut l, &freezer, 2_000_000 * 1_000_000);
        assert!(!l.bridge_is_frozen());

        assert!(l.bridge_freeze_with_fee(&freezer, 0, 100));
        assert!(
            l.bridge_is_frozen(),
            "the freeze halts the bridge in the block it lands"
        );
        assert_eq!(
            l.balance(&freezer),
            2_000_000 * 1_000_000 - bond,
            "the bond leaves the caller"
        );
        assert_eq!(
            l.balance(&bridge_bond_address()),
            bond,
            "the bond rests in the keyless pot"
        );
        let record = l.bridge_freeze().unwrap();
        assert_eq!(record.who, [70u8; 32]);
        assert_eq!(record.bond, bond);
        assert_eq!(record.until, 100 + qtv_governance::BRIDGE_FREEZE_DURATION);

        let rival = gov_addr(71);
        fund(&mut l, &rival, 200_000 * 1_000_000);
        assert!(
            !l.bridge_freeze_with_fee(&rival, 0, 100),
            "only one freeze is active at a time"
        );

        assert!(l.bridge_unfreeze_with_fee(&freezer, 0, 200));
        assert!(!l.bridge_is_frozen());
        assert_eq!(
            l.balance(&freezer),
            2_000_000 * 1_000_000,
            "the full bond returns to the depositor and is never slashed"
        );
        assert_eq!(l.balance(&bridge_bond_address()), 0);
        assert_eq!(l.bridge_last_lift(), Some(200));
    }

    #[test]
    fn an_expired_bridge_freeze_forfeits_the_bond_to_the_treasury() {
        let mut l = Ledger::new();
        let freezer = gov_addr(72);
        let bond = qtv_governance::BRIDGE_FREEZE_BOND;
        fund(&mut l, &freezer, 1_500_000 * 1_000_000);
        let treasury_before = l.stake_treasury();
        assert!(l.bridge_freeze_with_fee(&freezer, 0, 1_000));
        let until = 1_000 + qtv_governance::BRIDGE_FREEZE_DURATION;

        l.bridge_expire(until - 1);
        assert!(l.bridge_is_frozen(), "the freeze holds until its horizon");

        l.bridge_expire(until);
        assert!(
            !l.bridge_is_frozen(),
            "the freeze lifts itself at the horizon"
        );
        assert_eq!(
            l.balance(&freezer),
            1_500_000 * 1_000_000 - bond,
            "auto expiry does not refund the bond"
        );
        assert_eq!(l.balance(&bridge_bond_address()), 0);
        assert_eq!(l.stake_treasury(), treasury_before + bond);
        assert_eq!(l.bridge_last_lift(), Some(until));
    }

    #[test]
    fn a_bridge_freeze_cooldown_blocks_an_immediate_refreeze() {
        let mut l = Ledger::new();
        let freezer = gov_addr(73);
        fund(&mut l, &freezer, 1_500_000 * 1_000_000);
        assert!(l.bridge_freeze_with_fee(&freezer, 0, 1_000));
        assert!(l.bridge_unfreeze_with_fee(&freezer, 0, 2_000));
        assert_eq!(l.bridge_last_lift(), Some(2_000));

        let cooldown = qtv_governance::BRIDGE_FREEZE_COOLDOWN;
        assert!(
            !l.bridge_freeze_with_fee(&freezer, 0, 2_000 + cooldown - 1),
            "a refreeze inside the cooldown window is refused"
        );
        assert!(!l.bridge_is_frozen());
        assert!(
            !l.bridge_freeze_with_fee(&freezer, 0, 2_000 + cooldown),
            "the same freezer rests for a whole freeze period after its lift"
        );
        let other = gov_addr(75);
        fund(&mut l, &other, 1_500_000 * 1_000_000);
        assert!(
            l.bridge_freeze_with_fee(&other, 0, 2_000 + cooldown),
            "once the cooldown elapses a fresh freeze lands"
        );
        assert!(l.bridge_is_frozen());
    }

    #[test]
    fn a_blacklisted_caller_cannot_freeze_the_bridge() {
        let mut l = Ledger::new();
        let abuser = gov_addr(74);
        fund(&mut l, &abuser, 200_000 * 1_000_000);
        l.set_gov_blacklisted(&[74u8; 32]);
        assert!(!l.bridge_freeze_with_fee(&abuser, 0, 100));
        assert!(!l.bridge_is_frozen());
    }

    #[test]
    fn a_guardian_caucus_lifts_the_bridge_freeze_and_slashes_the_bond() {
        let mut l = Ledger::new();
        let freezer = gov_addr(75);
        let bond = qtv_governance::BRIDGE_FREEZE_BOND;
        fund(&mut l, &freezer, qtv_governance::BRIDGE_FREEZE_BOND);
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            2,
        ));
        assert!(l.bridge_freeze_with_fee(&freezer, 0, 500));
        assert_eq!(l.balance(&freezer), 0, "the bond leaves the freezer");

        assert!(
            !l.guardian_bridge_unfreeze(&[[1u8; 32]], 600),
            "one guardian is not a caucus"
        );
        assert!(l.bridge_is_frozen());

        assert!(l.guardian_bridge_unfreeze(&[[1u8; 32], [2u8; 32]], 600));
        assert!(!l.bridge_is_frozen());
        assert_eq!(
            l.balance(&freezer),
            0,
            "a guardian override treats the freeze as malicious and never refunds the bond"
        );
        assert_eq!(
            l.stake_treasury(),
            bond,
            "the slashed bond lands in the treasury"
        );
        assert_eq!(l.balance(&bridge_bond_address()), 0);
        assert_eq!(l.bridge_last_lift(), Some(600));
    }

    #[test]
    fn a_governance_early_unfreeze_slashes_the_bond_to_the_treasury() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(85), 10_000 * 1_000_000);
        let bond = qtv_governance::BRIDGE_FREEZE_BOND;
        let freezer = gov_addr(83);
        fund(&mut l, &freezer, qtv_governance::BRIDGE_FREEZE_BOND);
        assert!(l.bridge_freeze_with_fee(&freezer, 0, 100));

        let proposer = gov_addr(84);
        fund(&mut l, &proposer, 1_500_000 * 1_000_000);
        let voter = gov_addr(85);
        fund(&mut l, &voter, 10_000 * 1_000_000);

        let unseen = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::BridgeUnfreeze,
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            unseen,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(unseen, 12 * 86_400 + 1, TEST_CHAIN).unwrap();

        assert!(
            !l.bridge_is_frozen(),
            "the vote lifts the freeze ahead of its horizon"
        );
        assert_eq!(
            l.balance(&freezer),
            0,
            "a governance lift never refunds the freezer"
        );
        assert_eq!(
            l.stake_treasury(),
            bond,
            "the slashed bond lands in the treasury"
        );
        assert_eq!(l.bridge_last_lift(), Some(12 * 86_400 + 1));
    }

    #[test]
    fn a_governance_early_unfreeze_needs_a_frozen_bridge() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(87), 10_000 * 1_000_000);
        let proposer = gov_addr(86);
        fund(&mut l, &proposer, 1_500_000 * 1_000_000);
        let voter = gov_addr(87);
        fund(&mut l, &voter, 10_000 * 1_000_000);

        let open = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BlacklistKill,
                qtv_governance::Action::BridgeUnfreeze,
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            open,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(open, 12 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BridgeNotFrozen),
            "an early unfreeze is refused when no freeze is active"
        );
    }

    #[test]
    fn only_a_vote_rotates_the_guardian_set_and_a_malformed_set_is_refused() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(89), 10_000 * 1_000_000);
        l.set_guardian_set(&qtv_governance::GuardianSet::new(
            vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            2,
        ));
        let proposer = gov_addr(88);
        fund(&mut l, &proposer, 2_250_000 * 1_000_000);
        let voter = gov_addr(89);
        fund(&mut l, &voter, 30_000 * 1_000_000);

        let thin = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::ChainUpgrade,
                qtv_governance::Action::GuardianRotate {
                    set: qtv_governance::GuardianSet::new(vec![[5u8; 32]], 2),
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            thin,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(thin, 21 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BadValue),
            "a set whose threshold outruns its membership never lands"
        );
        assert_eq!(
            l.guardian_set().members,
            vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            "the malformed rotation left the seeded caucus untouched"
        );

        let rotate = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::ChainUpgrade,
                qtv_governance::Action::GuardianRotate {
                    set: qtv_governance::GuardianSet::new(
                        vec![[10u8; 32], [11u8; 32], [12u8; 32]],
                        3,
                    ),
                },
                14 * 86_400 + 2,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            rotate,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            14 * 86_400 + 2,
        );
        l.gov_enact(rotate, 36 * 86_400 + 3, TEST_CHAIN).unwrap();
        assert_eq!(l.guardian_set().threshold, 3);
        assert_eq!(
            l.guardian_set().members,
            vec![[10u8; 32], [11u8; 32], [12u8; 32]]
        );
    }

    #[test]
    fn only_a_vote_rotates_the_committee_and_a_key_without_a_pop_is_refused() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(91), 10_000 * 1_000_000);
        let proposer = gov_addr(90);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let voter = gov_addr(91);
        fund(&mut l, &voter, 30_000 * 1_000_000);

        assert!(
            l.bridge_operator_set().is_none(),
            "the bridge starts with no committee and is inert"
        );

        let mut forged = qtv_governance::CommitteeRotation {
            operators: vec![operator_claim(1, 0), operator_claim(2, 1)],
            threshold: 2,
        };
        let pop_len = forged.operators[1].pop.len();
        forged.operators[1].pop = vec![0u8; pop_len];
        let bad = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: forged },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            bad,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(bad, 12 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BadValue),
            "a key that cannot prove possession sinks the whole rotation"
        );
        assert!(
            l.bridge_operator_set().is_none(),
            "the failed rotation left the bridge inert"
        );

        let good = qtv_governance::CommitteeRotation {
            operators: vec![
                operator_claim(1, 0),
                operator_claim(2, 1),
                operator_claim(3, 2),
            ],
            threshold: 3,
        };
        let rotate = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: good },
                5 * 86_400 + 2,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            rotate,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            5 * 86_400 + 2,
        );
        l.gov_enact(rotate, 18 * 86_400 + 3, TEST_CHAIN).unwrap();
        let set = l.bridge_operator_set().unwrap();
        assert_eq!(set.operators.len(), 3);
        assert_eq!(set.threshold, 3);
        assert!(set.revoked.is_empty());

        let revoke = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::OperatorRevoke { operator_id: 1 },
                10 * 86_400 + 4,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            revoke,
            true,
            qtv_governance::Conviction::Liquid,
            10_000 * 1_000_000,
            10 * 86_400 + 4,
        );
        l.gov_enact(revoke, 23 * 86_400 + 5, TEST_CHAIN).unwrap();
        assert!(
            l.bridge_operator_set().unwrap().is_revoked(1),
            "a vote strikes a single operator from the seated committee"
        );
    }

    #[test]
    fn a_committee_rotation_refuses_a_shared_key_and_a_thin_threshold() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(95), 10_000 * 1_000_000);
        let proposer = gov_addr(94);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let voter = gov_addr(95);
        fund(&mut l, &voter, 30_000 * 1_000_000);

        let shared = qtv_governance::CommitteeRotation {
            operators: vec![
                operator_claim(5, 0),
                operator_claim(5, 1),
                operator_claim(6, 2),
            ],
            threshold: 2,
        };
        let dup = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: shared },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            dup,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(dup, 12 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BadValue),
            "two operator ids may not share one public key"
        );
        assert!(
            l.bridge_operator_set().is_none(),
            "the shared key rotation left the bridge inert"
        );

        let thin = qtv_governance::CommitteeRotation {
            operators: vec![operator_claim(1, 0), operator_claim(2, 1)],
            threshold: 1,
        };
        let single = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: thin },
                5 * 86_400 + 2,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            single,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            5 * 86_400 + 2,
        );
        assert_eq!(
            l.gov_enact(single, 18 * 86_400 + 3, TEST_CHAIN),
            Err(EnactError::BadValue),
            "a committee needs a threshold of at least two"
        );
        assert!(
            l.bridge_operator_set().is_none(),
            "the thin threshold rotation left the bridge inert"
        );
    }

    #[test]
    fn a_committee_rotation_refuses_a_sub_supermajority_threshold() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(91), 10_000 * 1_000_000);
        let proposer = gov_addr(90);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let voter = gov_addr(91);
        fund(&mut l, &voter, 30_000 * 1_000_000);

        let below = qtv_governance::CommitteeRotation {
            operators: vec![
                operator_claim(1, 0),
                operator_claim(2, 1),
                operator_claim(3, 2),
                operator_claim(4, 3),
            ],
            threshold: 2,
        };
        let weak = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: below },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            weak,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(weak, 12 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BadValue),
            "a committee threshold below a two thirds supermajority is refused"
        );
        assert!(
            l.bridge_operator_set().is_none(),
            "the sub supermajority rotation left the bridge inert"
        );
    }

    #[test]
    fn a_committee_rotation_refuses_a_bare_two_thirds_threshold() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(97), 10_000 * 1_000_000);
        let proposer = gov_addr(96);
        fund(&mut l, &proposer, 4_000_000 * 1_000_000);
        let voter = gov_addr(97);
        fund(&mut l, &voter, 30_000 * 1_000_000);

        let bare = qtv_governance::CommitteeRotation {
            operators: vec![
                operator_claim(1, 0),
                operator_claim(2, 1),
                operator_claim(3, 2),
            ],
            threshold: 2,
        };
        let weak = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: bare },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            weak,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(weak, 12 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BadValue),
            "an exactly two thirds threshold on a multiple of three committee is refused"
        );
        assert!(
            l.bridge_operator_set().is_none(),
            "the bare two thirds rotation left the bridge inert"
        );

        let strict = qtv_governance::CommitteeRotation {
            operators: vec![
                operator_claim(1, 0),
                operator_claim(2, 1),
                operator_claim(3, 2),
            ],
            threshold: 3,
        };
        let firm = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::CommitteeRotate { rotation: strict },
                5 * 86_400 + 2,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            firm,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            5 * 86_400 + 2,
        );
        assert_eq!(
            l.gov_enact(firm, 18 * 86_400 + 3, TEST_CHAIN),
            Ok(()),
            "a strict supermajority above two thirds is accepted"
        );
        assert_eq!(
            l.bridge_operator_set().map(|set| set.threshold),
            Some(3),
            "the strict rotation seeded the committee"
        );
    }

    #[test]
    fn a_vote_advances_the_bridge_epoch_and_registers_an_asset() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(93), 10_000 * 1_000_000);
        let proposer = gov_addr(92);
        fund(&mut l, &proposer, 3_000_000 * 1_000_000);
        let voter = gov_addr(93);
        fund(&mut l, &voter, 20_000 * 1_000_000);

        assert_eq!(l.bridge_epoch(), 0);
        let advance = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::EpochAdvance,
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            advance,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(advance, 12 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert_eq!(l.bridge_epoch(), 1, "only a vote advances the epoch");

        let asset = [0xA1u8; 16];
        assert!(l.bridged_asset(&asset).is_none());
        let register = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::AssetRegister {
                    asset_id: asset,
                    cap: 1_000_000,
                    epoch_cap: 250_000,
                    requires_stark: false,
                },
                5 * 86_400 + 2,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            register,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            5 * 86_400 + 2,
        );
        l.gov_enact(register, 18 * 86_400 + 3, TEST_CHAIN).unwrap();
        let registered = l.bridged_asset(&asset).unwrap();
        assert_eq!(registered.cap, 1_000_000);
        assert_eq!(registered.epoch_cap, 250_000);
        assert!(!registered.requires_stark);
    }

    #[test]
    fn governance_refuses_to_register_a_stark_required_asset_while_fri_is_unwired() {
        let mut l = Ledger::new();
        let asset = [0xB7u8; 16];
        assert_eq!(
            l.execute_action(
                &qtv_governance::Action::AssetRegister {
                    asset_id: asset,
                    cap: 1_000_000,
                    epoch_cap: 250_000,
                    requires_stark: true,
                },
                0,
                TEST_CHAIN,
            ),
            Err(EnactError::BadValue),
            "a stark requirement is refused at runtime because no stark is ever verified"
        );
        assert!(
            l.bridged_asset(&asset).is_none(),
            "the asset must not be registered"
        );
    }

    #[test]
    fn a_bridge_migration_needs_a_frozen_bridge_and_records_the_new_vault() {
        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(81), 10_000 * 1_000_000);
        let proposer = gov_addr(80);
        fund(&mut l, &proposer, 1_500_000 * 1_000_000);
        let voter = gov_addr(81);
        fund(&mut l, &voter, 30_000 * 1_000_000);
        let vault = vec![0x0Cu8; 32];

        let open = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::BridgeMigration {
                    vault: vault.clone(),
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            open,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        assert_eq!(
            l.gov_enact(open, 12 * 86_400 + 1, TEST_CHAIN),
            Err(EnactError::BridgeNotFrozen),
            "a migration is rejected while the bridge is open"
        );
        assert!(l.bridge_pool_vault().is_none());

        let freezer = gov_addr(82);
        fund(&mut l, &freezer, 1_500_000 * 1_000_000);
        assert!(l.bridge_freeze_with_fee(&freezer, 0, 0));

        let migrate = l
            .gov_propose(
                &proposer,
                qtv_governance::Track::BridgeMigration,
                qtv_governance::Action::BridgeMigration {
                    vault: vault.clone(),
                },
                0,
            )
            .unwrap();
        l.gov_vote(
            &voter,
            migrate,
            true,
            qtv_governance::Conviction::Liquid,
            8_000 * 1_000_000,
            0,
        );
        l.gov_enact(migrate, 12 * 86_400 + 1, TEST_CHAIN).unwrap();
        assert_eq!(
            l.bridge_pool_vault(),
            Some([0x0Cu8; 32]),
            "the migration records the designated pool vault"
        );
        assert!(
            l.bridge_is_frozen(),
            "the freeze still holds through the migration"
        );
    }

    #[test]
    fn a_governance_migration_routes_bridged_custody_to_the_new_vault() {
        fn migrate(l: &mut Ledger, proposer: &str, voter: &str, vault: Vec<u8>, at: u64) {
            let id = l
                .gov_propose(
                    proposer,
                    qtv_governance::Track::BridgeMigration,
                    qtv_governance::Action::BridgeMigration { vault },
                    at,
                )
                .unwrap();
            l.gov_vote(
                voter,
                id,
                true,
                qtv_governance::Conviction::Liquid,
                8_000 * 1_000_000,
                at,
            );
            l.gov_enact(id, at + 12 * 86_400 + 1, TEST_CHAIN).unwrap();
        }

        let mut l = Ledger::new();
        l.seed_validator_bond(&gov_addr(97), 10_000 * 1_000_000);
        let proposer = gov_addr(96);
        fund(&mut l, &proposer, 3_000_000 * 1_000_000);
        let voter = gov_addr(97);
        fund(&mut l, &voter, 20_000 * 1_000_000);
        let freezer = gov_addr(98);
        fund(&mut l, &freezer, 1_500_000 * 1_000_000);

        let asset = [0xB2u8; 16];
        let recipient = [0xEEu8; 32];
        l.register_bridged_asset(&asset, 10_000_000, 10_000_000, false);
        assert!(l.bridge_freeze_with_fee(&freezer, 0, 0));

        let vault_a = [0x0Au8; 32];
        let vault_b = [0x0Bu8; 32];
        migrate(&mut l, &proposer, &voter, vault_a.to_vec(), 0);
        assert_eq!(l.bridge_pool_vault(), Some(vault_a));

        assert!(l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x01u8; 32],
            asset_id: asset,
            amount: 1_000,
            recipient,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        }));
        assert_eq!(
            l.bridge_vault_custody(&vault_a, &asset),
            1_000,
            "a mint credits the vault that controls the bridge at the time"
        );

        migrate(&mut l, &proposer, &voter, vault_b.to_vec(), 6 * 86_400);
        assert_eq!(l.bridge_pool_vault(), Some(vault_b));
        assert_eq!(
            l.bridge_vault_custody(&vault_b, &asset),
            1_000,
            "the migration carries the old vault's custody to the new vault"
        );
        assert_eq!(
            l.bridge_vault_custody(&vault_a, &asset),
            0,
            "the migration empties the old vault it moved custody from"
        );

        assert!(l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 2,
            source_ref: [0x02u8; 32],
            asset_id: asset,
            amount: 2_000,
            recipient,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        }));
        assert_eq!(
            l.bridge_vault_custody(&vault_b, &asset),
            3_000,
            "a fresh mint adds to the carried custody in the new vault"
        );
        assert_eq!(l.bridge_vault_custody(&vault_a, &asset), 0);

        assert!(l.bridge_burn(&asset, &recipient, 500, &[0x07u8; 32], 42, 1));
        assert_eq!(
            l.bridge_vault_custody(&vault_b, &asset),
            3_000,
            "the burn retires supply but leaves the migrated vault's custody in place"
        );
        assert_eq!(l.bridge_vault_custody(&vault_a, &asset), 0);
    }

    #[test]
    fn a_bridge_mint_without_a_pool_vault_is_refused() {
        let mut l = Ledger::new();
        let asset = [0xC7u8; 16];
        let holder = [0xE1u8; 32];
        l.register_bridged_asset(&asset, 10_000_000, 10_000_000, false);
        let refused = l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x02u8; 32],
            asset_id: asset,
            amount: 1_000,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        });
        assert!(
            !refused,
            "a mint with no pool vault is refused so wrapped tokens are never unbacked"
        );
        assert_eq!(
            l.bridged_supply(&asset),
            0,
            "the refused mint issues no supply"
        );
    }

    #[test]
    fn an_underflowing_vault_debit_fails_closed() {
        let mut l = Ledger::new();
        let asset = [0xC3u8; 16];
        let holder = [0xEEu8; 32];
        l.register_bridged_asset(&asset, 10_000_000, 10_000_000, false);

        let vault = [0x0Au8; 32];
        l.seed_bridge_pool_vault(&vault);
        assert!(l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x01u8; 32],
            asset_id: asset,
            amount: 1_000,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        }));
        assert_eq!(l.bridged_balance(&asset, &holder), 1_000);
        assert_eq!(l.bridged_supply(&asset), 1_000);

        l.seed_bridge_exits_enabled(true);
        l.seed_bridge_payout_cap(10_000_000);
        l.seed_bridge_vault_custody(&vault, &asset, 0);
        assert_eq!(
            l.bridge_vault_custody(&vault, &asset),
            0,
            "the vault holds no custody for this asset"
        );

        l.seed_outstanding_burn(&[0x07u8; 32], &asset, 500, &holder, &[0xEEu8; 32]);
        let settle = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: 9_000,
            asset_id: asset,
            amount: 500,
            holder,
            destination: [0xEEu8; 32],
            burn_ref: [0x07u8; 32],
            outcome: crate::bridge::ExitOutcome::Settle,
        };
        assert!(
            !l.bridge_settle(&settle),
            "a settle beyond the vault custody fails closed"
        );
        assert_eq!(l.bridge_vault_custody(&vault, &asset), 0);
        assert_eq!(
            l.bridged_supply(&asset),
            1_000,
            "the refused settle moves no supply"
        );

        l.seed_outstanding_burn(&[0x08u8; 32], &asset, 500, &holder, &[0xEEu8; 32]);
        let slash = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: 9_000,
            asset_id: asset,
            amount: 500,
            holder,
            destination: [0xEEu8; 32],
            burn_ref: [0x08u8; 32],
            outcome: crate::bridge::ExitOutcome::Slash,
        };
        assert!(
            !l.bridge_slash(&slash),
            "a refund above the vault custody fails closed"
        );
        assert_eq!(
            l.bridged_supply(&asset),
            1_000,
            "the refused refund moves no supply"
        );
    }

    #[test]
    fn the_deposit_burn_settle_cycle_conserves_reserves_for_the_watchtower() {
        let mut l = Ledger::new();
        let asset = [0x5au8; 16];
        let holder = [0x42u8; 32];
        let vault = [0x0bu8; 32];
        let destination = [0x99u8; 32];
        let chain_id = 9_000u64;
        l.register_bridged_asset(&asset, 10_000_000, 10_000_000, false);
        l.seed_bridge_pool_vault(&vault);

        assert!(l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: chain_id as u32,
            route_id: 0,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x01u8; 32],
            asset_id: asset,
            amount: 1_000,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: u64::MAX,
        }));
        assert_eq!(
            l.bridge_reserve_state(&asset),
            Some((1_000, 1_000)),
            "a deposit credits custody and supply together"
        );
        assert!(l.bridge_reserves_conserved(&asset));

        l.seed_bridge_exits_enabled(true);
        l.seed_bridge_payout_cap(10_000_000);

        let event_index = l.block_events().len() as u64;
        let nonce = 7u64;
        assert!(l.bridge_burn(&asset, &holder, 400, &destination, chain_id, nonce));
        assert_eq!(
            l.bridge_reserve_state(&asset),
            Some((1_000, 600)),
            "the burn removes wrapped supply while the native custody is still held for the outstanding exit"
        );
        assert!(
            l.bridge_reserves_conserved(&asset),
            "custody covers supply while the exit is outstanding"
        );

        let burn_ref = bridge_burn_ref(
            chain_id,
            &l.chain_genesis_hash(),
            &asset,
            &holder,
            400,
            &destination,
            nonce,
            event_index,
        );
        let settle = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 0,
            dest_chain: chain_id as u32,
            asset_id: asset,
            amount: 400,
            holder,
            destination,
            burn_ref,
            outcome: crate::bridge::ExitOutcome::Settle,
        };
        assert!(
            l.bridge_settle(&settle),
            "the settle releases the native custody for the proven burn"
        );
        assert_eq!(
            l.bridge_reserve_state(&asset),
            Some((600, 600)),
            "custody and supply realign once the exit settles on the source chain"
        );
        assert!(l.bridge_reserves_conserved(&asset));
    }

    #[test]
    fn a_bridge_exit_conserves_one_to_one_crediting_the_holder_not_the_destination() {
        let mut l = Ledger::new();
        let asset = [0x7au8; 16];
        let holder = [0x42u8; 32];
        let destination = [0x99u8; 32];
        let vault = [0x0bu8; 32];
        let chain_id = 9_000u64;
        l.register_bridged_asset(&asset, 10_000_000, 10_000_000, false);
        l.seed_bridge_pool_vault(&vault);
        l.seed_bridge_exits_enabled(true);
        l.seed_bridge_payout_cap(10_000_000);

        assert!(l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: chain_id as u32,
            route_id: 0,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x01u8; 32],
            asset_id: asset,
            amount: 1_000,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: u64::MAX,
        }));
        assert_eq!(l.bridge_reserve_state(&asset), Some((1_000, 1_000)));

        let settle_index = l.block_events().len() as u64;
        assert!(l.bridge_burn(&asset, &holder, 400, &destination, chain_id, 7));
        let settle_ref = bridge_burn_ref(
            chain_id,
            &l.chain_genesis_hash(),
            &asset,
            &holder,
            400,
            &destination,
            7,
            settle_index,
        );
        assert_eq!(
            l.bridge_reserve_state(&asset),
            Some((1_000, 600)),
            "the burn retires wrapped supply while the native custody stays held"
        );

        let swapped = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: chain_id as u32,
            asset_id: asset,
            amount: 400,
            holder: destination,
            destination: holder,
            burn_ref: settle_ref,
            outcome: crate::bridge::ExitOutcome::Settle,
        };
        assert!(
            !l.bridge_settle(&swapped),
            "a settle keyed by the foreign destination cannot match the on-chain holder"
        );
        assert_eq!(l.bridge_reserve_state(&asset), Some((1_000, 600)));

        let settle = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: chain_id as u32,
            asset_id: asset,
            amount: 400,
            holder,
            destination,
            burn_ref: settle_ref,
            outcome: crate::bridge::ExitOutcome::Settle,
        };
        let side_before = l.side_events().len();
        assert!(l.bridge_settle(&settle));
        assert_eq!(
            l.bridge_reserve_state(&asset),
            Some((600, 600)),
            "the settle debits custody by the amount and leaves supply where the burn left it"
        );
        assert_eq!(
            l.bridged_balance(&asset, &destination),
            0,
            "the settle credits no on-chain balance to the foreign destination"
        );
        match l.side_events()[side_before..]
            .iter()
            .find(|e| matches!(e, SideEvent::BridgeSettle { .. }))
        {
            Some(SideEvent::BridgeSettle { beneficiary, .. }) => assert_eq!(
                *beneficiary, destination,
                "the settle proof targets the foreign destination"
            ),
            _ => panic!("the settle emits a bridge settle side event"),
        }

        let slash_index = l.block_events().len() as u64;
        let pre_supply = l.bridged_supply(&asset);
        assert!(l.bridge_burn(&asset, &holder, 200, &destination, chain_id, 8));
        let slash_ref = bridge_burn_ref(
            chain_id,
            &l.chain_genesis_hash(),
            &asset,
            &holder,
            200,
            &destination,
            8,
            slash_index,
        );
        assert_eq!(l.bridged_supply(&asset), pre_supply - 200);

        let wrong_holder = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: chain_id as u32,
            asset_id: asset,
            amount: 200,
            holder: destination,
            destination: holder,
            burn_ref: slash_ref,
            outcome: crate::bridge::ExitOutcome::Slash,
        };
        assert!(
            !l.bridge_slash(&wrong_holder),
            "a slash that would credit a non-holder is refused"
        );
        assert_eq!(l.bridged_supply(&asset), pre_supply - 200);

        let holder_before = l.bridged_balance(&asset, &holder);
        let slash = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: chain_id as u32,
            asset_id: asset,
            amount: 200,
            holder,
            destination,
            burn_ref: slash_ref,
            outcome: crate::bridge::ExitOutcome::Slash,
        };
        let side_before = l.side_events().len();
        assert!(l.bridge_slash(&slash));
        assert_eq!(
            l.bridged_supply(&asset),
            pre_supply,
            "the slash re-mints exactly the burned amount so supply returns to its pre-burn value"
        );
        assert_eq!(
            l.bridged_balance(&asset, &holder),
            holder_before + 200,
            "the re-mint credits the on-chain holder"
        );
        assert_eq!(
            l.bridged_balance(&asset, &destination),
            0,
            "the re-mint credits no balance to the foreign destination"
        );
        match l.side_events()[side_before..]
            .iter()
            .find(|e| matches!(e, SideEvent::BridgeSlash { .. }))
        {
            Some(SideEvent::BridgeSlash { beneficiary, .. }) => assert_eq!(
                *beneficiary, holder,
                "the slash refund is owed to the on-chain holder"
            ),
            _ => panic!("the slash emits a bridge slash side event"),
        }
    }

    #[test]
    fn a_settle_naming_another_destination_than_the_burn_is_refused() {
        let mut l = Ledger::new();
        let vault = [0x0Fu8; 32];
        let asset = [0xa1u8; 16];
        let holder = [0x22u8; 32];
        l.seed_bridge_pool_vault(&vault);
        l.seed_bridge_exits_enabled(true);
        l.seed_bridge_payout_cap(u128::MAX);
        l.register_bridged_asset(&asset, u128::MAX, u128::MAX, false);
        l.seed_bridge_vault_custody(&vault, &asset, 1_000_000);
        l.seed_outstanding_burn(&[0x61u8; 32], &asset, 500, &holder, &[0xEEu8; 32]);
        let mut settle = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: 9_000,
            asset_id: asset,
            amount: 500,
            holder,
            destination: [0xDDu8; 32],
            burn_ref: [0x61u8; 32],
            outcome: crate::bridge::ExitOutcome::Settle,
        };
        assert!(
            !l.bridge_settle(&settle),
            "the holder asked to be paid at 0xEE, a payout elsewhere is not this exit"
        );
        settle.destination = [0xEEu8; 32];
        assert!(
            l.bridge_settle(&settle),
            "the burn's own destination settles"
        );
    }

    #[test]
    fn a_slash_beyond_the_vault_custody_is_refused() {
        let mut l = Ledger::new();
        let asset = [0x7bu8; 16];
        let holder = [0x43u8; 32];
        let destination = [0x9au8; 32];
        let vault = [0x0cu8; 32];
        l.register_bridged_asset(&asset, 10_000_000, 10_000_000, false);
        l.seed_bridge_pool_vault(&vault);
        l.seed_bridge_exits_enabled(true);
        l.seed_bridge_payout_cap(10_000_000);

        l.seed_outstanding_burn(&[0x51u8; 32], &asset, 500, &holder, &destination);
        let slash = crate::bridge::ExitFact {
            version: crate::bridge::EXIT_FACT_VERSION,
            corridor: 1,
            dest_chain: 9_000,
            asset_id: asset,
            amount: 500,
            holder,
            destination,
            burn_ref: [0x51u8; 32],
            outcome: crate::bridge::ExitOutcome::Slash,
        };
        assert!(
            !l.bridge_slash(&slash),
            "a re-mint above the vault custody is refused so wrapped supply is never unbacked"
        );
        assert_eq!(
            l.bridged_supply(&asset),
            0,
            "the refused slash mints no supply"
        );
        assert_eq!(l.bridged_balance(&asset, &holder), 0);
    }

    #[test]
    fn a_seeded_outstanding_burn_resolves_by_settle_xor_slash_and_never_twice() {
        let mut st = 0x0fed_cba9_8765_4321u64;
        let mut rng = || {
            st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut l = Ledger::new();
        let vault = [0x0Fu8; 32];
        let asset = [0xa1u8; 16];
        let beneficiary = [0x22u8; 32];
        l.seed_bridge_pool_vault(&vault);
        l.seed_bridge_exits_enabled(true);
        l.seed_bridge_payout_cap(u128::MAX);
        l.register_bridged_asset(&asset, u128::MAX, u128::MAX, false);
        l.seed_bridge_vault_custody(&vault, &asset, u128::MAX / 4);
        for i in 0..600u64 {
            let mut burn_ref = [0u8; 32];
            burn_ref[..8].copy_from_slice(&i.to_le_bytes());
            let amount = 100u128;
            l.seed_outstanding_burn(&burn_ref, &asset, amount, &beneficiary, &[0xEEu8; 32]);
            let settle = crate::bridge::ExitFact {
                version: crate::bridge::EXIT_FACT_VERSION,
                corridor: 1,
                dest_chain: 9_000,
                asset_id: asset,
                amount,
                holder: beneficiary,
                destination: [0xEEu8; 32],
                burn_ref,
                outcome: crate::bridge::ExitOutcome::Settle,
            };
            let slash = crate::bridge::ExitFact {
                version: crate::bridge::EXIT_FACT_VERSION,
                corridor: 1,
                dest_chain: 9_000,
                asset_id: asset,
                amount,
                holder: beneficiary,
                destination: [0xEEu8; 32],
                burn_ref,
                outcome: crate::bridge::ExitOutcome::Slash,
            };
            let (first, second) = if rng() % 2 == 0 {
                (l.bridge_settle(&settle), l.bridge_slash(&slash))
            } else {
                (l.bridge_slash(&slash), l.bridge_settle(&settle))
            };
            assert!(first, "the first resolution of a fresh burn succeeds");
            assert!(
                !second,
                "a burn already resolved by settle or slash cannot be resolved a second time"
            );
            assert!(
                l.bridge_exit_settled(&burn_ref),
                "the resolved burn is marked settled"
            );
        }
    }

    #[test]
    fn a_mint_credit_that_would_overflow_the_holder_balance_is_refused_not_saturated() {
        let mut l = Ledger::new();
        let asset = [0xC4u8; 16];
        let holder = [0xEFu8; 32];
        l.register_bridged_asset(&asset, u128::MAX, u128::MAX, false);
        l.set_bridged_balance(&asset, &holder, u128::MAX - 10);

        let refused = l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x44u8; 32],
            asset_id: asset,
            amount: 100,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        });
        assert!(
            !refused,
            "a credit that would overflow the holder balance is refused"
        );
        assert_eq!(
            l.bridged_balance(&asset, &holder),
            u128::MAX - 10,
            "the refused mint leaves the balance unsaturated"
        );
        assert!(
            !l.bridge_reference_seen(1, &[0x44u8; 32]),
            "the refused mint leaves the reference unseen"
        );
    }

    #[test]
    fn a_mint_credit_that_would_overflow_the_vault_custody_is_refused_not_saturated() {
        let mut l = Ledger::new();
        let asset = [0xC5u8; 16];
        let holder = [0xF0u8; 32];
        let vault = [0x0Du8; 32];
        l.register_bridged_asset(&asset, u128::MAX, u128::MAX, false);
        l.set_bridge_pool_vault(&vault);
        l.set_bridge_vault_custody(&vault, &asset, u128::MAX - 10);

        let refused = l.bridge_mint(&crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain: 1,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x55u8; 32],
            asset_id: asset,
            amount: 100,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        });
        assert!(
            !refused,
            "a credit that would overflow the vault custody is refused"
        );
        assert_eq!(
            l.bridge_vault_custody(&vault, &asset),
            u128::MAX - 10,
            "the refused mint leaves the custody unsaturated"
        );
        assert_eq!(
            l.bridged_balance(&asset, &holder),
            0,
            "the refused mint credits no balance"
        );
        assert_eq!(
            l.bridged_supply(&asset),
            0,
            "the refused mint moves no supply"
        );
        assert!(
            !l.bridge_reference_seen(1, &[0x55u8; 32]),
            "the refused mint leaves the reference unseen"
        );
    }

    #[test]
    fn a_random_walk_of_bridge_mints_keeps_supply_equal_to_custody_and_within_cap() {
        let mut st = 0x0123_4567_89ab_cdefu64;
        let mut rng = || {
            st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut l = Ledger::new();
        let vault = [0x0Fu8; 32];
        l.set_bridge_pool_vault(&vault);
        let assets = [[0xa1u8; 16], [0xa2u8; 16], [0xa3u8; 16]];
        let mut expected: std::collections::BTreeMap<[u8; 16], u128> = Default::default();
        for a in &assets {
            l.register_bridged_asset(a, 50_000, u128::MAX, false);
            expected.insert(*a, 0);
        }
        let mut nonce = 0u64;
        for _ in 0..4000 {
            let a = assets[(rng() % 3) as usize];
            let amt = (rng() % 400) as u128;
            if amt > 0 {
                nonce += 1;
                let mut sref = [0u8; 32];
                sref[..8].copy_from_slice(&nonce.to_le_bytes());
                let minted = l.bridge_mint(&crate::bridge::Fact {
                    version: crate::bridge::FACT_VERSION,
                    source_chain: 1,
                    dest_chain: 9_000,
                    route_id: 7,
                    direction: crate::bridge::Direction::Deposit,
                    nonce,
                    source_ref: sref,
                    asset_id: a,
                    amount: amt,
                    recipient: [0xEEu8; 32],
                    finality_depth: 6,
                    observed_height: 10,
                    expiry_height: 1_000_000,
                });
                if minted {
                    *expected.get_mut(&a).expect("registered asset") += amt;
                }
            }
            for a in &assets {
                let supply = l.bridged_supply(a);
                assert_eq!(
                    supply, expected[a],
                    "supply drifted from the sum of admitted mints"
                );
                assert_eq!(
                    supply,
                    l.bridge_vault_custody(&vault, a),
                    "supply is not backed one for one by custody"
                );
                assert!(supply <= 50_000, "supply exceeded the per-asset cap");
            }
        }
    }

    #[test]
    fn a_shared_reference_on_two_corridors_both_mint_and_a_same_corridor_replay_is_refused() {
        let mut l = Ledger::new();
        let asset = [0xD6u8; 16];
        let holder = [0xF1u8; 32];
        let vault = [0x0Eu8; 32];
        l.register_bridged_asset(&asset, u128::MAX, u128::MAX, false);
        l.set_bridge_pool_vault(&vault);
        let shared = |source_chain: u32| crate::bridge::Fact {
            version: crate::bridge::FACT_VERSION,
            source_chain,
            dest_chain: 9_000,
            route_id: 7,
            direction: crate::bridge::Direction::Deposit,
            nonce: 1,
            source_ref: [0x77u8; 32],
            asset_id: asset,
            amount: 1_000,
            recipient: holder,
            finality_depth: 6,
            observed_height: 10,
            expiry_height: 100,
        };
        assert!(
            l.bridge_mint(&shared(1)),
            "the first corridor deposit mints"
        );
        assert!(
            l.bridge_mint(&shared(2)),
            "a distinct deposit on another corridor sharing the reference must mint, not lock funds"
        );
        assert_eq!(
            l.bridged_balance(&asset, &holder),
            2_000,
            "both corridor deposits are credited"
        );
        assert!(
            !l.bridge_mint(&shared(1)),
            "a same corridor replay is refused"
        );
        assert!(
            !l.bridge_mint(&shared(2)),
            "a same corridor replay is refused"
        );
        assert_eq!(
            l.bridged_balance(&asset, &holder),
            2_000,
            "the replays credit nothing"
        );
        assert!(
            l.bridge_reference_seen(1, &[0x77u8; 32]),
            "the reference is marked on corridor 1"
        );
        assert!(
            l.bridge_reference_seen(2, &[0x77u8; 32]),
            "and independently on corridor 2"
        );
    }

    #[test]
    fn a_mainnet_start_day_in_the_past_is_refused() {
        let mut l = Ledger::new();
        let now = 20_000 * 86_400;
        assert_eq!(
            l.apply_parameter(b"mainnet_start", &0u64.to_le_bytes(), now),
            Err(EnactError::BadValue)
        );
        assert_eq!(
            l.apply_parameter(b"mainnet_start", &19_999u64.to_le_bytes(), now),
            Err(EnactError::BadValue)
        );
        assert!(l
            .apply_parameter(b"mainnet_start", &20_001u64.to_le_bytes(), now)
            .is_ok());
        assert_eq!(l.stake_mainnet_start(), 20_001);
    }

    #[test]
    fn a_registered_gateway_is_recognised_and_a_parameter_sets_it() {
        let mut l = Ledger::new();
        let gateway = qtv_idfmt::render_address(&[0x0Du8; 32]).unwrap();
        assert!(!l.is_bridge_gateway(&gateway));
        l.apply_parameter(b"bridge_gateway", &[0x0Du8; 32], 0)
            .unwrap();
        assert_eq!(l.bridge_gateway(), Some([0x0Du8; 32]));
        assert!(l.is_bridge_gateway(&gateway));
        assert!(!l.is_bridge_gateway(&gov_addr(90)));
    }

    #[test]
    fn a_bond_records_a_native_bond_event() {
        let mut l = Ledger::new();
        let addr = gov_addr(60);
        fund(&mut l, &addr, 10_000 * 1_000_000);
        assert!(l.bond_with_fee(&addr, 2_000 * 1_000_000, 500, 0));
        let events = l.block_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].contract, NATIVE_EVENT_SOURCE);
        assert_eq!(events[0].selector, EVENT_BOND);
        let mut decoder = Decoder::new(&events[0].data);
        assert_eq!(decoder.get_bytes().unwrap(), addr.as_bytes());
        assert_eq!(decoder.get_u64().unwrap(), 2_000 * 1_000_000);
        assert_eq!(decoder.get_u64().unwrap(), 500);
    }

    #[test]
    fn an_unbond_records_a_native_unbond_event() {
        let mut l = Ledger::new();
        let addr = gov_addr(61);
        fund(&mut l, &addr, 10_000 * 1_000_000);
        assert!(l.bond_with_fee(&addr, 2_000 * 1_000_000, 0, 0));
        l.clear_block_events();
        assert!(l.request_stake_exit(&addr, qtv_staking::BOND_LOCK_DAYS));
        assert!(l.withdraw_stake(&addr, qtv_staking::EARLIEST_EXIT_DAYS));
        let events = l.block_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].selector, EVENT_UNBOND);
        let mut decoder = Decoder::new(&events[0].data);
        assert_eq!(decoder.get_bytes().unwrap(), addr.as_bytes());
        assert_eq!(decoder.get_u64().unwrap(), 2_000 * 1_000_000);
    }

    #[test]
    fn a_slash_records_a_native_slash_event() {
        let mut l = Ledger::new();
        let addr = gov_addr(62);
        fund(&mut l, &addr, 10_000 * 1_000_000);
        assert!(l.bond_with_fee(&addr, 2_000 * 1_000_000, 0, 0));
        l.clear_block_events();
        assert!(l.slash_validator(&addr));
        let events = l.block_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].selector, EVENT_SLASH);
        let mut decoder = Decoder::new(&events[0].data);
        assert_eq!(decoder.get_bytes().unwrap(), addr.as_bytes());
        assert_eq!(decoder.get_u64().unwrap(), 2_000 * 1_000_000);
    }

    #[test]
    fn a_mint_records_a_native_mint_event() {
        let mut l = Ledger::new();
        let target = gov_addr(63);
        l.execute_action(
            &Action::Mint {
                to: [63u8; 32].to_vec(),
                amount: 5_000,
            },
            0,
            TEST_CHAIN,
        )
        .unwrap();
        let events = l.block_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].selector, EVENT_MINT);
        let mut decoder = Decoder::new(&events[0].data);
        assert_eq!(decoder.get_bytes().unwrap(), target.as_bytes());
        assert_eq!(decoder.get_u64().unwrap(), 5_000);
    }

    #[test]
    fn governance_mint_has_no_cap_and_may_issue_any_amount() {
        let mut l = Ledger::new();
        l.credit_supply(10_000_000 * 1_000_000);
        let before = l.total_supply();
        let huge = before.saturating_mul(1_000);
        l.execute_action(
            &Action::Mint {
                to: [63u8; 32].to_vec(),
                amount: huge,
            },
            0,
            TEST_CHAIN,
        )
        .expect("governance may mint any amount");
        assert_eq!(l.total_supply(), before + huge);
    }
    #[test]
    fn a_bridge_anchor_referendum_is_refused_before_it_takes_a_deposit() {
        let mut l = Ledger::new();
        let proposer = gov_addr(65);
        let deposit = qtv_governance::Track::BridgeMigration.deposit();
        fund(&mut l, &proposer, deposit);
        let action = qtv_governance::Action::BridgeAnchorSet {
            corridor: 1,
            anchor: vec![7u8; 32],
        };
        assert!(l
            .gov_propose(&proposer, qtv_governance::Track::BridgeMigration, action, 0)
            .is_none());
        assert_eq!(l.balance(&proposer), deposit);
    }

    #[test]
    fn a_reward_accrual_records_a_native_reward_event() {
        let mut l = Ledger::new();
        let addr = gov_addr(64);
        fund(&mut l, &addr, 10_000 * 1_000_000);
        assert!(l.bond_with_fee(&addr, 2_000 * 1_000_000, 0, 0));
        l.set_stake_mainnet_start(0);
        l.set_execution_height(qtv_staking::REWARD_PERIOD_BLOCKS);
        l.set_stake_price(1);
        l.set_stake_pool(1_000_000 * 1_000_000);
        l.credit_supply(1_000_000 * 1_000_000);
        l.clear_block_events();
        let paid = l.accrue_reward(&addr, 400);
        assert!(paid > 0);
        let events = l.block_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].selector, EVENT_REWARD);
        let mut decoder = Decoder::new(&events[0].data);
        assert_eq!(decoder.get_bytes().unwrap(), addr.as_bytes());
        assert_eq!(decoder.get_u64().unwrap(), paid);
    }

    #[test]
    fn a_slash_takes_the_whole_bond_out_of_the_staked_total() {
        let mut l = Ledger::new();
        let guilty = gov_addr(91);
        let honest = gov_addr(92);
        fund(&mut l, &guilty, 5_000 * 1_000_000);
        fund(&mut l, &honest, 5_000 * 1_000_000);
        assert!(l.bond_with_fee(&guilty, 2_000 * 1_000_000, 0, 0));
        assert!(l.bond_with_fee(&honest, 2_000 * 1_000_000, 0, 0));
        assert_eq!(l.total_staked(), 4_000 * 1_000_000);

        l.slash_stake(&guilty, qtv_staking::Fault::Attributable);

        assert_eq!(
            l.total_staked(),
            2_000 * 1_000_000,
            "the staked total counts only the bonds that still exist"
        );
    }

    #[test]
    fn an_inner_commit_is_still_reversed_by_an_outer_rollback() {
        let mut l = Ledger::new();
        let addr = gov_addr(77);
        fund(&mut l, &addr, 1_000);
        let root_before = l.q_root();

        let applied = l.apply_atomic(|l| {
            let inner = l.apply_atomic(|l| {
                let mut account = l.account(&addr);
                account.balance = 42;
                l.set_account(&addr, &account);
                true
            });
            assert!(inner, "the inner transition commits");
            false
        });

        assert!(!applied, "the outer transition declined");
        assert_eq!(
            l.balance(&addr),
            1_000,
            "an inner commit survived an outer rollback"
        );
        assert_eq!(l.q_root(), root_before, "the state root did not return");
    }

    #[test]
    fn a_rolled_back_transition_does_not_leave_the_block_charged_for_its_leaves() {
        let mut l = Ledger::new();
        l.seed_supply(1_000_000);
        l.clear_block_fresh_leaves();
        let before = l.block_fresh_leaves();

        let applied = l.apply_atomic(|l| {
            for i in 0..16u64 {
                let addr = gov_addr(100 + i as u8);
                let mut account = l.account(&addr);
                account.balance = 5;
                l.set_account(&addr, &account);
            }
            false
        });

        assert!(!applied, "the transition declined");
        assert_eq!(
            l.block_fresh_leaves(),
            before,
            "a rolled back transition left the block charged for leaves it did not keep"
        );
    }

    #[test]
    fn apply_atomic_rolls_back_every_write_and_event_when_a_transition_faults() {
        let mut l = Ledger::new();
        let addr = gov_addr(70);
        fund(&mut l, &addr, 1_000);
        let root_before = l.q_root();

        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let applied = l.apply_atomic(|l| {
            let mut account = l.account(&addr);
            account.balance = 42;
            l.set_account(&addr, &account);
            l.record_transfer_event(&addr, &addr, 1, 0);
            panic!("a fault partway through the transition");
        });
        std::panic::set_hook(previous);

        assert!(!applied, "a faulted transition does not apply");
        assert_eq!(
            l.balance(&addr),
            1_000,
            "the balance is exactly as it began"
        );
        assert_eq!(l.q_root(), root_before, "the state root is unmoved");
        assert!(
            l.block_events().is_empty(),
            "the faulted transition left no event"
        );
    }

    #[test]
    fn apply_atomic_keeps_the_writes_of_a_transition_that_completes() {
        let mut l = Ledger::new();
        let addr = gov_addr(71);
        fund(&mut l, &addr, 1_000);
        let applied = l.apply_atomic(|l| {
            let mut account = l.account(&addr);
            account.balance = 42;
            l.set_account(&addr, &account);
            l.record_transfer_event(&addr, &addr, 5, 0);
            true
        });
        assert!(applied, "a completed transition applies");
        assert_eq!(l.balance(&addr), 42, "the write stands");
        assert_eq!(l.block_events().len(), 1, "the event stands");
    }

    type BurnLeaf = ([u8; 16], [u8; 32], u128, [u8; 32], u64, u64, u64, [u8; 32]);

    fn decode_burn_leaf(data: &[u8]) -> BurnLeaf {
        let mut d = Decoder::new(data);
        let asset = <[u8; 16]>::try_from(d.get_bytes().unwrap()).unwrap();
        let holder = <[u8; 32]>::try_from(d.get_bytes().unwrap()).unwrap();
        let amount = d.get_u128().unwrap();
        let destination = <[u8; 32]>::try_from(d.get_bytes().unwrap()).unwrap();
        let chain_id = d.get_u64().unwrap();
        let sender_nonce = d.get_u64().unwrap();
        let event_index = d.get_u64().unwrap();
        let burn_ref = <[u8; 32]>::try_from(d.get_bytes().unwrap()).unwrap();
        d.finish().unwrap();
        (
            asset,
            holder,
            amount,
            destination,
            chain_id,
            sender_nonce,
            event_index,
            burn_ref,
        )
    }

    fn seed_burnable(l: &mut Ledger, asset: &[u8; 16], holder: &[u8; 32], supply: u128) {
        l.set_bridged_asset(
            asset,
            &QAsset {
                supply,
                cap: supply,
                epoch_cap: supply,
                requires_stark: false,
            },
        );
        l.set_bridged_balance(asset, holder, supply);
    }

    #[test]
    fn two_identical_burns_get_distinct_recomputable_refs() {
        let mut l = Ledger::new();
        let asset = [7u8; 16];
        let holder = [9u8; 32];
        let destination = [0xEE; 32];
        let chain_id = 42u64;
        seed_burnable(&mut l, &asset, &holder, 1_000_000);

        assert!(l.bridge_burn(&asset, &holder, 100_000, &destination, chain_id, 0));
        assert!(l.bridge_burn(&asset, &holder, 100_000, &destination, chain_id, 0));
        let first = decode_burn_leaf(&l.block_events()[0].data);
        let second = decode_burn_leaf(&l.block_events()[1].data);

        assert_eq!(first.6, 0, "the first burn sits at event index zero");
        assert_eq!(second.6, 1, "the second burn sits at the next event index");
        assert_ne!(
            first.7, second.7,
            "two identical burns in one block get distinct refs"
        );
        assert_eq!(
            first.7,
            bridge_burn_ref(
                first.4,
                &l.chain_genesis_hash(),
                &first.0,
                &first.1,
                first.2,
                &first.3,
                first.5,
                first.6
            ),
            "the first ref recomputes from its leaf fields"
        );
        assert_eq!(
            second.7,
            bridge_burn_ref(
                second.4,
                &l.chain_genesis_hash(),
                &second.0,
                &second.1,
                second.2,
                &second.3,
                second.5,
                second.6,
            ),
            "the second ref recomputes from its leaf fields"
        );

        l.clear_block_events();
        assert!(l.bridge_burn(&asset, &holder, 100_000, &destination, chain_id, 1));
        let third = decode_burn_leaf(&l.block_events()[0].data);
        assert_eq!(third.6, 0, "a fresh block restarts the event index");
        assert_ne!(
            third.7, first.7,
            "an identical burn in a later block differs by the sender nonce"
        );
        assert_eq!(
            third.7,
            bridge_burn_ref(
                third.4,
                &l.chain_genesis_hash(),
                &third.0,
                &third.1,
                third.2,
                &third.3,
                third.5,
                third.6
            ),
            "the later ref recomputes from its leaf fields"
        );
    }

    #[test]
    fn a_burn_inclusion_proof_verifies_under_the_block_event_root() {
        let mut l = Ledger::new();
        let asset = [7u8; 16];
        let holder = [9u8; 32];
        let destination = [0xEE; 32];
        let chain_id = 42u64;
        seed_burnable(&mut l, &asset, &holder, 1_000_000);

        l.record_transfer_event("qtv1payer", "qtv1payee", 10, 1);
        assert!(l.bridge_burn(&asset, &holder, 100_000, &destination, chain_id, 0));
        l.record_transfer_event("qtv1other", "qtv1sink", 5, 1);

        let leaf = decode_burn_leaf(&l.block_events()[1].data);
        let burn_ref = leaf.7;
        let inclusion = l.prove_bridge_burn(&burn_ref).expect("the burn is present");
        assert_eq!(inclusion.event_index, 1);
        assert_eq!(
            bridge_burn_leaf_ref(&l.block_events()[1].data),
            Some(burn_ref)
        );

        let leaves: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        let root = qtv_block::event_root(&leaves);
        assert!(qtv_block::verify_inclusion(
            &root,
            &inclusion.leaf,
            &inclusion.proof
        ));
    }

    #[test]
    fn a_tampered_burn_leaf_or_branch_does_not_verify() {
        let mut l = Ledger::new();
        let asset = [7u8; 16];
        let holder = [9u8; 32];
        seed_burnable(&mut l, &asset, &holder, 1_000_000);
        l.record_transfer_event("qtv1a", "qtv1b", 10, 1);
        assert!(l.bridge_burn(&asset, &holder, 100_000, &[0xEE; 32], 42, 0));
        l.record_transfer_event("qtv1c", "qtv1d", 5, 1);
        l.record_transfer_event("qtv1e", "qtv1f", 5, 1);

        let burn_ref = decode_burn_leaf(&l.block_events()[1].data).7;
        let inclusion = l.prove_bridge_burn(&burn_ref).unwrap();
        let leaves: Vec<Vec<u8>> = l.block_events().iter().map(BlockEvent::encode).collect();
        let root = qtv_block::event_root(&leaves);

        let mut tampered_leaf = inclusion.leaf.clone();
        let last = tampered_leaf.len() - 1;
        tampered_leaf[last] ^= 0xff;
        assert!(!qtv_block::verify_inclusion(
            &root,
            &tampered_leaf,
            &inclusion.proof
        ));

        let mut wrong_branch = inclusion.proof.clone();
        wrong_branch.steps[0].sibling[0] ^= 0xff;
        assert!(!qtv_block::verify_inclusion(
            &root,
            &inclusion.leaf,
            &wrong_branch
        ));
    }

    #[test]
    fn an_unknown_burn_ref_has_no_inclusion_proof() {
        let mut l = Ledger::new();
        let asset = [7u8; 16];
        let holder = [9u8; 32];
        seed_burnable(&mut l, &asset, &holder, 1_000_000);
        assert!(l.bridge_burn(&asset, &holder, 100_000, &[0xEE; 32], 42, 0));
        assert!(l.prove_bridge_burn(&[0x00; 32]).is_none());
    }
}

pub const NATIVE_EVENT_SOURCE: &str = "qtv/native";

pub const SLASH_DISPOSITION_BURN: &str = "burn";
pub const SLASH_DISPOSITION_TREASURY: &str = "treasury";

fn attest_key_degenerate(attest_pk: &[u8]) -> bool {
    <&[u8; qtv_crypto::ml_dsa::PUBLIC_KEY_BYTES]>::try_from(attest_pk)
        .is_ok_and(qtv_crypto::ml_dsa::public_key_is_degenerate)
}

pub const EVENT_TRANSFER: [u8; 4] = *b"QXFR";
pub const EVENT_BOND: [u8; 4] = *b"QBND";
pub const EVENT_UNBOND: [u8; 4] = *b"QUBD";
pub const EVENT_SLASH: [u8; 4] = *b"QSLH";
pub const EVENT_MINT: [u8; 4] = *b"QMNT";
pub const EVENT_REWARD: [u8; 4] = *b"QRWD";
pub const EVENT_BRIDGE_MINT: [u8; 4] = *b"QBMT";
pub const EVENT_BRIDGE_BURN: [u8; 4] = *b"QBBN";
pub const EVENT_BRIDGE_SETTLE: [u8; 4] = *b"QBSE";
pub const EVENT_BRIDGE_SLASH: [u8; 4] = *b"QBSL";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEvent {
    pub contract: String,
    pub selector: [u8; 4],
    pub data: Vec<u8>,
    pub tx: String,
}

impl BlockEvent {
    pub fn encode(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder.put_bytes(self.contract.as_bytes());
        encoder.put_bytes(&self.selector);
        encoder.put_bytes(&self.data);
        encoder.put_bytes(self.tx.as_bytes());
        encoder.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut decoder = Decoder::new(bytes);
        let contract = String::from_utf8(decoder.get_bytes().ok()?.to_vec()).ok()?;
        let selector = <[u8; 4]>::try_from(decoder.get_bytes().ok()?).ok()?;
        let data = decoder.get_bytes().ok()?.to_vec();
        let tx = if decoder.remaining() > 0 {
            String::from_utf8(decoder.get_bytes().ok()?.to_vec()).ok()?
        } else {
            String::new()
        };
        Some(BlockEvent {
            contract,
            selector,
            data,
            tx,
        })
    }

    pub fn native(kind: [u8; 4], data: Vec<u8>) -> Self {
        BlockEvent {
            contract: NATIVE_EVENT_SOURCE.to_string(),
            selector: kind,
            data,
            tx: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SideEvent {
    GovPropose {
        referendum: u64,
        proposer: String,
        track: u8,
        action: &'static str,
        deposit: u64,
    },
    GovVote {
        referendum: u64,
        voter: String,
        aye: bool,
        conviction: u8,
        stake: u64,
    },
    GovTally {
        referendum: u64,
        status: &'static str,
        aye_stake: u128,
        nay_stake: u128,
    },
    GovEnact {
        referendum: u64,
        action: &'static str,
        proposal_hash: [u8; 32],
    },
    Mint {
        to: String,
        amount: u64,
    },
    Spend {
        source: String,
        to: String,
        amount: u64,
    },
    Parameter {
        key: Vec<u8>,
        value: Vec<u8>,
    },
    Blacklist {
        target: String,
    },
    Freeze {
        target: String,
    },
    Unfreeze {
        target: String,
    },
    RecoverySeizure {
        victim: String,
        from: String,
        amount: u64,
        scope: [u8; 32],
    },
    RecoveryCredit {
        victim: String,
        amount: u64,
        scope: [u8; 32],
    },
    GuardianFreeze {
        target: String,
        bound: u64,
    },
    GuardianRotate {
        size: u32,
        threshold: u32,
    },
    CommitteeRotate {
        operators: u32,
        threshold: u32,
    },
    OperatorRevoke {
        operator_id: u32,
    },
    AssetRegister {
        asset_id: [u8; 16],
        cap: u128,
        epoch_cap: u128,
        requires_stark: bool,
    },
    EpochAdvance {
        epoch: u64,
    },
    Activate {
        feature: Vec<u8>,
        version: u64,
    },
    BridgeMigration {
        vault: String,
    },
    BridgeUnfreeze,
    Bond {
        validator: String,
        amount: u64,
        fee: u64,
    },
    Unbond {
        validator: String,
        amount: u64,
    },
    Slash {
        validator: String,
        amount: u64,
        disposition: &'static str,
    },
    Reward {
        validator: String,
        amount: u64,
    },
    RewardClaim {
        validator: String,
        amount: u64,
    },
    ContractTransfer {
        contract: String,
        to: String,
        amount: u64,
    },
    BridgeMint {
        asset_id: [u8; 16],
        recipient: [u8; 32],
        amount: u128,
    },
    BridgeBurn {
        asset_id: [u8; 16],
        holder: [u8; 32],
        amount: u128,
        destination: [u8; 32],
        chain_id: u64,
        burn_ref: [u8; 32],
    },
    BridgeSettle {
        asset_id: [u8; 16],
        beneficiary: [u8; 32],
        amount: u128,
        burn_ref: [u8; 32],
    },
    BridgeSlash {
        asset_id: [u8; 16],
        beneficiary: [u8; 32],
        amount: u128,
        burn_ref: [u8; 32],
    },
    CallFailed {
        tx: String,
        contract: String,
        selector: [u8; 4],
        rule: u16,
        line: u32,
    },
}

impl SideEvent {
    pub fn kind(&self) -> &'static str {
        match self {
            SideEvent::GovPropose { .. } => "gov_propose",
            SideEvent::GovVote { .. } => "gov_vote",
            SideEvent::GovTally { .. } => "gov_tally",
            SideEvent::GovEnact { .. } => "gov_enact",
            SideEvent::Mint { .. } => "mint",
            SideEvent::Spend { .. } => "spend",
            SideEvent::Parameter { .. } => "parameter",
            SideEvent::Blacklist { .. } => "blacklist",
            SideEvent::Freeze { .. } => "freeze",
            SideEvent::Unfreeze { .. } => "unfreeze",
            SideEvent::RecoverySeizure { .. } => "recovery_seizure",
            SideEvent::RecoveryCredit { .. } => "recovery_credit",
            SideEvent::GuardianFreeze { .. } => "guardian_freeze",
            SideEvent::GuardianRotate { .. } => "guardian_rotate",
            SideEvent::CommitteeRotate { .. } => "committee_rotate",
            SideEvent::OperatorRevoke { .. } => "operator_revoke",
            SideEvent::AssetRegister { .. } => "asset_register",
            SideEvent::EpochAdvance { .. } => "epoch_advance",
            SideEvent::Activate { .. } => "activate",
            SideEvent::BridgeMigration { .. } => "bridge_migration",
            SideEvent::BridgeUnfreeze => "bridge_unfreeze",
            SideEvent::Bond { .. } => "bond",
            SideEvent::Unbond { .. } => "unbond",
            SideEvent::Slash { .. } => "slash",
            SideEvent::Reward { .. } => "reward",
            SideEvent::RewardClaim { .. } => "reward_claim",
            SideEvent::ContractTransfer { .. } => "contract_transfer",
            SideEvent::BridgeMint { .. } => "bridge_mint",
            SideEvent::BridgeBurn { .. } => "bridge_burn",
            SideEvent::BridgeSettle { .. } => "bridge_settle",
            SideEvent::BridgeSlash { .. } => "bridge_slash",
            SideEvent::CallFailed { .. } => "call_failed",
        }
    }
}

fn intern_action(text: &str) -> Option<&'static str> {
    const ALL: [&str; 16] = [
        "activate",
        "mint",
        "bridge_migration",
        "bridge_unfreeze",
        "guardian_rotate",
        "committee_rotate",
        "asset_register",
        "bridge_anchor_set",
        "epoch_advance",
        "operator_revoke",
        "freeze_recovery",
        "blacklist",
        "freeze",
        "parameter",
        "spend",
        "unfreeze",
    ];
    ALL.iter().copied().find(|&known| known == text)
}

fn intern_status(text: &str) -> Option<&'static str> {
    const ALL: [&str; 3] = ["deciding", "approved", "rejected"];
    ALL.iter().copied().find(|&known| known == text)
}

fn intern_disposition(text: &str) -> Option<&'static str> {
    const ALL: [&str; 2] = [SLASH_DISPOSITION_BURN, SLASH_DISPOSITION_TREASURY];
    ALL.iter().copied().find(|&known| known == text)
}

fn put_text(encoder: &mut Encoder, text: &str) {
    encoder.put_bytes(text.as_bytes());
}

fn get_text(decoder: &mut Decoder<'_>) -> Option<String> {
    String::from_utf8(decoder.get_bytes().ok()?.to_vec()).ok()
}

fn get_word32(decoder: &mut Decoder<'_>) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(decoder.get_bytes().ok()?).ok()
}

fn get_word16(decoder: &mut Decoder<'_>) -> Option<[u8; 16]> {
    <[u8; 16]>::try_from(decoder.get_bytes().ok()?).ok()
}

impl SideEvent {
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            SideEvent::GovPropose {
                referendum,
                proposer,
                track,
                action,
                deposit,
            } => {
                e.put_tag(1);
                e.put_u64(*referendum);
                put_text(&mut e, proposer);
                e.put_u8(*track);
                put_text(&mut e, action);
                e.put_u64(*deposit);
            }
            SideEvent::GovVote {
                referendum,
                voter,
                aye,
                conviction,
                stake,
            } => {
                e.put_tag(2);
                e.put_u64(*referendum);
                put_text(&mut e, voter);
                e.put_u8(u8::from(*aye));
                e.put_u8(*conviction);
                e.put_u64(*stake);
            }
            SideEvent::GovTally {
                referendum,
                status,
                aye_stake,
                nay_stake,
            } => {
                e.put_tag(3);
                e.put_u64(*referendum);
                put_text(&mut e, status);
                e.put_u128(*aye_stake);
                e.put_u128(*nay_stake);
            }
            SideEvent::GovEnact {
                referendum,
                action,
                proposal_hash,
            } => {
                e.put_tag(4);
                e.put_u64(*referendum);
                put_text(&mut e, action);
                e.put_bytes(proposal_hash);
            }
            SideEvent::Mint { to, amount } => {
                e.put_tag(5);
                put_text(&mut e, to);
                e.put_u64(*amount);
            }
            SideEvent::Spend { source, to, amount } => {
                e.put_tag(6);
                put_text(&mut e, source);
                put_text(&mut e, to);
                e.put_u64(*amount);
            }
            SideEvent::Parameter { key, value } => {
                e.put_tag(7);
                e.put_bytes(key);
                e.put_bytes(value);
            }
            SideEvent::Blacklist { target } => {
                e.put_tag(8);
                put_text(&mut e, target);
            }
            SideEvent::Freeze { target } => {
                e.put_tag(9);
                put_text(&mut e, target);
            }
            SideEvent::Unfreeze { target } => {
                e.put_tag(10);
                put_text(&mut e, target);
            }
            SideEvent::RecoverySeizure {
                victim,
                from,
                amount,
                scope,
            } => {
                e.put_tag(11);
                put_text(&mut e, victim);
                put_text(&mut e, from);
                e.put_u64(*amount);
                e.put_bytes(scope);
            }
            SideEvent::RecoveryCredit {
                victim,
                amount,
                scope,
            } => {
                e.put_tag(12);
                put_text(&mut e, victim);
                e.put_u64(*amount);
                e.put_bytes(scope);
            }
            SideEvent::GuardianFreeze { target, bound } => {
                e.put_tag(13);
                put_text(&mut e, target);
                e.put_u64(*bound);
            }
            SideEvent::GuardianRotate { size, threshold } => {
                e.put_tag(14);
                e.put_u32(*size);
                e.put_u32(*threshold);
            }
            SideEvent::CommitteeRotate {
                operators,
                threshold,
            } => {
                e.put_tag(15);
                e.put_u32(*operators);
                e.put_u32(*threshold);
            }
            SideEvent::OperatorRevoke { operator_id } => {
                e.put_tag(16);
                e.put_u32(*operator_id);
            }
            SideEvent::AssetRegister {
                asset_id,
                cap,
                epoch_cap,
                requires_stark,
            } => {
                e.put_tag(17);
                e.put_bytes(asset_id);
                e.put_u128(*cap);
                e.put_u128(*epoch_cap);
                e.put_u8(u8::from(*requires_stark));
            }
            SideEvent::EpochAdvance { epoch } => {
                e.put_tag(18);
                e.put_u64(*epoch);
            }
            SideEvent::Activate { feature, version } => {
                e.put_tag(19);
                e.put_bytes(feature);
                e.put_u64(*version);
            }
            SideEvent::BridgeMigration { vault } => {
                e.put_tag(20);
                put_text(&mut e, vault);
            }
            SideEvent::BridgeUnfreeze => {
                e.put_tag(21);
            }
            SideEvent::Bond {
                validator,
                amount,
                fee,
            } => {
                e.put_tag(22);
                put_text(&mut e, validator);
                e.put_u64(*amount);
                e.put_u64(*fee);
            }
            SideEvent::Unbond { validator, amount } => {
                e.put_tag(23);
                put_text(&mut e, validator);
                e.put_u64(*amount);
            }
            SideEvent::Slash {
                validator,
                amount,
                disposition,
            } => {
                e.put_tag(24);
                put_text(&mut e, validator);
                e.put_u64(*amount);
                put_text(&mut e, disposition);
            }
            SideEvent::Reward { validator, amount } => {
                e.put_tag(25);
                put_text(&mut e, validator);
                e.put_u64(*amount);
            }
            SideEvent::RewardClaim { validator, amount } => {
                e.put_tag(26);
                put_text(&mut e, validator);
                e.put_u64(*amount);
            }
            SideEvent::ContractTransfer {
                contract,
                to,
                amount,
            } => {
                e.put_tag(27);
                put_text(&mut e, contract);
                put_text(&mut e, to);
                e.put_u64(*amount);
            }
            SideEvent::BridgeMint {
                asset_id,
                recipient,
                amount,
            } => {
                e.put_tag(28);
                e.put_bytes(asset_id);
                e.put_bytes(recipient);
                e.put_u128(*amount);
            }
            SideEvent::BridgeBurn {
                asset_id,
                holder,
                amount,
                destination,
                chain_id,
                burn_ref,
            } => {
                e.put_tag(29);
                e.put_bytes(asset_id);
                e.put_bytes(holder);
                e.put_u128(*amount);
                e.put_bytes(destination);
                e.put_u64(*chain_id);
                e.put_bytes(burn_ref);
            }
            SideEvent::BridgeSettle {
                asset_id,
                beneficiary,
                amount,
                burn_ref,
            } => {
                e.put_tag(30);
                e.put_bytes(asset_id);
                e.put_bytes(beneficiary);
                e.put_u128(*amount);
                e.put_bytes(burn_ref);
            }
            SideEvent::BridgeSlash {
                asset_id,
                beneficiary,
                amount,
                burn_ref,
            } => {
                e.put_tag(31);
                e.put_bytes(asset_id);
                e.put_bytes(beneficiary);
                e.put_u128(*amount);
                e.put_bytes(burn_ref);
            }
            SideEvent::CallFailed {
                tx,
                contract,
                selector,
                rule,
                line,
            } => {
                e.put_tag(32);
                put_text(&mut e, tx);
                put_text(&mut e, contract);
                e.put_bytes(selector);
                e.put_u32(u32::from(*rule));
                e.put_u32(*line);
            }
        }
        e.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut d = Decoder::new(bytes);
        let event = match d.get_tag().ok()? {
            1 => SideEvent::GovPropose {
                referendum: d.get_u64().ok()?,
                proposer: get_text(&mut d)?,
                track: d.get_u8().ok()?,
                action: intern_action(&get_text(&mut d)?)?,
                deposit: d.get_u64().ok()?,
            },
            2 => SideEvent::GovVote {
                referendum: d.get_u64().ok()?,
                voter: get_text(&mut d)?,
                aye: d.get_u8().ok()? != 0,
                conviction: d.get_u8().ok()?,
                stake: d.get_u64().ok()?,
            },
            3 => SideEvent::GovTally {
                referendum: d.get_u64().ok()?,
                status: intern_status(&get_text(&mut d)?)?,
                aye_stake: d.get_u128().ok()?,
                nay_stake: d.get_u128().ok()?,
            },
            4 => SideEvent::GovEnact {
                referendum: d.get_u64().ok()?,
                action: intern_action(&get_text(&mut d)?)?,
                proposal_hash: get_word32(&mut d)?,
            },
            5 => SideEvent::Mint {
                to: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
            },
            6 => SideEvent::Spend {
                source: get_text(&mut d)?,
                to: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
            },
            7 => SideEvent::Parameter {
                key: d.get_bytes().ok()?.to_vec(),
                value: d.get_bytes().ok()?.to_vec(),
            },
            8 => SideEvent::Blacklist {
                target: get_text(&mut d)?,
            },
            9 => SideEvent::Freeze {
                target: get_text(&mut d)?,
            },
            10 => SideEvent::Unfreeze {
                target: get_text(&mut d)?,
            },
            11 => SideEvent::RecoverySeizure {
                victim: get_text(&mut d)?,
                from: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
                scope: get_word32(&mut d)?,
            },
            12 => SideEvent::RecoveryCredit {
                victim: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
                scope: get_word32(&mut d)?,
            },
            13 => SideEvent::GuardianFreeze {
                target: get_text(&mut d)?,
                bound: d.get_u64().ok()?,
            },
            14 => SideEvent::GuardianRotate {
                size: d.get_u32().ok()?,
                threshold: d.get_u32().ok()?,
            },
            15 => SideEvent::CommitteeRotate {
                operators: d.get_u32().ok()?,
                threshold: d.get_u32().ok()?,
            },
            16 => SideEvent::OperatorRevoke {
                operator_id: d.get_u32().ok()?,
            },
            17 => SideEvent::AssetRegister {
                asset_id: get_word16(&mut d)?,
                cap: d.get_u128().ok()?,
                epoch_cap: d.get_u128().ok()?,
                requires_stark: d.get_u8().ok()? != 0,
            },
            18 => SideEvent::EpochAdvance {
                epoch: d.get_u64().ok()?,
            },
            19 => SideEvent::Activate {
                feature: d.get_bytes().ok()?.to_vec(),
                version: d.get_u64().ok()?,
            },
            20 => SideEvent::BridgeMigration {
                vault: get_text(&mut d)?,
            },
            21 => SideEvent::BridgeUnfreeze,
            22 => SideEvent::Bond {
                validator: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
                fee: d.get_u64().ok()?,
            },
            23 => SideEvent::Unbond {
                validator: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
            },
            24 => SideEvent::Slash {
                validator: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
                disposition: intern_disposition(&get_text(&mut d)?)?,
            },
            25 => SideEvent::Reward {
                validator: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
            },
            26 => SideEvent::RewardClaim {
                validator: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
            },
            27 => SideEvent::ContractTransfer {
                contract: get_text(&mut d)?,
                to: get_text(&mut d)?,
                amount: d.get_u64().ok()?,
            },
            28 => SideEvent::BridgeMint {
                asset_id: get_word16(&mut d)?,
                recipient: get_word32(&mut d)?,
                amount: d.get_u128().ok()?,
            },
            29 => SideEvent::BridgeBurn {
                asset_id: get_word16(&mut d)?,
                holder: get_word32(&mut d)?,
                amount: d.get_u128().ok()?,
                destination: get_word32(&mut d)?,
                chain_id: d.get_u64().ok()?,
                burn_ref: get_word32(&mut d)?,
            },
            30 => SideEvent::BridgeSettle {
                asset_id: get_word16(&mut d)?,
                beneficiary: get_word32(&mut d)?,
                amount: d.get_u128().ok()?,
                burn_ref: get_word32(&mut d)?,
            },
            31 => SideEvent::BridgeSlash {
                asset_id: get_word16(&mut d)?,
                beneficiary: get_word32(&mut d)?,
                amount: d.get_u128().ok()?,
                burn_ref: get_word32(&mut d)?,
            },
            32 => SideEvent::CallFailed {
                tx: get_text(&mut d)?,
                contract: get_text(&mut d)?,
                selector: <[u8; 4]>::try_from(d.get_bytes().ok()?).ok()?,
                rule: u16::try_from(d.get_u32().ok()?).ok()?,
                line: d.get_u32().ok()?,
            },
            _ => return None,
        };
        d.finish().ok()?;
        Some(event)
    }
}

fn action_kind(action: &Action) -> &'static str {
    match action {
        Action::Activate { .. } => "activate",
        Action::Mint { .. } => "mint",
        Action::BridgeMigration { .. } => "bridge_migration",
        Action::BridgeUnfreeze => "bridge_unfreeze",
        Action::GuardianRotate { .. } => "guardian_rotate",
        Action::CommitteeRotate { .. } => "committee_rotate",
        Action::AssetRegister { .. } => "asset_register",
        Action::BridgeAnchorSet { .. } => "bridge_anchor_set",
        Action::EpochAdvance => "epoch_advance",
        Action::OperatorRevoke { .. } => "operator_revoke",
        Action::FreezeRecovery { .. } => "freeze_recovery",
        Action::Blacklist { .. } => "blacklist",
        Action::Freeze { .. } => "freeze",
        Action::Parameter { .. } => "parameter",
        Action::Spend { .. } => "spend",
        Action::Unfreeze { .. } => "unfreeze",
    }
}

fn status_kind(status: Status) -> &'static str {
    match status {
        Status::Deciding => "deciding",
        Status::Approved => "approved",
        Status::Rejected => "rejected",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BurnInclusion {
    pub event_index: u64,
    pub leaf: Vec<u8>,
    pub proof: qtv_block::MerkleProof,
}

pub fn bridge_burn_leaf_ref(data: &[u8]) -> Option<[u8; 32]> {
    let mut decoder = qtv_codec::Decoder::new(data);
    let _asset_id = decoder.get_bytes().ok()?;
    let _holder = decoder.get_bytes().ok()?;
    let _amount = decoder.get_u128().ok()?;
    let _destination = decoder.get_bytes().ok()?;
    let _chain_id = decoder.get_u64().ok()?;
    let _sender_nonce = decoder.get_u64().ok()?;
    let _event_index = decoder.get_u64().ok()?;
    let burn_ref = decoder.get_bytes().ok()?;
    <[u8; 32]>::try_from(burn_ref).ok()
}

#[derive(Debug, Clone, Default)]
pub struct Ledger {
    trie: Trie,
    block_events: Vec<BlockEvent>,
    side_events: Vec<SideEvent>,
    current_tx: String,
    call_failure: Option<(qtv_vm::abort::Rule, u32)>,
    round_proposer: Option<String>,
    execution_height: u64,
    execution_time: u64,
    heights_per_epoch: u64,
    journal: Option<Vec<(Key, Option<Vec<u8>>)>>,
    block_fresh_leaves: u64,
    fresh_leaf_ceiling: Option<u64>,
    last_vm_meter_used: u64,
    last_vm_call_cost: Option<u64>,
    vm_deploy_armed: bool,
    provenance: crate::provenance::ProvenanceVerifier,
}

impl Ledger {
    pub fn new() -> Self {
        Ledger {
            trie: Trie::new(),
            block_events: Vec::new(),
            side_events: Vec::new(),
            current_tx: String::new(),
            call_failure: None,
            round_proposer: None,
            execution_height: 0,
            execution_time: 0,
            heights_per_epoch: 0,
            journal: None,
            block_fresh_leaves: 0,
            fresh_leaf_ceiling: None,
            last_vm_meter_used: 0,
            last_vm_call_cost: None,
            vm_deploy_armed: false,
            provenance: crate::provenance::ProvenanceVerifier::default(),
        }
    }

    pub fn from_trie(mut trie: Trie) -> Self {
        trie.clear_persist_dirty();
        Ledger {
            trie,
            block_events: Vec::new(),
            side_events: Vec::new(),
            current_tx: String::new(),
            call_failure: None,
            round_proposer: None,
            execution_height: 0,
            execution_time: 0,
            heights_per_epoch: 0,
            journal: None,
            block_fresh_leaves: 0,
            fresh_leaf_ceiling: None,
            last_vm_meter_used: 0,
            last_vm_call_cost: None,
            vm_deploy_armed: false,
            provenance: crate::provenance::ProvenanceVerifier::default(),
        }
    }

    fn write_leaf(&mut self, key: Key, value: Vec<u8>) {
        if self.trie.get(&key).is_none() {
            self.block_fresh_leaves = self.block_fresh_leaves.saturating_add(1);
        }
        if self.journal.is_some() {
            let prior = self.trie.get(&key).map(|bytes| bytes.to_vec());
            self.journal
                .as_mut()
                .expect("the journal is present")
                .push((key, prior));
        }
        let trie = &mut self.trie;
        trie.insert(key, value);
    }

    pub fn block_fresh_leaves(&self) -> u64 {
        self.block_fresh_leaves
    }

    pub fn would_reject_at_fresh_leaf_ceiling(&self) -> bool {
        self.journal.is_none()
            && self
                .fresh_leaf_ceiling
                .is_some_and(|ceiling| self.block_fresh_leaves >= ceiling)
    }

    pub fn clear_block_fresh_leaves(&mut self) {
        self.block_fresh_leaves = 0;
    }

    pub(crate) fn set_fresh_leaf_ceiling(&mut self, ceiling: Option<u64>) {
        self.fresh_leaf_ceiling = ceiling;
    }

    pub fn account_exists(&self, address: &str) -> bool {
        self.trie.get(&state_key(address)).is_some()
    }

    fn erase_leaf(&mut self, key: &Key) -> bool {
        if self.journal.is_some() {
            let prior = self.trie.get(key).map(|bytes| bytes.to_vec());
            self.journal
                .as_mut()
                .expect("the journal is present")
                .push((*key, prior));
        }
        let trie = &mut self.trie;
        trie.remove(key)
    }

    pub fn last_vm_meter_used(&self) -> u64 {
        self.last_vm_meter_used
    }

    pub fn arm_vm_meter(&mut self, declared: u64) {
        self.last_vm_meter_used = declared;
        self.last_vm_call_cost = None;
        self.vm_deploy_armed = false;
    }

    pub fn arm_vm_meter_deploy(&mut self, cost: u64) {
        self.last_vm_meter_used = cost;
        self.last_vm_call_cost = None;
        self.vm_deploy_armed = true;
    }

    pub fn vm_meter_charge(&self) -> u64 {
        if self.vm_deploy_armed {
            return self.last_vm_meter_used;
        }
        self.last_vm_call_cost.unwrap_or(self.last_vm_meter_used)
    }

    pub(crate) fn apply_atomic<F>(&mut self, f: F) -> bool
    where
        F: FnOnce(&mut Ledger) -> bool,
    {
        if self.journal.is_none()
            && self
                .fresh_leaf_ceiling
                .is_some_and(|ceiling| self.block_fresh_leaves > ceiling)
        {
            return false;
        }
        let events_mark = self.block_events.len();
        let side_mark = self.side_events.len();
        let leaves_mark = self.block_fresh_leaves;
        let restore = self.journal.take();
        let outermost = restore.is_none();
        self.journal = Some(Vec::new());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(self)));
        let unwound = self.journal.take().unwrap_or_default();
        self.journal = restore;
        let over_ceiling = outermost
            && self
                .fresh_leaf_ceiling
                .is_some_and(|ceiling| self.block_fresh_leaves > ceiling);
        let committed = matches!(outcome, Ok(true)) && !over_ceiling;
        if committed {
            if let Some(outer) = self.journal.as_mut() {
                outer.extend(unwound);
            }
            return true;
        }
        {
            let trie = &mut self.trie;
            for (key, prior) in unwound.into_iter().rev() {
                match prior {
                    Some(bytes) => trie.insert(key, bytes),
                    None => {
                        trie.remove(&key);
                    }
                }
            }
            self.block_events.truncate(events_mark);
            self.side_events.truncate(side_mark);
            self.block_fresh_leaves = leaves_mark;
        }
        committed
    }

    pub fn clear_block_events(&mut self) {
        self.block_events.clear();
        self.side_events.clear();
    }

    pub fn block_events(&self) -> &[BlockEvent] {
        &self.block_events
    }

    pub fn side_events(&self) -> &[SideEvent] {
        &self.side_events
    }

    fn fail(&mut self, rule: qtv_vm::abort::Rule) -> bool {
        self.call_failure = Some((rule, 0));
        false
    }

    pub fn take_call_failure(&mut self) -> Option<(qtv_vm::abort::Rule, u32)> {
        self.call_failure.take()
    }

    pub(crate) fn note_call_failed(
        &mut self,
        tx: &str,
        contract: &str,
        selector: [u8; 4],
        rule: qtv_vm::abort::Rule,
        line: u32,
    ) {
        self.record_side_event(SideEvent::CallFailed {
            tx: tx.to_string(),
            contract: contract.to_string(),
            selector,
            rule: rule.code(),
            line,
        });
    }

    fn record_side_event(&mut self, event: SideEvent) {
        self.side_events.push(event);
    }

    pub fn prove_bridge_burn(&self, burn_ref: &[u8; 32]) -> Option<BurnInclusion> {
        let leaves: Vec<Vec<u8>> = self.block_events.iter().map(BlockEvent::encode).collect();
        for (index, event) in self.block_events.iter().enumerate() {
            if event.selector != EVENT_BRIDGE_BURN || event.contract != NATIVE_EVENT_SOURCE {
                continue;
            }
            if bridge_burn_leaf_ref(&event.data) == Some(*burn_ref) {
                let proof = qtv_block::prove_inclusion(&leaves, index)?;
                return Some(BurnInclusion {
                    event_index: index as u64,
                    leaf: leaves[index].clone(),
                    proof,
                });
            }
        }
        None
    }

    fn record_native_event(&mut self, kind: [u8; 4], data: Vec<u8>) {
        self.block_events.push(BlockEvent::native(kind, data));
    }

    pub(crate) fn record_transfer_event(&mut self, from: &str, to: &str, amount: u64, fee: u64) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(from.as_bytes());
        encoder.put_bytes(to.as_bytes());
        encoder.put_u64(amount);
        encoder.put_u64(fee);
        self.record_native_event(EVENT_TRANSFER, encoder.into_bytes());
    }

    fn record_bond_event(&mut self, address: &str, amount: u64, fee: u64) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(address.as_bytes());
        encoder.put_u64(amount);
        encoder.put_u64(fee);
        self.record_native_event(EVENT_BOND, encoder.into_bytes());
    }

    fn record_unbond_event(&mut self, address: &str, amount: u64) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(address.as_bytes());
        encoder.put_u64(amount);
        self.record_native_event(EVENT_UNBOND, encoder.into_bytes());
    }

    fn record_slash_event(&mut self, address: &str, amount: u64) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(address.as_bytes());
        encoder.put_u64(amount);
        self.record_native_event(EVENT_SLASH, encoder.into_bytes());
    }

    fn record_mint_event(&mut self, to: &str, amount: u64) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(to.as_bytes());
        encoder.put_u64(amount);
        self.record_native_event(EVENT_MINT, encoder.into_bytes());
    }

    fn record_reward_event(&mut self, address: &str, amount: u64) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(address.as_bytes());
        encoder.put_u64(amount);
        self.record_native_event(EVENT_REWARD, encoder.into_bytes());
    }

    fn record_bridge_mint_event(
        &mut self,
        asset_id: &[u8; 16],
        recipient: &[u8; 32],
        amount: u128,
    ) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(asset_id);
        encoder.put_bytes(recipient);
        encoder.put_u128(amount);
        self.record_native_event(EVENT_BRIDGE_MINT, encoder.into_bytes());
    }

    #[allow(clippy::too_many_arguments)]
    fn record_bridge_burn_event(
        &mut self,
        asset_id: &[u8; 16],
        holder: &[u8; 32],
        amount: u128,
        destination: &[u8; 32],
        chain_id: u64,
        sender_nonce: u64,
        event_index: u64,
        burn_ref: &[u8; 32],
    ) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(asset_id);
        encoder.put_bytes(holder);
        encoder.put_u128(amount);
        encoder.put_bytes(destination);
        encoder.put_u64(chain_id);
        encoder.put_u64(sender_nonce);
        encoder.put_u64(event_index);
        encoder.put_bytes(burn_ref);
        self.record_native_event(EVENT_BRIDGE_BURN, encoder.into_bytes());
    }

    fn record_bridge_settle_event(
        &mut self,
        asset_id: &[u8; 16],
        beneficiary: &[u8; 32],
        amount: u128,
        burn_ref: &[u8; 32],
    ) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(asset_id);
        encoder.put_bytes(beneficiary);
        encoder.put_u128(amount);
        encoder.put_bytes(burn_ref);
        self.record_native_event(EVENT_BRIDGE_SETTLE, encoder.into_bytes());
    }

    fn record_bridge_slash_event(
        &mut self,
        asset_id: &[u8; 16],
        beneficiary: &[u8; 32],
        amount: u128,
        burn_ref: &[u8; 32],
    ) {
        let mut encoder = Encoder::new();
        encoder.put_bytes(asset_id);
        encoder.put_bytes(beneficiary);
        encoder.put_u128(amount);
        encoder.put_bytes(burn_ref);
        self.record_native_event(EVENT_BRIDGE_SLASH, encoder.into_bytes());
    }

    pub fn account(&self, address: &str) -> Account {
        match self.trie.get(&state_key(address)) {
            Some(bytes) => from_bytes(bytes).unwrap_or_default(),
            None => Account::default(),
        }
    }

    pub fn set_account(&mut self, address: &str, account: &Account) {
        self.write_leaf(state_key(address), to_bytes(account));
    }

    pub(crate) fn leaves(&self) -> qtv_state::Leaves<'_> {
        self.trie.leaves()
    }

    pub fn compact_state(&mut self) {
        self.trie.compact();
    }

    pub(crate) fn insert_raw(&mut self, key: Key, bytes: Vec<u8>) {
        self.write_leaf(key, bytes);
    }

    pub fn balance(&self, address: &str) -> u64 {
        self.account(address).balance
    }

    pub fn nonce(&self, address: &str) -> u64 {
        self.account(address).nonce
    }

    pub fn q_root(&self) -> [u8; HASH_LEN] {
        self.trie.root()
    }

    pub fn q_root_id(&self) -> String {
        qtv_idfmt::render_state(&self.q_root()).expect("a state root is the fixed digest length")
    }

    pub fn account_footprint(&self, address: &str) -> usize {
        let mut bytes = to_bytes(&self.account(address)).len();
        if let Some(id) = address_id(address) {
            if let Some(code) = self.contract_code(&id) {
                bytes += code.len();
                bytes += encode_storage(&self.contract_storage(&id)).len();
            }
        }
        bytes
    }

    pub fn rent_exempt_minimum(&self, address: &str) -> u64 {
        rent_exempt_minimum_for(self.account_footprint(address))
    }

    pub fn is_rent_exempt(&self, address: &str) -> bool {
        self.balance(address) >= self.rent_exempt_minimum(address)
    }

    pub fn charge_rent(&mut self, address: &str, periods: u64) -> u64 {
        let footprint = self.account_footprint(address);
        let mut account = self.account(address);
        if account.balance >= rent_exempt_minimum_for(footprint) {
            return 0;
        }
        let due = (footprint as u64)
            .saturating_mul(RENT_PER_BYTE_PER_PERIOD)
            .saturating_mul(periods);
        let charged = due.min(account.balance);
        if charged == 0 {
            return 0;
        }
        account.balance -= charged;
        self.debit_supply(charged);
        self.set_account(address, &account);
        if account.balance == 0 {
            self.reap(address);
        }
        charged
    }

    pub fn reap(&mut self, address: &str) -> bool {
        let account = self.account(address);
        if account.balance != 0 {
            return false;
        }
        if account.nonce != 0 {
            return false;
        }
        if let Some(id) = address_id(address) {
            if is_reserved_pot(&id) {
                return false;
            }
        }
        let mut freed = self.erase_leaf(&state_key(address));
        if let Some(id) = address_id(address) {
            if self.contract_code(&id).is_some() {
                freed |= self.erase_leaf(&contract_code_key(&id));
                freed |= self.erase_leaf(&contract_store_key(&id));
            }
        }
        freed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(index: u64) -> String {
        let account = qtv_account::derive(&[7u8; 32], index);
        account.address()
    }

    #[test]
    fn an_absent_account_reads_as_the_default() {
        let ledger = Ledger::new();
        assert_eq!(ledger.account(&address(0)), Account::default());
        assert_eq!(ledger.balance(&address(0)), 0);
    }

    #[test]
    fn a_canonical_address_never_shares_a_leaf_with_the_unparsed_fallback() {
        let tail = b"hello-not-an-address!!!";
        assert_eq!(tail.len(), 23);
        let mut payload = Vec::with_capacity(32);
        payload.extend_from_slice(b"unparsed/");
        payload.extend_from_slice(tail);
        assert_eq!(payload.len(), qtv_idfmt::DIGEST_LEN);

        let canonical = qtv_idfmt::render_address(&payload).expect("a full payload renders");
        assert_eq!(
            qtv_idfmt::parse_address(&canonical).ok().as_deref(),
            Some(payload.as_slice()),
            "the crafted address is canonical and round trips"
        );
        let fallback = std::str::from_utf8(tail).expect("valid text");
        assert!(
            qtv_idfmt::parse_address(fallback).is_err(),
            "the fallback string is not a parseable address"
        );

        assert_ne!(
            state_key(&canonical),
            state_key(fallback),
            "a canonical account and an unparsed fallback share a state leaf"
        );
    }

    #[test]
    fn the_registration_address_is_a_distinct_canonical_system_address() {
        let reg = registration_address();
        assert!(
            qtv_idfmt::parse_address(&reg).is_ok(),
            "the registration address is a canonical address"
        );
        assert_ne!(reg, evidence_address(), "it is its own system address");
        assert_eq!(registration_address(), reg, "and it is fixed");
    }

    #[test]
    fn the_rent_exempt_deposit_is_proportional_to_the_state_footprint() {
        let mut ledger = Ledger::new();
        let small = qtv_account::derive(&[7u8; 32], 10);
        let large = qtv_account::derive(&[7u8; 32], 11);
        ledger.set_account(
            &small.address(),
            &Account::funded(0, small.scheme(), small.public_key()[..8].to_vec()),
        );
        ledger.set_account(
            &large.address(),
            &Account::funded(0, large.scheme(), large.public_key().to_vec()),
        );

        let f_small = ledger.account_footprint(&small.address());
        let f_large = ledger.account_footprint(&large.address());
        assert!(f_large > f_small, "the larger record occupies more state");
        assert_eq!(
            ledger.rent_exempt_minimum(&small.address()),
            f_small as u64 * RENT_EXEMPT_PER_BYTE,
            "the deposit is exactly the per byte rate times the footprint"
        );
        assert_eq!(
            ledger.rent_exempt_minimum(&large.address()),
            f_large as u64 * RENT_EXEMPT_PER_BYTE,
        );
        assert!(
            ledger.rent_exempt_minimum(&large.address())
                > ledger.rent_exempt_minimum(&small.address()),
            "adding state costs proportionally more to keep permanently"
        );
    }

    #[test]
    fn a_well_funded_account_is_rent_exempt_and_its_deposit_is_never_taken() {
        let mut ledger = Ledger::new();
        ledger.seed_supply(10_000_000);
        let holder = qtv_account::derive(&[7u8; 32], 12);
        ledger.set_account(
            &holder.address(),
            &Account::funded(5_000_000, holder.scheme(), holder.public_key().to_vec()),
        );
        assert!(ledger.is_rent_exempt(&holder.address()));
        assert_eq!(
            ledger.charge_rent(&holder.address(), 1_000_000),
            0,
            "a rent exempt account is never charged"
        );
        assert_eq!(
            ledger.balance(&holder.address()),
            5_000_000,
            "the refundable deposit stays the holder's in full"
        );
    }

    #[test]
    fn a_reaped_account_frees_its_slot_and_returns_nothing_to_an_attacker() {
        let mut ledger = Ledger::new();
        let supply = 10_000_000u64;
        ledger.seed_supply(supply);
        let victim = qtv_account::derive(&[7u8; 32], 20);
        let victim_account =
            Account::funded(1_000_000, victim.scheme(), victim.public_key().to_vec());
        ledger.set_account(&victim.address(), &victim_account);
        let grants = grants_address();

        let attacker = qtv_account::derive(&[7u8; 32], 21);
        let dust = 40u64;
        ledger.set_account(
            &attacker.address(),
            &Account::funded(dust, attacker.scheme(), attacker.public_key().to_vec()),
        );
        assert!(
            !ledger.is_rent_exempt(&attacker.address()),
            "the dust account is below its rent exempt deposit"
        );

        let footprint = ledger.account_footprint(&attacker.address());
        let charged = ledger.charge_rent(&attacker.address(), footprint as u64 * dust);
        assert_eq!(
            charged, dust,
            "the whole dust balance is charged as rent, never more"
        );

        assert_eq!(
            ledger.balance(&attacker.address()),
            0,
            "the account is emptied"
        );
        assert_eq!(
            ledger.account(&attacker.address()),
            Account::default(),
            "the reaped account record is gone from state"
        );

        let mut reference = Ledger::new();
        reference.seed_supply(supply - dust);
        reference.set_account(&victim.address(), &victim_account);
        assert_eq!(
            ledger.q_root(),
            reference.q_root(),
            "the reaped slot is freed, the state is identical to one that never held it"
        );

        assert_eq!(
            ledger.total_supply(),
            supply - dust,
            "the dust is burned, not paid out"
        );
        assert_eq!(
            ledger.balance(&victim.address()),
            1_000_000,
            "no other balance changed"
        );
        assert_eq!(ledger.balance(&grants), 0, "the reap credits no one");
    }

    #[test]
    fn an_account_past_nonce_zero_keeps_its_record_so_a_reap_cannot_reset_its_nonce() {
        let mut ledger = Ledger::new();
        ledger.seed_supply(10_000_000);
        let spender = qtv_account::derive(&[7u8; 32], 30);
        let mut account = Account::funded(50, spender.scheme(), spender.public_key().to_vec());
        account.nonce = 3;
        ledger.set_account(&spender.address(), &account);
        assert!(!ledger.is_rent_exempt(&spender.address()));

        let footprint = ledger.account_footprint(&spender.address());
        ledger.charge_rent(&spender.address(), footprint as u64 * 50);
        assert_eq!(
            ledger.balance(&spender.address()),
            0,
            "the balance is spent to rent"
        );
        assert_eq!(
            ledger.nonce(&spender.address()),
            3,
            "the nonce floor survives, so a recreated account cannot replay a lower nonce"
        );
        assert!(
            ledger.account(&spender.address()).has_key(),
            "the record is kept rather than reaped"
        );
        assert!(
            !ledger.reap(&spender.address()),
            "an emptied account past nonce zero is never reaped"
        );

        let fresh = qtv_account::derive(&[7u8; 32], 31);
        ledger.set_account(
            &fresh.address(),
            &Account::funded(0, fresh.scheme(), fresh.public_key().to_vec()),
        );
        assert!(
            ledger.reap(&fresh.address()),
            "an emptied account still at nonce zero authored nothing to replay and is reaped"
        );
    }

    #[test]
    fn a_fee_split_is_seventy_ten_twenty_with_dust_to_grants() {
        let split = FeeSplit::of(1_000);
        assert_eq!(split.burn, 700, "seven tenths of the fee burns");
        assert_eq!(split.proposer, 100, "a tenth to the round proposer");
        assert_eq!(split.grants, 200, "a fifth to grants");
        assert_eq!(split.total(), 1_000, "the shares sum to the fee");

        let odd = FeeSplit::of(7);
        assert_eq!(
            (odd.burn, odd.proposer),
            (4, 0),
            "the burn and proposer shares floor"
        );
        assert_eq!(odd.grants, 3, "the rounding dust lands in the grants share");
        assert_eq!(odd.total(), 7, "the split conserves the fee to the unit");
    }

    #[test]
    fn a_fee_split_conserves_the_fee_to_the_unit_at_every_size() {
        let sizes = [
            0u64,
            1,
            2,
            3,
            7,
            9,
            10,
            99,
            100,
            1_000,
            9_999,
            1_000_000,
            u64::MAX / 2,
            u64::MAX,
        ];
        for fee in sizes {
            let split = FeeSplit::of(fee);
            assert_eq!(
                split.total(),
                fee,
                "a fee of {fee} split into {} burn, {} proposer and {} grants, which does not add back to the fee, so the split either loses or invents value",
                split.burn,
                split.proposer,
                split.grants
            );
            assert!(
                split.burn <= fee && split.proposer <= fee && split.grants <= fee,
                "a single share of a {fee} fee exceeds the whole fee"
            );
        }

        for fee in 0u64..5_000 {
            let split = FeeSplit::of(fee);
            assert_eq!(split.total(), fee, "the split of {fee} does not conserve");
        }
    }

    #[test]
    fn a_fee_burns_seventy_percent_of_the_supply_and_a_mint_raises_it() {
        let mut ledger = Ledger::new();
        ledger.seed_supply(1_000_000);
        assert_eq!(ledger.total_supply(), 1_000_000, "genesis fixes the supply");

        ledger.collect_fee(1_000);
        assert_eq!(
            ledger.total_supply(),
            1_000_000 - 700,
            "a fee burns seven tenths and lowers the supply by that much"
        );

        ledger.credit_supply(500);
        assert_eq!(
            ledger.total_supply(),
            1_000_000 - 700 + 500,
            "a mint raises the supply"
        );
    }

    #[test]
    fn an_account_round_trips_through_state() {
        let mut ledger = Ledger::new();
        let addr = address(1);
        let account = Account::funded(5_000, qtv_account::SCHEME_LATTICE, vec![1, 2, 3]);
        ledger.set_account(&addr, &account);
        assert_eq!(ledger.account(&addr), account);
        assert_eq!(ledger.balance(&addr), 5_000);
    }

    #[test]
    fn the_root_moves_with_a_balance_change() {
        let mut ledger = Ledger::new();
        let addr = address(2);
        ledger.set_account(&addr, &Account::funded(1, 0, Vec::new()));
        let before = ledger.q_root();
        ledger.set_account(&addr, &Account::funded(2, 0, Vec::new()));
        assert_ne!(before, ledger.q_root());
    }

    #[test]
    fn the_root_is_independent_of_write_order() {
        let a = address(3);
        let b = address(4);
        let mut one = Ledger::new();
        one.set_account(&a, &Account::funded(10, 0, Vec::new()));
        one.set_account(&b, &Account::funded(20, 0, Vec::new()));
        let mut two = Ledger::new();
        two.set_account(&b, &Account::funded(20, 0, Vec::new()));
        two.set_account(&a, &Account::funded(10, 0, Vec::new()));
        assert_eq!(one.q_root(), two.q_root());
    }

    #[test]
    fn an_address_over_a_system_record_reads_as_the_default_and_never_panics() {
        let mut ledger = Ledger::new();
        ledger.set_stake_pool(9_000);
        let pool_key = stake_singleton_key(STAKE_POOL_TAG);
        let hostile = qtv_idfmt::render_address(&pool_key).expect("a full hash reaches the floor");
        assert_eq!(ledger.account(&hostile), Account::default());
        assert_eq!(ledger.stake_pool(), 9_000);
    }

    #[test]
    fn a_stake_raise_carries_no_weight_in_the_epoch_it_was_made_in() {
        let mut l = Ledger::new();
        l.set_heights_per_epoch(100);
        let addr = qtv_idfmt::render_address(&[21u8; 32]).unwrap();
        l.set_account(&addr, &Account::funded(10_000 * 1_000_000, 1, vec![]));

        l.set_execution_height(5);
        assert!(l.bond(&addr, 2_000 * 1_000_000, 0));
        assert_eq!(
            l.staked_weight_in_epoch(&addr, 0),
            0,
            "a bond made inside an epoch does not vote in that epoch"
        );
        assert_eq!(l.staked_weight_in_epoch(&addr, 1), 2_000);

        l.set_execution_height(350);
        assert!(l.bond(&addr, 6_000 * 1_000_000, 0));
        assert_eq!(
            l.staked_weight_in_epoch(&addr, 3),
            2_000,
            "the raise must not take effect in the epoch it was made"
        );
        assert_eq!(l.staked_weight_in_epoch(&addr, 4), 8_000);
    }

    #[test]
    fn a_genesis_seeded_bond_carries_its_weight_from_the_first_epoch() {
        let mut l = Ledger::new();
        l.set_heights_per_epoch(100);
        let addr = qtv_idfmt::render_address(&[22u8; 32]).unwrap();
        l.seed_validator_bond(&addr, 4_000 * 1_000_000);
        assert_eq!(l.staked_weight_in_epoch(&addr, 0), 4_000);
    }

    #[test]
    fn a_bond_made_after_a_referendum_opened_cannot_raise_the_bar() {
        let mut l = Ledger::new();
        l.set_heights_per_epoch(100);
        let holder = qtv_idfmt::render_address(&[31u8; 32]).unwrap();
        l.set_account(&holder, &Account::funded(5_000_000 * 1_000_000, 1, vec![]));

        l.set_execution_height(5);
        assert!(l.bond(&holder, 100_000 * 1_000_000, 0));
        l.set_execution_height(150);
        let settled = l.matured_total_staked();
        assert_eq!(settled, 100_000 * 1_000_000);

        l.set_execution_height(160);
        assert!(l.bond(&holder, 2_000_000 * 1_000_000, 0));
        assert_eq!(
            l.matured_total_staked(),
            settled,
            "stake bonded inside the epoch must not move the bar the vote is measured against"
        );
        assert!(
            l.total_staked() > settled,
            "the live total does move, it is only the matured figure that holds"
        );

        l.set_execution_height(260);
        assert_eq!(l.matured_total_staked(), 2_100_000 * 1_000_000);
    }

    #[test]
    fn giving_stake_up_lowers_the_matured_total_at_once() {
        let mut l = Ledger::new();
        l.set_heights_per_epoch(100);
        let holder = qtv_idfmt::render_address(&[32u8; 32]).unwrap();
        l.set_account(&holder, &Account::funded(10_000 * 1_000_000, 1, vec![]));
        l.set_execution_height(5);
        assert!(l.bond(&holder, 4_000 * 1_000_000, 0));
        l.set_execution_height(150);
        assert_eq!(l.matured_total_staked(), 4_000 * 1_000_000);
        l.debit_staked(1_000 * 1_000_000);
        assert_eq!(
            l.matured_total_staked(),
            3_000 * 1_000_000,
            "a reduction is never withheld"
        );
    }
}
