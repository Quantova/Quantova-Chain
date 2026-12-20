// Copyright 2026 Quantova Inc
// SPDX-License-Identifier: Apache-2.0 OR MIT

mod support;

use qtv_devnet::config::{DevnetConfig, NodeConfig};
use qtv_devnet::Devnet;

use qtv_node::fee::FeeParams;
use support::{unique_base, GENESIS_TIME, VALIDATOR_STAKE};

fn chain_config(base: &std::path::Path, count: usize) -> DevnetConfig {
    let nodes = (0..count)
        .map(|i| {
            let id = i as u64 + 1;
            let bootstrap = if i + 1 < count {
                vec![id + 1]
            } else {
                Vec::new()
            };
            NodeConfig::online(id, VALIDATOR_STAKE, base.join(format!("node-{id}")))
                .with_bootstrap(bootstrap)
        })
        .collect();
    DevnetConfig {
        genesis_hash: [0u8; 32],
        fee_params: FeeParams::devnet(),
        accounts: Vec::new(),
        nodes,
        genesis_time: GENESIS_TIME,
        fanout: 2,
        slots: qtv_devnet::config::DEFAULT_SLOTS,
        published_roster: None,
        bridge_dest_chain: None,
        guardians: qtv_devnet::GuardianSet::default(),
        bridge_operators: None,
        bridged_assets: vec![],
        bridge_era: None,
        bridge_exit_max_amount: None,
        vesting: Vec::new(),
        locks: Vec::new(),
        freezes: Vec::new(),
        declared_supply: None,
    }
}

#[test]
fn a_node_from_one_bootstrap_peer_discovers_the_whole_network() {
    let base = unique_base("discovery");
    let count = 5;
    let devnet = Devnet::over_duplex(chain_config(&base, count)).expect("devnet discovers");

    let mut expected: Vec<[u8; 32]> = (0..count).map(|i| devnet.identity_fingerprint(i)).collect();
    expected.sort_unstable();

    for i in 0..count {
        assert_eq!(
            devnet.known_peer_count(i),
            count,
            "node {i} did not discover the whole network"
        );
        assert_eq!(
            devnet.known_peer_fingerprints(i),
            expected,
            "node {i} discovered a different peer set"
        );
    }
}

#[test]
fn the_far_end_of_the_chain_is_discovered_transitively() {
    let base = unique_base("discovery-far");
    let count = 5;
    let devnet = Devnet::over_duplex(chain_config(&base, count)).expect("devnet discovers");

    let far = devnet.identity_fingerprint(count - 1);
    assert!(
        devnet.known_peer_fingerprints(0).contains(&far),
        "the origin never discovered the far end of the chain"
    );
}
