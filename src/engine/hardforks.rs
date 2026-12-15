//! Consensus rule gates by height.
//!
//! BRC2.0 started on Bitcoin with CANCUN and a signing-hash transaction id,
//! then moved to PRAGUE and the RLP hash at later heights (and changed its
//! BIP-322 rules twice). DRC2.0 starts with every one of those upgrades
//! already in place, so on every Dogecoin network:
//!
//! * the EVM spec is PRAGUE from the DRC2.0 genesis block, which also makes
//!   the current-txid precompile `0xfa` available from genesis;
//! * the transaction hash is the RLP hash of the signed transaction;
//! * there is no BIP-322 (see `doge_message_verify_precompile`).
//!
//! A future change to execution (a revm upgrade that alters a consensus
//! fixture, a precompile change, …) MUST add a gate here with a per-network
//! activation height, keeping the old behaviour below it.

use revm::primitives::hardfork::SpecId;

/// EVM spec used to execute a block.
pub fn get_evm_spec(_block_number: u64) -> SpecId {
    SpecId::PRAGUE
}

/// Whether the transaction hash is the RLP hash of the signed transaction.
pub fn use_rlp_hash_for_tx_hash(_block_number: u64) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prague_and_rlp_hash_from_genesis() {
        for h in [0u64, 1, 6_500_000, u64::MAX] {
            assert_eq!(get_evm_spec(h), SpecId::PRAGUE);
            assert!(use_rlp_hash_for_tx_hash(h));
        }
    }
}
