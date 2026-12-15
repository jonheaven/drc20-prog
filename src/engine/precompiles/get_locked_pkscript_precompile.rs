//! `0x…fb` — time-locked pkscript (DRC2.0).
//!
//! BRC2.0 builds a Taproot leaf `<n> OP_CHECKSEQUENCEVERIFY OP_DROP <xonly>
//! OP_CHECKSIG` here, a *relative* lock of `n` blocks. Neither half exists on
//! Dogecoin mainnet:
//!
//! * no Taproot / SegWit (Dogecoin Core 1.14 keeps `DEPLOYMENT_SEGWIT`
//!   disabled, `nTimeout = 0` in `src/chainparams.cpp`);
//! * no relative locks: the BIP 68/112/113 deployment (`DEPLOYMENT_CSV`) had a
//!   start of 2016-05-01 and a timeout of 2017-05-01 on mainnet and never
//!   locked in, so `OP_CHECKSEQUENCEVERIFY` is still a NOP there.
//!
//! `OP_CHECKLOCKTIMEVERIFY` (BIP 65) *is* active on Dogecoin mainnet from
//! height 3,464,751 (`consensus.BIP65Height`), so DRC2.0 locks are
//! **absolute**: the second argument is the unlock *height*, and the result is
//! the P2SH script of
//!
//! ```text
//! <unlock_height> OP_CHECKLOCKTIMEVERIFY OP_DROP
//! OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG
//! ```
//!
//! for a P2PKH `pkscript` (the only owner with a single key hash; P2SH cannot
//! be nested). The height is pushed as a minimal script number and must be in
//! `1..500_000_000` (CLTV reads larger values as UNIX times). The selector is
//! the same as BRC2.0's, `getLockedPkscript(bytes,uint256)`.

use alloy::primitives::{Bytes, U256};
use alloy::sol_types::{sol, SolCall};
use bitcoin::script::Builder;
use bitcoin::{opcodes, ScriptBuf};
use revm::interpreter::{Gas, InstructionResult, InterpreterResult};

use crate::engine::precompiles::{precompile_error, precompile_output, use_gas, PrecompileCall};
use crate::global::GAS_PER_LOCKED_PKSCRIPT;

/// `LOCKTIME_THRESHOLD` in Dogecoin Core `src/script/script.h`.
const LOCKTIME_THRESHOLD: u64 = 500_000_000;

sol! {
    function getLockedPkscript(bytes pkscript, uint256 unlock_height) returns (bytes locked_pkscript);
}

pub fn get_locked_pkscript_precompile(call: &PrecompileCall) -> InterpreterResult {
    let mut interpreter_result = InterpreterResult::new(
        InstructionResult::Stop,
        Bytes::new(),
        Gas::new(call.gas_limit),
    );

    if !use_gas(&mut interpreter_result, GAS_PER_LOCKED_PKSCRIPT) {
        return interpreter_result;
    }

    let Ok(inputs) = getLockedPkscriptCall::abi_decode(&call.bytes) else {
        return precompile_error(interpreter_result, "Failed to decode parameters");
    };

    if inputs.unlock_height == U256::ZERO || inputs.unlock_height >= U256::from(LOCKTIME_THRESHOLD)
    {
        return precompile_error(interpreter_result, "Invalid unlock height");
    }
    let unlock_height = inputs.unlock_height.as_limbs()[0];

    let Ok(result) = cltv_p2sh_lock(&inputs.pkscript, unlock_height) else {
        return precompile_error(interpreter_result, "Failed to get lock address");
    };

    precompile_output(
        interpreter_result,
        getLockedPkscriptCall::abi_encode_returns(&result),
    )
}

/// The CLTV redeem script for a P2PKH owner.
pub fn cltv_redeem_script(pkscript: &[u8], unlock_height: u64) -> Result<ScriptBuf, &'static str> {
    let is_p2pkh = pkscript.len() == 25
        && pkscript[0] == 0x76
        && pkscript[1] == 0xa9
        && pkscript[2] == 0x14
        && pkscript[23] == 0x88
        && pkscript[24] == 0xac;
    if !is_p2pkh {
        return Err("Only P2PKH pkscripts can be locked");
    }
    if unlock_height == 0 || unlock_height >= LOCKTIME_THRESHOLD {
        return Err("Invalid unlock height");
    }
    let mut hash = [0u8; 20];
    hash.copy_from_slice(&pkscript[3..23]);
    Ok(Builder::new()
        .push_int(unlock_height as i64)
        .push_opcode(opcodes::all::OP_CLTV)
        .push_opcode(opcodes::all::OP_DROP)
        .push_opcode(opcodes::all::OP_DUP)
        .push_opcode(opcodes::all::OP_HASH160)
        .push_slice(hash)
        .push_opcode(opcodes::all::OP_EQUALVERIFY)
        .push_opcode(opcodes::all::OP_CHECKSIG)
        .into_script())
}

fn cltv_p2sh_lock(pkscript: &Bytes, unlock_height: u64) -> Result<Bytes, &'static str> {
    let redeem = cltv_redeem_script(pkscript.as_ref(), unlock_height)?;
    let p2sh = ScriptBuf::new_p2sh(&redeem.script_hash());
    Ok(Bytes::from(p2sh.into_bytes()))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::engine::precompiles::BitcoinLookup;

    fn p2pkh() -> Vec<u8> {
        hex::decode("76a914f1b8e7e4f3f1f2f1e1f1f1f1f1f1f1f1f1f1f1f188ac").unwrap()
    }

    fn run(pkscript: Vec<u8>, height: u64) -> InterpreterResult {
        let bytes = getLockedPkscriptCall::new((pkscript.into(), U256::from(height))).abi_encode();
        get_locked_pkscript_precompile(&PrecompileCall {
            bytes: bytes.into(),
            gas_limit: 100000,
            block_height: U256::ZERO,
            current_op_return_tx_id: [0u8; 32].into(),
            btc_tx_hexes_data: HashMap::new(),
            bitcoin_lookup: BitcoinLookup::BlockExecution,
        })
    }

    #[test]
    fn locks_p2pkh_to_cltv_p2sh() {
        let result = run(p2pkh(), 6_600_000);
        assert!(result.is_ok());
        let out = getLockedPkscriptCall::abi_decode_returns(&result.output).unwrap();
        let expect = ScriptBuf::new_p2sh(&cltv_redeem_script(&p2pkh(), 6_600_000).unwrap().script_hash());
        assert_eq!(out.as_ref(), expect.as_bytes());
        assert_eq!(out.len(), 23);
        assert_eq!(out[0], 0xa9);
    }

    #[test]
    fn redeem_script_layout() {
        let s = cltv_redeem_script(&p2pkh(), 16).unwrap();
        // OP_16 OP_CLTV OP_DROP OP_DUP OP_HASH160 <20> … OP_EQUALVERIFY OP_CHECKSIG
        let b = s.as_bytes();
        assert_eq!(&b[..5], &[0x60, 0xb1, 0x75, 0x76, 0xa9]);
        assert_eq!(b[5], 0x14);
        assert_eq!(&b[b.len() - 2..], &[0x88, 0xac]);
    }

    #[test]
    fn rejects_bad_inputs() {
        assert!(!run(p2pkh(), 0).is_ok());
        assert!(!run(p2pkh(), LOCKTIME_THRESHOLD).is_ok());
        let p2sh = hex::decode("a914000000000000000000000000000000000000000087").unwrap();
        assert!(!run(p2sh, 100).is_ok());
    }
}
