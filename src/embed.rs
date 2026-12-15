//! A synchronous, plain-type facade for indexers that embed the engine.
//!
//! The indexer methods of [`Brc20Prog`] are `async` because they also back
//! the JSON-RPC server, but the work behind them is synchronous: nothing in
//! them awaits I/O. An indexer drives them from its block loop, often on a
//! blocking thread, so this facade polls them to completion on the calling
//! thread (no runtime needed) and takes plain Rust types, so the indexer does
//! not need `alloy`.
//!
//! Reads that may wait for a block to finalise (`eth_call` and friends) are
//! not wrapped here: call them through [`Embedded::prog`] from async code.

use std::error::Error;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake};

use alloy::primitives::{B256, U256};
use serde_json::Value;

use crate::api::types::{Base64Bytes, RawBytes};
use crate::db::types::{AddressED, B256ED, U256ED};
use crate::server::Brc20Prog;
use crate::Brc20ProgApiServer;

/// Polls `fut` to completion on this thread.
pub fn block_on<F: Future>(fut: F) -> F::Output {
    struct ThreadWaker(std::thread::Thread);
    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(ThreadWaker(std::thread::current())).into();
    let mut cx = Context::from_waker(&waker);
    let mut fut = pin!(fut);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => return v,
            Poll::Pending => std::thread::park(),
        }
    }
}

/// Error text of a failed engine call.
pub type EmbedError = String;

fn err<E: std::fmt::Display>(e: E) -> EmbedError {
    e.to_string()
}

/// Where in the chain an operation runs.
#[derive(Debug, Clone, Copy)]
pub struct BlockRef {
    /// Block hash, internal byte order as Core prints it (big-endian hex).
    pub hash: [u8; 32],
    /// Block header time.
    pub time: u64,
}

impl BlockRef {
    fn hash_ed(&self) -> B256ED {
        B256ED::new(B256::from(self.hash))
    }
}

/// Outcome of one engine transaction.
#[derive(Debug, Clone)]
pub struct Outcome {
    /// `true` when the EVM transaction succeeded (receipt status 1).
    pub ok: bool,
    /// The receipt as the engine serializes it (`eth_getTransactionReceipt` shape).
    pub receipt: Value,
    /// Engine transactions this operation added to the block.
    pub tx_count: u64,
}

fn outcome_from_receipt<T: serde::Serialize>(receipt: &T) -> Outcome {
    let receipt = serde_json::to_value(receipt).unwrap_or(Value::Null);
    let ok = matches!(receipt.get("status").and_then(Value::as_str), Some("0x1") | Some("0x01"));
    Outcome { ok, receipt, tx_count: 1 }
}

fn data_args(data: Option<&str>, b64: Option<&str>) -> (Option<RawBytes>, Option<Base64Bytes>) {
    (
        data.map(|d| RawBytes::new(d.to_string())),
        b64.map(|b| Base64Bytes::new(b.to_string())),
    )
}

/// Params already encoded as JSON, for [`Embedded::rpc`].
struct RawParams(Option<Box<serde_json::value::RawValue>>);

impl jsonrpsee::core::traits::ToRpcParams for RawParams {
    fn to_rpc_params(self) -> Result<Option<Box<serde_json::value::RawValue>>, serde_json::Error> {
        Ok(self.0)
    }
}

/// The engine, opened in this process.
#[derive(Clone)]
pub struct Embedded {
    prog: Brc20Prog,
    module: Arc<jsonrpsee::RpcModule<Brc20Prog>>,
}

impl Embedded {
    /// Wraps an opened engine.
    pub fn new(prog: Brc20Prog) -> Self {
        let module = Arc::new(prog.clone().into_rpc());
        Self { prog, module }
    }

    /// Runs one JSON-RPC method in-process, as the RPC server would. The caller
    /// decides which methods to expose: this one runs any of them.
    pub async fn rpc(&self, method: &str, params: Value) -> Result<Value, EmbedError> {
        let raw = match params {
            Value::Null => None,
            p => Some(serde_json::value::to_raw_value(&p).map_err(err)?),
        };
        self.module
            .call::<_, Value>(method, RawParams(raw))
            .await
            .map_err(err)
    }

    /// The underlying engine, for async reads and the public RPC server.
    pub fn prog(&self) -> &Brc20Prog {
        &self.prog
    }

    /// Height of the last finalised block, `None` before genesis.
    pub fn latest_height(&self) -> Result<Option<u64>, EmbedError> {
        let hex = block_on(self.prog.eth_block_number()).map_err(err)?;
        let n = u64::from_str_radix(hex.trim_start_matches("0x"), 16).map_err(err)?;
        if n > 0 {
            return Ok(Some(n));
        }
        // Height 0 is ambiguous: an empty database also answers 0.
        let has_genesis =
            block_on(self.prog.eth_get_block_by_number("0x0".into(), Some(false))).is_ok();
        Ok(has_genesis.then_some(0))
    }

    /// `true` once a block exists at `height`.
    pub fn has_block(&self, height: u64) -> bool {
        block_on(self.prog.eth_get_block_by_number(format!("0x{height:x}"), Some(false))).is_ok()
    }

    /// DRC-20 balance (18-decimal units, decimal string) the engine holds for a script.
    pub fn balance(&self, pkscript_hex: &str, ticker: &str) -> Result<String, EmbedError> {
        block_on(self.prog.brc20_balance(pkscript_hex.to_string(), ticker.to_string())).map_err(err)
    }

    /// Deploys the controller contract in a genesis block at `height`. Idempotent.
    pub fn initialise(&self, height: u64, at: BlockRef) -> Result<(), EmbedError> {
        block_on(self.prog.brc20_initialise(at.hash_ed(), at.time, height)).map_err(err)
    }

    /// Deploys a contract.
    #[allow(clippy::too_many_arguments)]
    pub fn deploy(
        &self,
        from_pkscript_hex: &str,
        data: Option<&str>,
        b64: Option<&str>,
        at: BlockRef,
        tx_idx: u64,
        inscription_id: &str,
        byte_len: u64,
        txid: [u8; 32],
    ) -> Result<Outcome, EmbedError> {
        let (d, b) = data_args(data, b64);
        let r = block_on(self.prog.brc20_deploy(
            from_pkscript_hex.to_string(),
            d,
            b,
            at.time,
            at.hash_ed(),
            tx_idx,
            inscription_id.to_string(),
            byte_len,
            B256ED::new(B256::from(txid)),
        ))
        .map_err(err)?;
        Ok(outcome_from_receipt(&r))
    }

    /// Calls a contract by address (`0x…`) or by the inscription that deployed it.
    #[allow(clippy::too_many_arguments)]
    pub fn call(
        &self,
        from_pkscript_hex: &str,
        contract: Option<&str>,
        contract_inscription_id: Option<&str>,
        data: Option<&str>,
        b64: Option<&str>,
        at: BlockRef,
        tx_idx: u64,
        inscription_id: &str,
        byte_len: u64,
        txid: [u8; 32],
    ) -> Result<Option<Outcome>, EmbedError> {
        let contract = match contract {
            Some(c) => Some(
                c.parse::<alloy::primitives::Address>()
                    .map(AddressED::new)
                    .map_err(err)?,
            ),
            None => None,
        };
        let (d, b) = data_args(data, b64);
        let r = block_on(self.prog.brc20_call(
            from_pkscript_hex.to_string(),
            contract,
            contract_inscription_id.map(str::to_string),
            d,
            b,
            at.time,
            at.hash_ed(),
            tx_idx,
            inscription_id.to_string(),
            byte_len,
            B256ED::new(B256::from(txid)),
        ))
        .map_err(err)?;
        Ok(r.as_ref().map(outcome_from_receipt))
    }

    /// Executes pre-signed EVM transactions. Returns one outcome per executed transaction.
    pub fn transact(
        &self,
        data: Option<&str>,
        b64: Option<&str>,
        at: BlockRef,
        tx_idx: u64,
        inscription_id: &str,
        byte_len: u64,
        txid: [u8; 32],
    ) -> Result<Vec<Outcome>, EmbedError> {
        let (d, b) = data_args(data, b64);
        let rs = block_on(self.prog.brc20_transact(
            d,
            b,
            at.time,
            at.hash_ed(),
            tx_idx,
            inscription_id.to_string(),
            byte_len,
            B256ED::new(B256::from(txid)),
        ))
        .map_err(err)?;
        Ok(rs.iter().map(outcome_from_receipt).collect())
    }

    /// Credits `amount_18` (18-decimal units) of `ticker` to the EVM account of `to_pkscript_hex`.
    pub fn deposit(
        &self,
        to_pkscript_hex: &str,
        ticker: &str,
        amount_18: u128,
        at: BlockRef,
        tx_idx: u64,
        inscription_id: &str,
    ) -> Result<Outcome, EmbedError> {
        let r = block_on(self.prog.brc20_deposit(
            to_pkscript_hex.to_string(),
            ticker.to_string(),
            U256ED::new(U256::from(amount_18)),
            at.time,
            at.hash_ed(),
            tx_idx,
            inscription_id.to_string(),
        ))
        .map_err(err)?;
        Ok(outcome_from_receipt(&r))
    }

    /// Burns `amount_18` of `ticker` from the EVM account of `from_pkscript_hex`.
    /// `ok` is `false` when that account holds too little.
    pub fn withdraw(
        &self,
        from_pkscript_hex: &str,
        ticker: &str,
        amount_18: u128,
        at: BlockRef,
        tx_idx: u64,
        inscription_id: &str,
    ) -> Result<Outcome, EmbedError> {
        let r = block_on(self.prog.brc20_withdraw(
            from_pkscript_hex.to_string(),
            ticker.to_string(),
            U256ED::new(U256::from(amount_18)),
            at.time,
            at.hash_ed(),
            tx_idx,
            inscription_id.to_string(),
        ))
        .map_err(err)?;
        Ok(outcome_from_receipt(&r))
    }

    /// Closes the block at the next height with `tx_count` engine transactions.
    pub fn finalise_block(&self, at: BlockRef, tx_count: u64) -> Result<(), EmbedError> {
        block_on(self.prog.brc20_finalise_block(at.time, at.hash_ed(), tx_count)).map_err(err)
    }

    /// Drops every block above `latest_valid`.
    pub fn reorg(&self, latest_valid: u64) -> Result<(), EmbedError> {
        block_on(self.prog.brc20_reorg(latest_valid)).map_err(err)
    }

    /// Writes finalised blocks to disk.
    pub fn commit(&self) -> Result<(), EmbedError> {
        block_on(self.prog.brc20_commit_to_database()).map_err(err)
    }

    /// Drops uncommitted in-memory state.
    pub fn clear_caches(&self) -> Result<(), EmbedError> {
        block_on(self.prog.brc20_clear_caches()).map_err(err)
    }

    /// Receipt of the engine transaction an inscription (or express call) produced.
    pub fn receipt_by_inscription_id(&self, id: &str) -> Result<Option<Value>, EmbedError> {
        let r = block_on(self.prog.brc20_get_tx_receipt_by_inscription_id(id.to_string()))
            .map_err(err)?;
        Ok(r.map(|r| serde_json::to_value(r).unwrap_or(Value::Null)))
    }
}

/// The controller contract every DRC-20 ticker's ERC-20 wrapper hangs off,
/// deployed in the genesis block.
pub const CONTROLLER_ADDRESS: &str = "0xc54dd4581af2dbf18e4d90840226756e9d2b3cdb";

/// `keccak256`, for selectors, topics and addresses.
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    alloy::primitives::keccak256(data).0
}

/// `keccak256(pkscript)[12..]`, the EVM address of a Dogecoin script, as `0x…` hex.
pub fn evm_address_of_pkscript(pkscript_hex: &str) -> Result<String, Box<dyn Error>> {
    Ok(crate::engine::get_evm_address_from_pkscript(pkscript_hex)?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_on_ready_future() {
        assert_eq!(block_on(async { 41 + 1 }), 42);
    }
}
