use std::error::Error;

use alloy_sol_types::{sol, SolCall};
use bitcoin::hashes::{hash160, sha256d, Hash};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use drc20_prog::types::{EthCall, RawBytes};
use drc20_prog::{Brc20ProgApiClient, Brc20ProgConfig};
use revm::primitives::U256;
use test_utils::spawn_test_server;

#[tokio::test]
async fn test_current_tx_id_from_genesis() -> Result<(), Box<dyn Error>> {
    // DRC2.0 runs Prague from its genesis block, so the precompile answers at any height
    let (server, client) = spawn_test_server(Brc20ProgConfig {
        bitcoin_rpc_network: "testnet".to_string(),
        ..Default::default()
    })
    .await;
    let mut current_tx_id_precompile = [0; 20];
    current_tx_id_precompile[19] = 0xfa;

    client.brc20_mine(10, 0).await?;

    let response = client
        .brc20_call(
            "aaaaabbbbccccddddeeeeffff00001111222233333".to_string(),
            Some(current_tx_id_precompile.into()),
            None,
            Some(RawBytes::new("0x00".to_string())),
            None,
            12345,
            [0u8; 32].into(),
            0,
            "inscription".to_string(),
            100,
            [5u8; 32].into(),
        )
        .await?
        .unwrap();

    let trace = client
        .debug_trace_transaction(response.transaction_hash)
        .await?
        .unwrap();

    assert_eq!(trace.output, [5u8; 32].to_vec().into());

    server.stop()?;

    Ok(())
}

#[tokio::test]
async fn test_current_tx_id() -> Result<(), Box<dyn Error>> {
    let (server, client) = spawn_test_server(Brc20ProgConfig {
        bitcoin_rpc_network: "testnet".to_string(),
        ..Default::default()
    })
    .await;
    let mut current_tx_id_precompile = [0; 20];
    current_tx_id_precompile[19] = 0xfa;

    // Mine some blocks to ensure we hit prague activation height
    client.brc20_mine(275000, 0).await?;

    let block_number = client.eth_block_number().await?;
    assert_eq!(block_number.as_str(), "0x43237"); // 275000 - 1 in hex

    let response = client
        .brc20_call(
            "aaaaabbbbccccddddeeeeffff00001111222233333".to_string(),
            Some(current_tx_id_precompile.into()),
            None,
            Some(RawBytes::new("0x00".to_string())),
            None,
            12345,
            [0u8; 32].into(),
            0,
            "inscription".to_string(),
            100,
            [5u8; 32].into(),
        )
        .await?
        .unwrap();

    let trace = client
        .debug_trace_transaction(response.transaction_hash)
        .await?
        .unwrap();

    assert_eq!(trace.gas_used.uint, U256::from(21044));

    assert_eq!(trace.output, [5u8; 32].to_vec().into());

    server.stop()?;

    Ok(())
}

sol! {
    function verify(bytes pkscript, bytes message, bytes signature) returns (bool success);
    function getLockedPkscript(bytes pkscript, uint256 unlock_height) returns (bytes locked_pkscript);
}

fn raw(bytes: impl AsRef<[u8]>) -> RawBytes {
    RawBytes::new(format!("0x{}", hex::encode(bytes)))
}

fn p2pkh(pubkey: &[u8]) -> Vec<u8> {
    let mut script = vec![0x76, 0xa9, 0x14];
    script.extend_from_slice(&hash160::Hash::hash(pubkey).to_byte_array());
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

/// Dogecoin Core `signmessage` with a compressed key: 65-byte compact recoverable signature
fn dogecoin_sign_message(secret: &SecretKey, message: &[u8]) -> Vec<u8> {
    let magic = b"Dogecoin Signed Message:\n";
    let mut preimage = vec![magic.len() as u8];
    preimage.extend_from_slice(magic);
    preimage.push(message.len() as u8);
    preimage.extend_from_slice(message);
    let digest = sha256d::Hash::hash(&preimage).to_byte_array();
    let (recid, compact) = Secp256k1::new()
        .sign_ecdsa_recoverable(&Message::from_digest(digest), secret)
        .serialize_compact();
    let mut signature = vec![31 + recid.to_i32() as u8];
    signature.extend_from_slice(&compact);
    signature
}

#[tokio::test]
async fn test_doge_message_verify() -> Result<(), Box<dyn Error>> {
    let (server, client) = spawn_test_server(Default::default()).await;
    let mut doge_message_verify_precompile = [0; 20];
    doge_message_verify_precompile[19] = 0xfe;

    let secret = SecretKey::from_slice(&[0x42; 32])?;
    let pubkey = secret.public_key(&Secp256k1::new()).serialize();
    let signature = dogecoin_sign_message(&secret, b"much wow");
    let call = |message: &[u8]| {
        EthCall::new(
            Some([1u8; 20].into()),
            Some(doge_message_verify_precompile.into()),
            raw(verifyCall::new((
                p2pkh(&pubkey).into(),
                message.to_vec().into(),
                signature.clone().into(),
            ))
            .abi_encode()),
        )
    };

    let response = client
        .eth_call(call(b"much wow"), Some("latest".to_string()))
        .await?;
    assert_eq!(
        response,
        "0x0000000000000000000000000000000000000000000000000000000000000001"
    );

    // The signature is over another message, so the call fails
    assert!(client
        .eth_call(call(b"such fake"), Some("latest".to_string()))
        .await
        .is_err());

    let gas_response = client
        .eth_estimate_gas(call(b"much wow"), Some("latest".to_string()))
        .await?;
    assert_eq!(gas_response.as_str().to_lowercase(), "0xab6f");

    server.stop()?;

    Ok(())
}

#[tokio::test]
async fn test_locked_pkscript() -> Result<(), Box<dyn Error>> {
    let (server, client) = spawn_test_server(Default::default()).await;

    let mut locked_pkscript_precompile = [0; 20];
    locked_pkscript_precompile[19] = 0xfb;

    let pkscript = p2pkh(&[2u8; 33]);
    let call = EthCall::new(
        Some([1u8; 20].into()),
        Some(locked_pkscript_precompile.into()),
        raw(
            getLockedPkscriptCall::new((pkscript.clone().into(), U256::from(6_600_000u64)))
                .abi_encode(),
        ),
    );

    // P2SH of `<6600000> OP_CHECKLOCKTIMEVERIFY OP_DROP <pkscript>`
    let mut redeem_script = vec![0x03, 0x40, 0xb5, 0x64, 0xb1, 0x75];
    redeem_script.extend_from_slice(&pkscript);
    let mut locked = vec![0xa9, 0x14];
    locked.extend_from_slice(&hash160::Hash::hash(&redeem_script).to_byte_array());
    locked.push(0x87);

    let response = client
        .eth_call(call.clone(), Some("latest".to_string()))
        .await?;
    assert_eq!(
        response,
        format!(
            "0x{}",
            hex::encode(getLockedPkscriptCall::abi_encode_returns(&locked.into()))
        )
    );

    let gas_response = client
        .eth_estimate_gas(call, Some("latest".to_string()))
        .await?;
    assert_eq!(gas_response.as_str().to_lowercase(), "0xab6f");

    server.stop()?;

    Ok(())
}
