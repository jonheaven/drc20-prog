//! `0x…fe` — Dogecoin signed-message verifier (DRC2.0).
//!
//! BRC2.0 puts a BIP-322 verifier at this address. BIP-322 proves ownership of
//! SegWit / Taproot scripts, and Dogecoin has neither, so DRC2.0 replaces it
//! with the message format every Dogecoin wallet already signs: Dogecoin
//! Core's `signmessage` / `verifymessage`.
//!
//! * Digest: `sha256d(CompactSize(25) ‖ "Dogecoin Signed Message:\n" ‖
//!   CompactSize(len(message)) ‖ message)` — `strMessageMagic` in Dogecoin
//!   Core `src/validation.cpp`, hashed by `CHashWriter` in `src/rpc/misc.cpp`.
//! * Signature: the 65-byte compact recoverable form, header byte
//!   `27 + recid (+4 when the key is compressed)`, given either as the 65 raw
//!   bytes or as its standard base64 text (what wallets display).
//! * Owner check: the recovered key must own `pkscript`, which is P2PKH
//!   (`76a914 <hash160> 88ac`, compressed or uncompressed key as the header
//!   says) or P2PK (`<pubkey> ac`). Any other script fails: a P2SH script has
//!   no single key to recover.
//!
//! Same calling convention as BRC2.0's verifier: success returns `true`; a
//! bad input or a signature that does not verify fails the call, so the
//! caller sees `success = false` and execution continues.

use alloy::primitives::Bytes;
use alloy::sol_types::{sol, SolCall};
use base64::Engine;
use bitcoin::hashes::{hash160, sha256d, Hash};
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{Message, Secp256k1};
use revm::interpreter::{Gas, InstructionResult, InterpreterResult};

use crate::engine::precompiles::{precompile_error, precompile_output, use_gas, PrecompileCall};
use crate::global::GAS_PER_DOGE_MESSAGE_VERIFY;

/// `strMessageMagic` in Dogecoin Core.
pub const DOGECOIN_MESSAGE_MAGIC: &[u8] = b"Dogecoin Signed Message:\n";

/// Same input cap as BRC2.0's verifier.
const MAX_INPUT_BYTES: usize = 32 * 1024;

sol! {
    function verify(bytes pkscript, bytes message, bytes signature) returns (bool success);
}

pub fn doge_message_verify_precompile(call: &PrecompileCall) -> InterpreterResult {
    let mut interpreter_result = InterpreterResult::new(
        InstructionResult::Stop,
        Bytes::new(),
        Gas::new(call.gas_limit),
    );

    if !use_gas(&mut interpreter_result, GAS_PER_DOGE_MESSAGE_VERIFY) {
        return interpreter_result;
    }

    if call.bytes.len() > MAX_INPUT_BYTES {
        return precompile_error(
            interpreter_result,
            "Input bytes length exceeds maximum limit of 32 KB",
        );
    }

    let Ok(inputs) = verifyCall::abi_decode(&call.bytes) else {
        return precompile_error(interpreter_result, "Failed to decode parameters");
    };

    let Some(signature) = decode_signature(&inputs.signature) else {
        return precompile_error(interpreter_result, "Failed to decode signature");
    };

    if !verify_dogecoin_message(&inputs.pkscript, &inputs.message, &signature) {
        return precompile_error(interpreter_result, "Failed to verify signature");
    }

    precompile_output(interpreter_result, verifyCall::abi_encode_returns(&true))
}

/// Bitcoin `CompactSize`, as Core's serializer writes string lengths.
fn write_compact_size(out: &mut Vec<u8>, n: usize) {
    let n = n as u64;
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&n.to_le_bytes());
    }
}

/// The digest Dogecoin Core signs for `signmessage`.
pub fn dogecoin_message_digest(message: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(message.len() + DOGECOIN_MESSAGE_MAGIC.len() + 10);
    write_compact_size(&mut buf, DOGECOIN_MESSAGE_MAGIC.len());
    buf.extend_from_slice(DOGECOIN_MESSAGE_MAGIC);
    write_compact_size(&mut buf, message.len());
    buf.extend_from_slice(message);
    sha256d::Hash::hash(&buf).to_byte_array()
}

/// 65 raw bytes, or the standard base64 text of them (88 characters, padded).
fn decode_signature(raw: &[u8]) -> Option<[u8; 65]> {
    if raw.len() == 65 {
        return raw.try_into().ok();
    }
    if raw.len() == 88 {
        let decoded = base64::engine::general_purpose::STANDARD.decode(raw).ok()?;
        return decoded.as_slice().try_into().ok();
    }
    None
}

/// `true` when `signature` is a valid Dogecoin signed message over `message`
/// by the key that owns `pkscript`.
pub fn verify_dogecoin_message(pkscript: &[u8], message: &[u8], signature: &[u8; 65]) -> bool {
    let header = signature[0];
    if !(27..=34).contains(&header) {
        return false;
    }
    let compressed = header >= 31;
    let Ok(recid) = RecoveryId::from_i32(i32::from((header - 27) & 3)) else {
        return false;
    };
    let Ok(sig) = RecoverableSignature::from_compact(&signature[1..], recid) else {
        return false;
    };
    let msg = Message::from_digest(dogecoin_message_digest(message));
    let secp = Secp256k1::verification_only();
    let Ok(pubkey) = secp.recover_ecdsa(&msg, &sig) else {
        return false;
    };
    let key_bytes: Vec<u8> = if compressed {
        pubkey.serialize().to_vec()
    } else {
        pubkey.serialize_uncompressed().to_vec()
    };

    // P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
    if pkscript.len() == 25
        && pkscript[0] == 0x76
        && pkscript[1] == 0xa9
        && pkscript[2] == 0x14
        && pkscript[23] == 0x88
        && pkscript[24] == 0xac
    {
        let h = hash160::Hash::hash(&key_bytes).to_byte_array();
        return pkscript[3..23] == h;
    }

    // P2PK: <33 or 65 byte pubkey> OP_CHECKSIG
    let n = key_bytes.len();
    if pkscript.len() == n + 2
        && usize::from(pkscript[0]) == n
        && pkscript[n + 1] == 0xac
    {
        return pkscript[1..=n] == key_bytes[..];
    }

    false
}

#[cfg(test)]
mod tests {
    use bitcoin::secp256k1::SecretKey;

    use super::*;

    fn sign(sk: &SecretKey, message: &[u8], compressed: bool) -> [u8; 65] {
        let secp = Secp256k1::new();
        let msg = Message::from_digest(dogecoin_message_digest(message));
        let sig = secp.sign_ecdsa_recoverable(&msg, sk);
        let (recid, compact) = sig.serialize_compact();
        let mut out = [0u8; 65];
        out[0] = 27 + recid.to_i32() as u8 + if compressed { 4 } else { 0 };
        out[1..].copy_from_slice(&compact);
        out
    }

    fn p2pkh(key: &[u8]) -> Vec<u8> {
        let mut s = vec![0x76, 0xa9, 0x14];
        s.extend_from_slice(&hash160::Hash::hash(key).to_byte_array());
        s.extend_from_slice(&[0x88, 0xac]);
        s
    }

    #[test]
    fn digest_matches_core_layout() {
        // CompactSize(25) = 0x19, then the magic, then CompactSize(len).
        let mut expect = vec![0x19];
        expect.extend_from_slice(DOGECOIN_MESSAGE_MAGIC);
        expect.push(5);
        expect.extend_from_slice(b"hello");
        assert_eq!(
            dogecoin_message_digest(b"hello"),
            sha256d::Hash::hash(&expect).to_byte_array()
        );
    }

    #[test]
    fn verifies_compressed_and_uncompressed_p2pkh() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let pk = sk.public_key(&secp);
        let msg = b"much verify, such wow";

        let sig_c = sign(&sk, msg, true);
        assert!(verify_dogecoin_message(&p2pkh(&pk.serialize()), msg, &sig_c));
        // A compressed-flag signature does not own the uncompressed-key script.
        assert!(!verify_dogecoin_message(&p2pkh(&pk.serialize_uncompressed()), msg, &sig_c));

        let sig_u = sign(&sk, msg, false);
        assert!(verify_dogecoin_message(&p2pkh(&pk.serialize_uncompressed()), msg, &sig_u));
        assert!(!verify_dogecoin_message(&p2pkh(&pk.serialize()), b"other", &sig_c));
    }

    #[test]
    fn verifies_p2pk_and_base64() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pk = sk.public_key(&secp).serialize();
        let mut p2pk = vec![33u8];
        p2pk.extend_from_slice(&pk);
        p2pk.push(0xac);
        let sig = sign(&sk, b"wow", true);
        assert!(verify_dogecoin_message(&p2pk, b"wow", &sig));
        let text = base64::engine::general_purpose::STANDARD.encode(sig);
        assert_eq!(decode_signature(text.as_bytes()), Some(sig));
    }

    #[test]
    fn rejects_p2sh_and_bad_header() {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let mut sig = sign(&sk, b"x", true);
        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend_from_slice(&[0u8; 20]);
        p2sh.push(0x87);
        assert!(!verify_dogecoin_message(&p2sh, b"x", &sig));
        sig[0] = 26;
        let _ = secp;
        assert!(!verify_dogecoin_message(&p2pkh(&[0u8; 33]), b"x", &sig));
    }
}
