//! Test de inmutabilidad del vector normativo G10PQC2 §7.
//! Falla si cambia el JSON, el mensaje, el digest o el payload esperados.

use g10_pqc_optimizer::attest_v2::{
    attestation_digest, encode_payload, MessageV2, PK_BYTES, SIG_BYTES,
};
use sha2::{Digest, Sha256};

const VECTOR_JSON: &str = include_str!("vectors/g10pqc2_btc_vector.json");
// sha256 de tests/vectors/g10pqc2_btc_vector.json en el commit de auditoría.
const VECTOR_FILE_SHA256: &str = "34238344353a3cd1ae8617e08ed8f0d6f6dfe0d7ebdd6d25d7062d53992b774c";

#[test]
fn vector_normativo_no_cambia() {
    let file_hash = hex::encode(Sha256::digest(VECTOR_JSON.as_bytes()));
    assert_eq!(
        file_hash, VECTOR_FILE_SHA256,
        "el fichero del vector normativo cambió; requiere nueva auditoría"
    );
    let v: serde_json::Value =
        serde_json::from_str(VECTOR_JSON).expect("JSON del vector normativo válido");
    assert_eq!(v["schema"], "G10PQC2");
    let f = &v["fields"];
    let from = hex::decode(f["from_bytes_hex"].as_str().expect("from hex")).expect("from bytes");
    let to = hex::decode(f["to_bytes_hex"].as_str().expect("to hex")).expect("to bytes");
    let nonce_vec = hex::decode(f["nonce_hex"].as_str().expect("nonce hex")).expect("nonce bytes");
    let nonce: [u8; 32] = nonce_vec.try_into().expect("nonce 32 B");
    let msg = MessageV2 {
        chain_id: f["chain_id"].as_u64().expect("chain") as u8,
        network_id: f["network_id"].as_u64().expect("network") as u16,
        fee_unit_code: f["fee_unit_code"].as_u64().expect("unit") as u8,
        amount: f["amount"].as_u64().expect("amount") as u128,
        fee: f["fee"].as_u64().expect("fee") as u128,
        timestamp_unix: f["timestamp_unix"].as_u64().expect("ts"),
        from,
        to,
        nonce,
    };
    let bytes = msg.encode().expect("encode");
    assert_eq!(bytes.len(), 132);
    assert_eq!(
        hex::encode(&bytes),
        v["expected_message_hex"].as_str().expect("msg hex")
    );
    let digest = attestation_digest(&[0u8; PK_BYTES], &[0u8; SIG_BYTES], &bytes).expect("digest");
    assert_eq!(
        hex::encode(digest),
        v["expected_digest_hex"].as_str().expect("digest hex")
    );
    assert_eq!(
        hex::encode(encode_payload(&digest)),
        v["expected_payload_hex"].as_str().expect("payload hex")
    );
    assert_eq!(MessageV2::decode(&bytes).expect("decode"), msg);
}
