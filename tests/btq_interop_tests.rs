//! Tests de interoperabilidad contra un nodo **btq-core testnet** en vivo.
//!
//! Validan que las construcciones locales (addresses P2MR, hoja multisig
//! acumuladora, sighash) son byte-compatibles con el nodo de referencia
//! `btq-ag/btq-core`. Son la prueba de que la Fase 2 produce material
//! on-chain aceptable, no solo unit-tests internos.
//!
//! ## Ejecución (env-gated)
//!
//! Sin nodo configurado, los tests se **omiten** (pasan trivialmente) para
//! que CI siga verde. Para correrlos contra un nodo real:
//!
//! ```bash
//! BTQ_RPC_URL=http://127.0.0.1:18332 \
//! BTQ_RPC_USER=rpcuser BTQ_RPC_PASSWORD=rpcpassword \
//! BTQ_RPC_WALLET=interop_funder \
//! cargo test --test btq_interop_tests --all-features -- --nocapture
//! ```
//!
//! o vía el script: `./scripts/btq-interop-test.sh`.
//!
//! ## Checks
//!
//! 1. **Address P2MR** (sin fondos): `getnewdilithiumaddress` del nodo debe
//!    decodificarse con nuestro `from_bech32m` como witness v2 / root 32 B,
//!    y el round-trip de re-encoding debe ser idéntico.
//! 2. **Hoja multisig** (sin fondos, EL check crítico): el `redeemScript` de
//!    `createdilithiummultisig` del nodo debe coincidir **byte a byte** con
//!    nuestra hoja acumuladora local para las mismas pubkeys y orden.
//! 3. **Pubkey export** (requiere wallet): `getdilithiumpubkey` devuelve
//!    1,312 B hex (ML-DSA-44).
//! 4. **PSBT / mempool** (requiere wallet con fondos): ver
//!    `scripts/btq-interop-test.sh` para el workflow financiado completo.

use quantum_wallet::btq::{BtqDilithiumAddress, BtqNetwork};
use quantum_wallet::btq_multisig::BtqMultisigPolicy;
use quantum_wallet::dilithium::BtqDilithiumKeyPair;
use quantum_wallet::rpc::btq_node::BtqNodeRpc;

/// Construye el cliente RPC desde variables de entorno; `None` si no hay nodo.
fn node_from_env() -> Option<BtqNodeRpc> {
    let url = std::env::var("BTQ_RPC_URL").ok()?;
    if url.trim().is_empty() {
        return None;
    }
    Some(BtqNodeRpc {
        endpoint: url,
        user: std::env::var("BTQ_RPC_USER").unwrap_or_default(),
        password: std::env::var("BTQ_RPC_PASSWORD").unwrap_or_default(),
        wallet: std::env::var("BTQ_RPC_WALLET")
            .ok()
            .filter(|s| !s.is_empty()),
    })
}

/// Macro: obtiene el nodo o se omite el test (CI verde sin nodo).
macro_rules! require_node {
    () => {
        match node_from_env() {
            Some(n) => n,
            None => {
                eprintln!("SKIP interop: BTQ_RPC_URL no configurado; se requiere un nodo btq-core");
                return;
            }
        }
    };
}

/// Infiere la red BTQ desde el HRP de una address del nodo.
fn network_from_hrp(addr: &str) -> Option<BtqNetwork> {
    let hrp = addr.split('1').next()?;
    match hrp {
        "qbtc" => Some(BtqNetwork::Mainnet),
        "tbtq" => Some(BtqNetwork::Testnet),
        "qtb" => Some(BtqNetwork::Signet),
        "qcrt" => Some(BtqNetwork::Regtest),
        _ => None,
    }
}

/// 3 keypairs ML-DSA-44 deterministas para multisig 2-of-3.
fn interop_keypairs() -> Vec<BtqDilithiumKeyPair> {
    [0x01u8, 0x02, 0x03]
        .iter()
        .map(|b| BtqDilithiumKeyPair::from_seed(&[*b; 48]))
        .collect()
}

// ============================================================================
// Check 1: formato de address P2MR (sin fondos)
// ============================================================================

#[test]
fn interop_p2mr_address_format() {
    let node = require_node!();

    let addr = node
        .get_new_dilithium_address(Some("interop"))
        .expect("getnewdilithiumaddress debe devolver una address P2MR");

    // v0.5.0 es P2MR-only: la address debe ser witness v2 (bech32m, '1z').
    assert!(
        addr.contains("1z"),
        "la address del nodo debe ser P2MR witness v2 (…1z…), got: {}",
        addr
    );

    // Nuestro decoder debe aceptarla.
    let decoded = BtqDilithiumAddress::from_bech32m(&addr)
        .expect("nuestro from_bech32m debe decodificar la address del nodo");
    assert!(
        decoded.is_p2mr_compliant(),
        "debe ser witness v2 / root 32 B"
    );

    // Round-trip: re-encode debe ser idéntico.
    let reencoded = decoded.to_bech32m().expect("re-encode");
    assert_eq!(reencoded, addr, "round-trip bech32m debe ser idéntico");

    eprintln!("✅ interop_p2mr_address_format: {}", addr);
}

// ============================================================================
// Check 2: hoja multisig acumuladora byte-compatible (sin fondos) — CRÍTICO
// ============================================================================

#[test]
fn interop_multisig_leaf_script_matches_node() {
    let node = require_node!();

    let kps = interop_keypairs();
    let pubkeys: Vec<Vec<u8>> = kps.iter().map(|k| k.public_key_bytes()).collect();
    let pubkeys_hex: Vec<String> = pubkeys.iter().map(hex::encode).collect();

    // El nodo construye el multisig 2-of-3 con las mismas pubkeys y orden.
    let result = node
        .create_dilithium_multisig(2, &pubkeys_hex)
        .expect("createdilithiummultisig");

    let node_redeem_hex = result
        .get("leaf_script")
        .and_then(|v| v.as_str())
        .expect("createdilithiummultisig debe devolver leaf_script");
    let node_redeem = hex::decode(node_redeem_hex).expect("leaf_script hex válido");

    // Nuestra hoja acumuladora local con las mismas pubkeys/orden.
    let policy = BtqMultisigPolicy::new(2, pubkeys.clone(), BtqNetwork::Testnet)
        .expect("política 2-of-3 válida");
    let our_leaf = policy.leaf_script();

    // EL check crítico: compatibilidad byte a byte con el nodo de referencia.
    assert_eq!(
        our_leaf,
        node_redeem,
        "nuestra hoja acumuladora debe coincidir byte a byte con el redeemScript de btq-core.\n\
         ours ({} B): {}\nnode ({} B): {}",
        our_leaf.len(),
        hex::encode(&our_leaf),
        node_redeem.len(),
        node_redeem_hex
    );

    // Comparar la address P2MR si el nodo la devuelve (misma red).
    if let Some(node_addr) = result.get("address").and_then(|v| v.as_str()) {
        if let Some(net) = network_from_hrp(node_addr) {
            let our_policy = BtqMultisigPolicy::new(2, pubkeys, net).unwrap();
            let our_addr = our_policy.address().to_bech32m().unwrap();
            assert_eq!(
                our_addr, node_addr,
                "nuestra address P2MR multisig debe coincidir con la del nodo"
            );
        }
    }

    eprintln!(
        "✅ interop_multisig_leaf_script_matches_node: {} B byte-idénticos",
        our_leaf.len()
    );
}

// ============================================================================
// Check 3: export de pubkey ML-DSA-44 (requiere wallet)
// ============================================================================

#[test]
fn interop_dilithium_pubkey_export() {
    let node = require_node!();
    if node.wallet.is_none() {
        eprintln!("SKIP interop_dilithium_pubkey_export: BTQ_RPC_WALLET no configurado");
        return;
    }

    let info = node
        .get_new_dilithium_address_info(Some("interop_pk"))
        .expect("getnewdilithiumaddress");
    let addr = info
        .get("address")
        .and_then(|v| v.as_str())
        .expect("address");
    let p2mr_id = info
        .get("p2mr_id")
        .and_then(|v| v.as_str())
        .expect("p2mr_id");
    // getdilithiumpubkey toma el p2mr_id (no la address) y devuelve pubkeys[].
    let pubkeys = node
        .get_dilithium_pubkeys(p2mr_id)
        .expect("getdilithiumpubkey");
    let pk = hex::decode(&pubkeys[0]).expect("pubkey hex");
    assert_eq!(pk.len(), 1312, "ML-DSA-44 pubkey debe ser 1312 B");

    // La pubkey exportada debe regenerar la misma address P2MR.
    let net = network_from_hrp(addr).unwrap_or(BtqNetwork::Testnet);
    let regenerated = BtqDilithiumAddress::from_dilithium_pubkey(&pk, net);
    assert_eq!(
        regenerated.to_bech32m().unwrap(),
        addr,
        "la pubkey exportada debe regenerar la address P2MR original"
    );

    eprintln!("✅ interop_dilithium_pubkey_export: 1312 B, address regenerada");
}

// ============================================================================
// Check 4: conectividad y versión del nodo (sanity, sin fondos)
// ============================================================================

#[test]
fn interop_node_reachable() {
    let node = require_node!();

    let info = node.get_blockchain_info().expect("getblockchaininfo");
    let chain = info.get("chain").and_then(|v| v.as_str()).unwrap_or("?");
    let blocks = info.get("blocks").and_then(|v| v.as_u64()).unwrap_or(0);
    eprintln!(
        "✅ interop_node_reachable: chain={} blocks={}",
        chain, blocks
    );

    let netinfo = node.get_network_info().expect("getnetworkinfo");
    let version = netinfo
        .get("subversion")
        .and_then(|v| v.as_str())
        .unwrap_or("?");
    eprintln!("   nodo subversion: {}", version);
    assert!(blocks > 0, "el nodo debe tener bloques sincronizados");
}
