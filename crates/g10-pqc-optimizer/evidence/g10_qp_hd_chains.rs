//! G10 Fase 1: una semilla maestra BIP-39 deriva claves ML-DSA-87 con
//! qp-rusty-crystals-hdwallet para BTC, ETH y SOL (BIP-44, endurecidas).
use qp_rusty_crystals_hdwallet::ml_dsa_87::Keypair;
use qp_rusty_crystals_hdwallet::derive_key_from_mnemonic;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let msg = b"G10 Fase 1: misma semilla, tres cadenas, ML-DSA-87";
    for (chain, coin) in [("BTC", 0u32), ("ETH", 60), ("SOL", 501)] {
        let path = format!("m/44'/{coin}'/0'/0'/0'");
        let mut kp = Keypair::zeroed();
        derive_key_from_mnemonic(mnemonic, None, &path, &mut kp).expect("derivation");
        let pk = kp.public().to_bytes();
        let sig = kp.sign(msg, None, None).expect("sign");
        let ok = kp.verify(msg, &sig, None);
        // Second derivation from the same mnemonic and path must be identical.
        let mut kp2 = Keypair::zeroed();
        derive_key_from_mnemonic(mnemonic, None, &path, &mut kp2).expect("derivation 2");
        let deterministic = pk == kp2.public().to_bytes();
        println!(
            "chain={chain} path={path} pk_len={} pk16={} sig_len={} verify={ok} deterministic={deterministic}",
            pk.len(),
            hex(&pk[..16]),
            sig.len()
        );
    }
}
