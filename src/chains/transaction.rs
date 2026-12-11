use crate::dilithium::DilithiumKeyPair;
use crate::hd::ExtendedPrivKey;
use hmac::Mac;

/// Identificador de red blockchain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Chain {
    Bitcoin,
    Ethereum,
    Solana,
    Polkadot,
    Cosmos,
}

/// Resultado de una operación de firma sobre una transacción.
#[derive(Debug)]
pub struct SignResult {
    pub chain: Chain,
    pub signed_tx: Vec<u8>,
    pub tx_hash: [u8; 32],
}

/// Trait que toda transacción debe implementar.
pub trait Transaction {
    fn chain(&self) -> Chain;
    fn encode_for_signing(&self) -> Vec<u8>;
    fn tx_hash(&self) -> [u8; 32];
    fn attach_signature(&self, signature: &[u8]) -> Vec<u8>;
}

/// Firma genérica usando clave clásica (simulada para pruebas).
///
/// ⚠️ NO produce una firma válida para ninguna cadena: es un tag
/// HMAC-SHA512 sobre el hash de la transacción. Se mantiene solo por
/// compatibilidad de API; la firma real vive en la ruta por cadena
/// (módulo `btq` y `dispatch_send`). Candidata a eliminación: ningún
/// consumidor interno la usa.
pub fn sign_with_classical<T: Transaction>(
    tx: &T,
    key: &ExtendedPrivKey,
) -> Result<SignResult, String> {
    let hash = tx.tx_hash();
    let mut mac =
        hmac::Hmac::<sha2::Sha512>::new_from_slice(&key.private_key).map_err(|e| e.to_string())?;
    mac.update(&hash);
    mac.update(b"TetraQ classical signature");
    let signature = mac.finalize().into_bytes().to_vec();

    Ok(SignResult {
        chain: tx.chain(),
        signed_tx: tx.attach_signature(&signature),
        tx_hash: hash,
    })
}

/// Firma post-cuántica usando Dilithium5.
pub fn sign_with_pq<T: Transaction>(
    tx: &T,
    pq_key: &DilithiumKeyPair,
) -> Result<SignResult, String> {
    let message = tx.encode_for_signing();
    let signature = pq_key.sign(&message);
    Ok(SignResult {
        chain: tx.chain(),
        signed_tx: tx.attach_signature(&signature),
        tx_hash: tx.tx_hash(),
    })
}
