use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_else(|| "/tmp/qsag_mldsa87.txt".into());
    let text = std::fs::read_to_string(&path).expect("read qsag output");
    let mut kv = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    let pk = hex_decode(&kv["pk_hex"]);
    let sig = hex_decode(&kv["sig_hex"]);
    let msg = hex_decode(&kv["msg_hex"]);
    let ctx = hex_decode(&kv["ctx_hex"]);
    assert_eq!(pk.len(), 2592);
    assert_eq!(sig.len(), 4627);
    let pk_enc = EncodedVerifyingKey::<MlDsa87>::try_from(pk.as_slice()).expect("pk encoding");
    let vk = VerifyingKey::<MlDsa87>::decode(&pk_enc);
    let sig_enc = EncodedSignature::<MlDsa87>::try_from(sig.as_slice()).expect("sig encoding");
    let signature = Signature::<MlDsa87>::decode(&sig_enc).expect("sig decode");
    let ok = vk.verify_with_context(&msg, &ctx, &signature);
    let wrong_ctx = vk.verify_with_context(&msg, b"wrong", &signature);
    let mut forged_msg = msg.clone();
    forged_msg[0] ^= 1;
    let wrong_msg = vk.verify_with_context(&forged_msg, &ctx, &signature);
    let empty_ctx = vk.verify_with_context(&msg, b"", &signature);
    println!(
        "{{\"verifier\":\"RustCrypto ml-dsa 0.1.3 (FIPS 204)\",\"pk_len\":{},\"sig_len\":{},\"msg_len\":{},\"ctx_len\":{},\"verify_with_context\":{},\"wrong_ctx\":{},\"wrong_msg\":{},\"empty_ctx\":{}}}",
        pk.len(), sig.len(), msg.len(), ctx.len(), ok, wrong_ctx, wrong_msg, empty_ctx
    );
    assert!(ok && !wrong_ctx && !wrong_msg && !empty_ctx);
}
