//! G10 Fase 0: (2,3) dealerless threshold ML-DSA-87 con qsag-cred; emite
//! pk/firma/mensaje/contexto en hex para verificar con un verificador FIPS 204
//! independiente (RustCrypto ml-dsa 0.1.3 o fips204).
use qsag_cred::{
    MlDsaLevel, MpcTransport, MpcTransportError, NonceBurnPersistence, RoundInbox, RoundInfo,
    ThresholdMlDsaDkgConfig, ThresholdMlDsaError, ThresholdSignSession, ml_dsa_verify,
    threshold_mldsa_dkg_party, threshold_sign_mldsa_party,
};
use std::sync::{Arc, Barrier, Mutex};

type Row = Option<(Vec<Vec<u8>>, Vec<u8>)>;
struct Network {
    barrier: Barrier,
    rows: Mutex<Vec<Row>>,
}
struct Endpoint {
    me: usize,
    network: Arc<Network>,
}
impl MpcTransport for Endpoint {
    fn exchange(
        &mut self,
        _: RoundInfo,
        private: Vec<Vec<u8>>,
        broadcast: Vec<u8>,
    ) -> Result<RoundInbox, MpcTransportError> {
        self.network.rows.lock().unwrap()[self.me] = Some((private, broadcast));
        self.network.barrier.wait();
        let inbox = {
            let rows = self.network.rows.lock().unwrap();
            RoundInbox {
                private: rows
                    .iter()
                    .map(|row| row.as_ref().unwrap().0[self.me].clone())
                    .collect(),
                broadcast: rows
                    .iter()
                    .map(|row| row.as_ref().unwrap().1.clone())
                    .collect(),
            }
        };
        self.network.barrier.wait();
        Ok(inbox)
    }
}

fn run<S: Send, R: Send>(
    states: Vec<S>,
    f: impl Fn(usize, S, &mut Endpoint) -> R + Sync,
) -> Vec<R> {
    let parties = states.len();
    let network = Arc::new(Network {
        barrier: Barrier::new(parties),
        rows: Mutex::new(vec![None; parties]),
    });
    std::thread::scope(|scope| {
        let handles: Vec<_> = states
            .into_iter()
            .enumerate()
            .map(|(me, state)| {
                let mut endpoint = Endpoint {
                    me,
                    network: network.clone(),
                };
                let f = &f;
                scope.spawn(move || f(me, state, &mut endpoint))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    })
}

struct Burn(Vec<u64>);
impl NonceBurnPersistence for Burn {
    fn reserve(&mut self, _: u16, epoch: u64, _: &[u8; 32], _: u32) -> bool {
        let fresh = !self.0.contains(&epoch);
        self.0.push(epoch);
        fresh
    }
    fn next_epoch(&self, _: &[u8; 32], _: u16) -> Result<u64, ThresholdMlDsaError> {
        Ok(self.0.iter().max().map_or(0, |epoch| epoch + 1))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "/tmp/qsag_mldsa87.txt".to_string());
    let config = ThresholdMlDsaDkgConfig {
        level: MlDsaLevel::MlDsa87,
        threshold: 2,
        party_ids: vec![7, 8, 9],
        session_id: [0x87; 32],
    };
    let t0 = std::time::Instant::now();
    let mut shares: Vec<_> = run(vec![7u16, 8, 9], |me, id, net| {
        threshold_mldsa_dkg_party(&config, id, &[me as u8 + 1; 32], net)
    })
    .into_iter()
    .map(|share| share.expect("DKG ML-DSA-87"))
    .collect();
    let kg_ms = t0.elapsed().as_secs_f64() * 1e3;
    let pk = shares[0].verification_pack().pk_bytes.clone();
    assert!(shares.iter().all(|s| s.verification_pack().pk_bytes == pk));

    let msg = b"G10 Fase 0: threshold ML-DSA-87 con verificador FIPS 204 sin modificar";
    let ctx = b"G10-QSAG-87";
    let request = ThresholdSignSession {
        session_id: [0x88; 32],
        quorum: vec![7, 8, 9],
    };
    let mut burns: Vec<Burn> = (0..3).map(|_| Burn(Vec::new())).collect();
    let states: Vec<_> = shares.iter_mut().zip(burns.iter_mut()).collect();
    let t1 = std::time::Instant::now();
    let outputs = run(states, |me, (share, burn), net| {
        threshold_sign_mldsa_party(
            share,
            &request,
            msg,
            ctx,
            &[0x89 + me as u8; 32],
            burn,
            net,
        )
    });
    let sign_ms = t1.elapsed().as_secs_f64() * 1e3;
    let outputs: Vec<_> = outputs
        .into_iter()
        .map(|o| o.expect("firma threshold ML-DSA-87"))
        .collect();
    let sig = outputs[0].signature.clone();
    assert!(outputs.iter().all(|o| o.signature == sig));
    let internal = ml_dsa_verify(MlDsaLevel::MlDsa87, &pk, msg, ctx, &sig);
    assert!(internal);
    let text = format!(
        "level=ML-DSA-87\nlevel={:?}\nthreshold=2\nparties=3\npk_len={}\nsig_len={}\nkg_ms={kg_ms:.3}\nsign_ms={sign_ms:.3}\nmsg_hex={}\nctx_hex={}\npk_hex={}\nsig_hex={}\n",
        config.level,
        pk.len(),
        sig.len(),
        hex(msg),
        hex(ctx),
        hex(&pk),
        hex(&sig)
    );
    std::fs::write(&out, &text).expect("write output");
    println!("level={:?} pk_len={} sig_len={} kg_ms={kg_ms:.3} sign_ms={sign_ms:.3} internal_verify={internal} out={out}", config.level, pk.len(), sig.len());
}
