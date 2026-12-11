//! CLI del backend: emite challenges, autoriza compras y previsualiza puntos.
//!
//! ```text
//! points-backend tiers
//! points-backend challenge  --btq-address tbtq1z... --purpose purchase
//! points-backend authorize  --intent intent.json --backend-secret-hex <64 hex>
//! points-backend points     --base-points 100 --multiplier 10 --expires-at <unix>
//! ```

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use points_backend::authorize::{
    authorize_purchase, PurchaseAuthorization, SybilContext, TxCountSource,
};
use points_backend::onchain::{self, DEFAULT_PROGRAM_ID, DEFAULT_RPC_URL};
use points_backend::purchase_authorizer::{self, PurchaseIntent};
use points_backend::server::{self, ServerConfig};
use points_backend::store::{default_store_path, ChallengePurpose, Store};
use points_backend::sybil::{SybilRules, VpnDetector};
use points_backend::verifier::{ExplorerVerifier, DEFAULT_EXPLORER_URL};
use points_core::points;
use points_core::tiers::TierTable;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "points-backend",
    version,
    about = "Backend off-chain del programa de puntos (x3/x5/x10/x20)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum PurposeArg {
    Registration,
    Purchase,
}

impl From<PurposeArg> for ChallengePurpose {
    fn from(value: PurposeArg) -> Self {
        match value {
            PurposeArg::Registration => ChallengePurpose::Registration,
            PurposeArg::Purchase => ChallengePurpose::Purchase,
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Imprime la tabla de tiers activa.
    Tiers,
    /// Lee la cuenta `Config` on-chain: admin, backend_signer, mint,
    /// tesorería y tiers realmente desplegados.
    ConfigStatus {
        #[arg(long, default_value = DEFAULT_RPC_URL)]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Lee el `PointCounter` on-chain de una dirección BTQ.
    CounterStatus {
        #[arg(long)]
        btq_address: String,
        #[arg(long, default_value = DEFAULT_RPC_URL)]
        rpc: String,
        #[arg(long, default_value = DEFAULT_PROGRAM_ID)]
        program_id: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Emite un challenge de 32 bytes para una dirección BTQ.
    Challenge {
        #[arg(long)]
        btq_address: String,
        #[arg(long, value_enum, default_value_t = PurposeArg::Purchase)]
        purpose: PurposeArg,
        #[arg(long, default_value_t = 600)]
        ttl_secs: i64,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Verifica la intención ML-DSA-87, aplica anti-sybil y emite la
    /// autorización Ed25519 solo si todo pasa.
    Authorize {
        /// JSON de `PurchaseIntent`.
        #[arg(long)]
        intent: PathBuf,
        /// Seed Ed25519 del backend (32 B en hex). En producción: KMS/HSM.
        #[arg(long)]
        backend_secret_hex: String,
        /// IP de la petición. Solo se acepta con `--allow-cli-ip` (tests);
        /// en producción la IP viene del request HTTP (`serve`).
        #[arg(long)]
        ip: Option<String>,
        /// Transacciones on-chain. Solo testing: exige `--allow-cli-tx-count`.
        /// En producción se consulta el indexador BTQ.
        #[arg(long)]
        tx_count: Option<u64>,
        /// Permite `--ip` desde la CLI (solo pruebas locales).
        #[arg(long, default_value_t = false)]
        allow_cli_ip: bool,
        /// Permite `--tx-count` desde la CLI (solo pruebas locales).
        #[arg(long, default_value_t = false)]
        allow_cli_tx_count: bool,
        /// URL del indexador BTQ (por defecto `BTQ_EXPLORER_URL` o el público).
        #[arg(long)]
        explorer_url: Option<String>,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Salt del servidor (por defecto el de `SybilRules::default`).
        #[arg(long)]
        salt: Option<String>,
        /// No rechazar IPs de datacenter/VPN (solo para entornos locales).
        #[arg(long, default_value_t = false)]
        allow_vpn: bool,
    },
    /// Servidor HTTP: la IP del anti-sybil sale del request, no de un flag.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Fichero con la seed Ed25519 en hex (alternativa: env
        /// POINTS_BACKEND_SECRET_HEX).
        #[arg(long)]
        backend_secret_file: Option<PathBuf>,
        /// URL del indexador BTQ (por defecto `BTQ_EXPLORER_URL` o el público).
        #[arg(long)]
        explorer_url: Option<String>,
        /// Confiar en X-Forwarded-For / X-Real-IP (solo detrás de tu proxy).
        #[arg(long, default_value_t = false)]
        trust_proxy: bool,
        #[arg(long)]
        salt: Option<String>,
        #[arg(long, default_value_t = false)]
        allow_vpn: bool,
        #[arg(long, default_value_t = 600)]
        ttl_secs: i64,
    },
    /// Puntos efectivos (vista), sin tocar estado.
    Points {
        #[arg(long)]
        base_points: u64,
        #[arg(long)]
        multiplier: u8,
        #[arg(long)]
        expires_at: i64,
        /// Timestamp a evaluar (por defecto: ahora).
        #[arg(long)]
        now: Option<i64>,
    },
    /// Evalúa las reglas anti-sybil para un registro (1 wallet/IP, 10 tx, VPN).
    SybilCheck {
        #[arg(long)]
        btq_address: String,
        #[arg(long)]
        ip: String,
        #[arg(long)]
        tx_count: u64,
        /// La firma ML-DSA-87 de la cold wallet ya fue verificada por el llamante.
        #[arg(long, default_value_t = false)]
        device_verified: bool,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Salt del servidor (por defecto el de `SybilRules::default`).
        #[arg(long)]
        salt: Option<String>,
        /// No rechazar IPs de datacenter/VPN (solo para entornos locales).
        #[arg(long, default_value_t = false)]
        allow_vpn: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Tiers => {
            let table = TierTable::DEFAULT;
            let tiers: Vec<_> = table
                .all()
                .iter()
                .map(|t| {
                    serde_json::json!({
                        "multiplier": t.multiplier,
                        "price_usdc_units": t.price_usdc_units,
                        "price_usdc": purchase_authorizer::price_usdc_display(t.price_usdc_units),
                        "ttl_secs": t.ttl_secs,
                        "ttl_days": t.ttl_secs / points_core::tiers::SECS_PER_DAY,
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&tiers)?);
        }

        Cmd::ConfigStatus {
            rpc,
            program_id,
            json,
        } => {
            let view = onchain::fetch_config(&rpc, &program_id)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else {
                println!("Config on-chain: {}", view.address);
                println!("  programa           {program_id}");
                println!("  admin              {}", view.admin);
                println!("  backend_signer     {}", view.backend_signer_hex);
                println!("  usdc_mint          {}", view.usdc_mint);
                println!("  treasury_usdc_ata  {}", view.treasury_usdc_ata);
                for (label, price, ttl) in [
                    ("x3 ", view.price_x3, view.ttl_x3_secs),
                    ("x5 ", view.price_x5, view.ttl_x5_secs),
                    ("x10", view.price_x10, view.ttl_x10_secs),
                    ("x20", view.price_x20, view.ttl_x20_secs),
                ] {
                    println!(
                        "  {label}                {} / {} d",
                        onchain::format_usdc(price),
                        ttl / points_core::tiers::SECS_PER_DAY
                    );
                }
                println!("  bump               {}", view.bump);
            }
        }

        Cmd::CounterStatus {
            btq_address,
            rpc,
            program_id,
            json,
        } => {
            let view = onchain::fetch_counter(&rpc, &program_id, &btq_address)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&view)?);
            } else {
                let day = view
                    .last_reset_day
                    .checked_mul(points_core::tiers::SECS_PER_DAY)
                    .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
                    .map(|d| d.format("%Y-%m-%d").to_string())
                    .unwrap_or_else(|| "?".to_string());
                println!("PointCounter on-chain: {}", view.address);
                println!("  programa           {program_id}");
                println!("  authority          {}", view.authority);
                println!("  btq_address        {}", view.btq_address);
                println!("  points             {}", view.points);
                println!("  tx_count           {}", view.tx_count);
                println!("  last_reset_day     {day} (día {})", view.last_reset_day);
                println!("  daily_tx_count     {}", view.daily_tx_count);
                println!("  last_ip_commitment {}", view.last_ip_commitment_hex);
                println!("  bump               {}", view.bump);
            }
        }

        Cmd::Challenge {
            btq_address,
            purpose,
            ttl_secs,
            store,
        } => {
            let path = store.unwrap_or_else(default_store_path);
            let mut s = Store::open(&path)?;
            let now = chrono::Utc::now().timestamp();
            let purpose: ChallengePurpose = purpose.into();
            let challenge_hex = s.create_challenge(&btq_address, purpose, ttl_secs, now)?;
            println!(
                "{}",
                serde_json::json!({
                    "challenge_hex": challenge_hex,
                    "btq_address": btq_address,
                    "purpose": purpose,
                    "expires_at_unix": now + ttl_secs,
                    "store": path.display().to_string(),
                })
            );
        }

        Cmd::Authorize {
            intent,
            backend_secret_hex,
            ip,
            tx_count,
            allow_cli_ip,
            allow_cli_tx_count,
            explorer_url,
            store,
            salt,
            allow_vpn,
        } => {
            let path = store.unwrap_or_else(default_store_path);
            let mut s = Store::open(&path)?;

            let raw = std::fs::read_to_string(&intent)
                .with_context(|| format!("leyendo {}", intent.display()))?;
            let intent: PurchaseIntent = serde_json::from_str(&raw).context("parseando intent")?;

            // Validar argumentos ANTES de consumir el challenge: un flag mal
            // puesto no debe quemar un challenge válido.
            let ip = match (ip, allow_cli_ip) {
                (Some(ip), true) => ip,
                (Some(_), false) => bail!(
                    "--ip solo se acepta con --allow-cli-ip (tests); en producción usa `serve` para tomar la IP del request"
                ),
                (None, _) => bail!("falta la IP: usa `serve` o --ip con --allow-cli-ip en tests"),
            };

            let explorer = match tx_count {
                Some(_) => None,
                None => {
                    let url = explorer_url
                        .or_else(|| std::env::var("BTQ_EXPLORER_URL").ok())
                        .unwrap_or_else(|| DEFAULT_EXPLORER_URL.to_string());
                    Some(ExplorerVerifier::new(url).map_err(|e| anyhow!("indexador BTQ: {}", e))?)
                }
            };
            let tx_source = match (tx_count, explorer.as_ref()) {
                (Some(n), _) if allow_cli_tx_count => TxCountSource::Provided(n),
                (Some(_), _) => bail!(
                    "--tx-count solo con --allow-cli-tx-count (tests); en producción se consulta el indexador"
                ),
                (None, Some(v)) => TxCountSource::Verified(v),
                (None, None) => unreachable!("explorer se construye cuando no hay override"),
            };

            let now = chrono::Utc::now().timestamp();
            s.consume_challenge(
                &intent.challenge_hex,
                &intent.btq_address,
                ChallengePurpose::Purchase,
                now,
            )
            .map_err(|e| anyhow!("challenge rechazado: {:?}", e))?;

            let secret: [u8; 32] = hex::decode(&backend_secret_hex)
                .context("backend_secret_hex no es hex")?
                .try_into()
                .map_err(|_| anyhow!("backend_secret_hex debe ser 32 bytes"))?;
            let backend_key = ed25519_dalek::SigningKey::from_bytes(&secret);

            let mut rules = SybilRules::default();
            if let Some(salt) = salt {
                rules.server_salt = salt;
            }
            if allow_vpn {
                rules.reject_vpn = false;
            }
            let vpn = VpnDetector::default();
            let ctx = SybilContext { ip, now };

            match authorize_purchase(
                &intent,
                &TierTable::DEFAULT,
                &backend_key,
                &mut s,
                &rules,
                &vpn,
                &ctx,
                tx_source,
            )
            .map_err(|e| anyhow!("authorize: {}", e))?
            {
                PurchaseAuthorization::Approved(auth) => {
                    println!("{}", serde_json::to_string_pretty(&auth)?);
                }
                PurchaseAuthorization::Rejected { code, reason } => {
                    bail!("anti-sybil: rechazado {:?}: {}", code, reason);
                }
            }
        }

        Cmd::Serve {
            listen,
            store,
            backend_secret_file,
            explorer_url,
            trust_proxy,
            salt,
            allow_vpn,
            ttl_secs,
        } => {
            let secret_hex = match std::env::var("POINTS_BACKEND_SECRET_HEX") {
                Ok(v) => v,
                Err(_) => {
                    let path = backend_secret_file.ok_or_else(|| {
                        anyhow!("falta POINTS_BACKEND_SECRET_HEX o --backend-secret-file")
                    })?;
                    std::fs::read_to_string(&path)
                        .with_context(|| format!("leyendo {}", path.display()))?
                        .trim()
                        .to_string()
                }
            };
            let secret: [u8; 32] = hex::decode(secret_hex.trim())
                .context("la seed del backend no es hex")?
                .try_into()
                .map_err(|_| anyhow!("la seed del backend debe ser 32 bytes"))?;

            let mut rules = SybilRules::default();
            if let Some(salt) = salt {
                rules.server_salt = salt;
            }
            if allow_vpn {
                rules.reject_vpn = false;
            }

            let listen: SocketAddr = listen
                .parse()
                .with_context(|| format!("--listen inválido: {}", listen))?;
            let explorer_url = explorer_url
                .or_else(|| std::env::var("BTQ_EXPLORER_URL").ok())
                .unwrap_or_else(|| DEFAULT_EXPLORER_URL.to_string());

            let cfg = ServerConfig {
                listen,
                store_path: store.unwrap_or_else(default_store_path),
                backend_key: ed25519_dalek::SigningKey::from_bytes(&secret),
                rules,
                explorer_url,
                trust_proxy,
                challenge_ttl_secs: ttl_secs,
            };

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("creando runtime de tokio")?;
            runtime.block_on(server::run(cfg))?;
        }

        Cmd::Points {
            base_points,
            multiplier,
            expires_at,
            now,
        } => {
            let now = now.unwrap_or_else(|| chrono::Utc::now().timestamp());
            println!(
                "{}",
                serde_json::json!({
                    "base_points": base_points,
                    "multiplier": points::effective_multiplier(multiplier, expires_at, now),
                    "effective_points": points::effective_points(base_points, multiplier, expires_at, now),
                    "expired": multiplier > 0 && now >= expires_at,
                    "now_unix": now,
                })
            );
        }

        Cmd::SybilCheck {
            btq_address,
            ip,
            tx_count,
            device_verified,
            store,
            salt,
            allow_vpn,
        } => {
            let path = store.unwrap_or_else(default_store_path);
            let mut s = Store::open(&path)?;
            let mut rules = points_backend::sybil::SybilRules::default();
            if let Some(salt) = salt {
                rules.server_salt = salt;
            }
            if allow_vpn {
                rules.reject_vpn = false;
            }
            let req = points_backend::sybil::RegistrationRequest {
                btq_address,
                ip,
                tx_count,
                device_verified,
            };
            let decision = points_backend::sybil::evaluate(
                &mut s,
                &rules,
                &points_backend::sybil::VpnDetector::default(),
                &req,
                chrono::Utc::now().timestamp(),
            );
            println!("{}", serde_json::to_string_pretty(&decision)?);
            if matches!(decision, points_backend::sybil::Decision::Rejected { .. }) {
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
