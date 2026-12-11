//! Persistencia del backend: challenges y registros.
//!
//! Compatibilidad hacia atrás es un requisito duro: un `store.json` escrito por
//! la versión anterior del motor anti-sybil (sin `purpose`, sin
//! `schema_version`, sin `registrations` completo) debe abrirse sin migración
//! manual. Por eso todos los campos nuevos llevan `#[serde(default)]` y el
//! propósito ausente se interpreta como [`ChallengePurpose::Registration`],
//! que es lo único que existía antes.

use anyhow::{Context, Result};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Esquema actual del fichero. Un fichero sin el campo se considera v0.
pub const SCHEMA_VERSION: u32 = 2;

const SQLITE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS challenges (
    challenge_hex TEXT PRIMARY KEY,
    btq_address   TEXT NOT NULL,
    purpose       TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    used          INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS registrations (
    btq_address  TEXT PRIMARY KEY,
    ip_hash      TEXT NOT NULL,
    tx_count     INTEGER NOT NULL,
    registered_at INTEGER NOT NULL
);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StoreKind {
    Json,
    Sqlite,
}

/// Para qué se emitió un challenge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChallengePurpose {
    /// Atestación de dispositivo / registro anti-sybil (uso histórico).
    #[default]
    Registration,
    /// Autorización de compra de multiplicador.
    Purchase,
}

/// Motivo por el que un challenge no se puede consumir.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChallengeError {
    NotFound,
    Expired,
    AlreadyUsed,
    /// El challenge se emitió para otra dirección BTQ.
    AddressMismatch,
    /// El challenge se emitió para otro propósito (p. ej. registro vs compra).
    PurposeMismatch,
    /// No se pudo persistir el consumo (fail-closed).
    Io,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeRecord {
    pub btq_address: String,
    /// Ausente en ficheros v0 → `Registration`.
    #[serde(default)]
    pub purpose: ChallengePurpose,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(default)]
    pub used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistrationRecord {
    pub btq_address: String,
    pub ip_hash: String,
    pub tx_count: u64,
    pub registered_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreData {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub challenges: BTreeMap<String, ChallengeRecord>,
    #[serde(default)]
    pub registrations: Vec<RegistrationRecord>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            challenges: BTreeMap::new(),
            registrations: Vec::new(),
        }
    }
}

pub struct Store {
    pub path: PathBuf,
    pub data: StoreData,
    kind: StoreKind,
    conn: Option<Connection>,
}

fn purpose_to_str(purpose: ChallengePurpose) -> &'static str {
    match purpose {
        ChallengePurpose::Registration => "registration",
        ChallengePurpose::Purchase => "purchase",
    }
}

fn purpose_from_str(raw: &str) -> ChallengePurpose {
    match raw {
        "purchase" => ChallengePurpose::Purchase,
        _ => ChallengePurpose::Registration,
    }
}

fn load_sqlite(conn: &Connection) -> Result<StoreData> {
    let mut data = StoreData::default();

    let mut stmt = conn
        .prepare("SELECT challenge_hex, btq_address, purpose, created_at, expires_at, used FROM challenges")
        .context("preparando SELECT de challenges")?;
    let rows = stmt
        .query_map([], |row| {
            let challenge_hex: String = row.get(0)?;
            let btq_address: String = row.get(1)?;
            let purpose: String = row.get(2)?;
            let created_at: i64 = row.get(3)?;
            let expires_at: i64 = row.get(4)?;
            let used: i64 = row.get(5)?;
            Ok((
                challenge_hex,
                ChallengeRecord {
                    btq_address,
                    purpose: purpose_from_str(&purpose),
                    created_at,
                    expires_at,
                    used: used != 0,
                },
            ))
        })
        .context("leyendo challenges de sqlite")?;
    for row in rows {
        let (key, record) = row?;
        data.challenges.insert(key, record);
    }

    let mut stmt = conn
        .prepare("SELECT btq_address, ip_hash, tx_count, registered_at FROM registrations")
        .context("preparando SELECT de registrations")?;
    let rows = stmt
        .query_map([], |row| {
            Ok(RegistrationRecord {
                btq_address: row.get(0)?,
                ip_hash: row.get(1)?,
                tx_count: row.get(2)?,
                registered_at: row.get(3)?,
            })
        })
        .context("leyendo registrations de sqlite")?;
    for row in rows {
        data.registrations.push(row?);
    }

    Ok(data)
}

impl Store {
    /// Abre el store. `.db`/`.sqlite` usan SQLite; el resto, JSON.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let is_sqlite = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("db") | Some("sqlite") | Some("sqlite3")
        );

        if is_sqlite {
            let conn = Connection::open(&path)
                .with_context(|| format!("abriendo sqlite {}", path.display()))?;
            conn.execute_batch(SQLITE_SCHEMA)
                .context("creando esquema sqlite")?;
            let data = load_sqlite(&conn)?;
            return Ok(Self {
                path,
                data,
                kind: StoreKind::Sqlite,
                conn: Some(conn),
            });
        }

        let data = match std::fs::read_to_string(&path) {
            Ok(raw) if raw.trim().is_empty() => StoreData::default(),
            Ok(raw) => serde_json::from_str(&raw)
                .with_context(|| format!("parseando store {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => StoreData::default(),
            Err(e) => return Err(e).context("leyendo store"),
        };
        Ok(Self {
            path,
            data,
            kind: StoreKind::Json,
            conn: None,
        })
    }

    /// Guarda de forma atómica (JSON) o en una transacción (SQLite).
    pub fn save(&mut self) -> Result<()> {
        self.data.schema_version = SCHEMA_VERSION;

        if self.kind == StoreKind::Sqlite {
            let conn = self.conn.as_mut().context("store sqlite sin conexión")?;
            let tx = conn.transaction().context("abriendo transacción")?;
            tx.execute("DELETE FROM challenges", [])
                .context("limpiando challenges")?;
            tx.execute("DELETE FROM registrations", [])
                .context("limpiando registrations")?;
            for (challenge_hex, record) in &self.data.challenges {
                tx.execute(
                    "INSERT INTO challenges (challenge_hex, btq_address, purpose, created_at, expires_at, used)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        challenge_hex,
                        record.btq_address,
                        purpose_to_str(record.purpose),
                        record.created_at,
                        record.expires_at,
                        record.used as i64,
                    ],
                )
                .context("insertando challenge")?;
            }
            for record in &self.data.registrations {
                tx.execute(
                    "INSERT INTO registrations (btq_address, ip_hash, tx_count, registered_at)
                     VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        record.btq_address,
                        record.ip_hash,
                        record.tx_count as i64,
                        record.registered_at,
                    ],
                )
                .context("insertando registration")?;
            }
            tx.commit().context("commit de sqlite")?;
            return Ok(());
        }

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).context("creando dir del store")?;
        }
        let raw = serde_json::to_vec_pretty(&self.data)?;

        let tmp = self.path.with_extension("json.tmp");
        {
            let mut f = std::fs::File::create(&tmp).context("creando store temporal")?;
            f.write_all(&raw).context("escribiendo store temporal")?;
            f.sync_all().context("fsync del store temporal")?;
        }
        std::fs::rename(&tmp, &self.path).context("publicando store")?;
        Ok(())
    }

    /// Emite un challenge de 32 bytes aleatorios y lo persiste.
    pub fn create_challenge(
        &mut self,
        btq_address: &str,
        purpose: ChallengePurpose,
        ttl_secs: i64,
        now: i64,
    ) -> Result<String> {
        use rand::RngCore;
        let mut buf = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut buf);
        let challenge_hex = hex::encode(buf);

        self.data.challenges.insert(
            challenge_hex.clone(),
            ChallengeRecord {
                btq_address: btq_address.to_string(),
                purpose,
                created_at: now,
                expires_at: now.saturating_add(ttl_secs),
                used: false,
            },
        );
        self.save()?;
        Ok(challenge_hex)
    }

    /// Consume un challenge (single-use) y devuelve su registro.
    ///
    /// Marca `used` **antes** de devolver el control: si el proceso muere
    /// después, el challenge queda quemado, nunca reutilizable.
    pub fn consume_challenge(
        &mut self,
        challenge_hex: &str,
        expected_btq: &str,
        expected_purpose: ChallengePurpose,
        now: i64,
    ) -> Result<ChallengeRecord, ChallengeError> {
        let rec = self
            .data
            .challenges
            .get(challenge_hex)
            .cloned()
            .ok_or(ChallengeError::NotFound)?;

        if rec.used {
            return Err(ChallengeError::AlreadyUsed);
        }
        if now >= rec.expires_at {
            return Err(ChallengeError::Expired);
        }
        if rec.btq_address != expected_btq {
            return Err(ChallengeError::AddressMismatch);
        }
        if rec.purpose != expected_purpose {
            return Err(ChallengeError::PurposeMismatch);
        }

        if let Some(stored) = self.data.challenges.get_mut(challenge_hex) {
            stored.used = true;
        }
        self.save().map_err(|_| ChallengeError::Io)?;
        Ok(rec)
    }

    /// Registro anti-sybil previo de una dirección, si existe.
    pub fn registration_for(&self, btq_address: &str) -> Option<&RegistrationRecord> {
        self.data
            .registrations
            .iter()
            .find(|r| r.btq_address == btq_address)
    }

    /// Cuántas wallets distintas comparten el mismo compromiso de IP.
    pub fn wallets_for_ip_hash(&self, ip_hash: &str) -> usize {
        self.data
            .registrations
            .iter()
            .filter(|r| r.ip_hash == ip_hash)
            .map(|r| r.btq_address.as_str())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }

    /// Alta idempotente de una wallet ya validada (ML-DSA-87 + on-chain).
    pub fn add_registration(&mut self, record: RegistrationRecord) -> Result<()> {
        if self.registration_for(&record.btq_address).is_none() {
            self.data.registrations.push(record);
            self.save()?;
        }
        Ok(())
    }

    /// Alta o actualización por dirección (nunca duplica).
    pub fn upsert_registration(&mut self, record: RegistrationRecord) -> Result<()> {
        match self
            .data
            .registrations
            .iter_mut()
            .find(|r| r.btq_address == record.btq_address)
        {
            Some(existing) => *existing = record,
            None => self.data.registrations.push(record),
        }
        self.save()
    }
}

/// Ruta por defecto: `~/.config/quantum-points/store.json`.
pub fn default_store_path() -> PathBuf {
    let base = std::env::var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(".config"))
                .unwrap_or_else(|_| PathBuf::from("."))
        });
    base.join("quantum-points").join("store.db")
}
