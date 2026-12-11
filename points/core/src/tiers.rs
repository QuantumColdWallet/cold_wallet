//! Tabla de tiers: precio en USDC y TTL propio de cada multiplicador.

use core::fmt;

/// Decimales de USDC en Solana (base units por USDC).
pub const USDC_DECIMALS: u8 = 6;
/// 1 USDC expresado en base units.
pub const ONE_USDC: u64 = 1_000_000;
/// Segundos de un día (el reset del límite diario es UTC, `now / 86_400`).
pub const SECS_PER_DAY: i64 = 86_400;

/// Multiplicadores admitidos, en orden ascendente.
pub const VALID_MULTIPLIERS: [u8; 4] = [3, 5, 10, 20];

/// Un tier concreto: multiplicador, precio y duración.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tier {
    pub multiplier: u8,
    pub price_usdc_units: u64,
    pub ttl_secs: i64,
}

/// Tabla completa de tiers. Los nombres de campo coinciden con los de
/// `Config` en el programa Anchor para que la conversión sea trivial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierTable {
    pub price_x3: u64,
    pub ttl_x3_secs: i64,
    pub price_x5: u64,
    pub ttl_x5_secs: i64,
    pub price_x10: u64,
    pub ttl_x10_secs: i64,
    pub price_x20: u64,
    pub ttl_x20_secs: i64,
}

/// Errores de configuración de la tabla.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TierError {
    /// El TTL debe ser estrictamente positivo.
    TtlNotPositive { multiplier: u8 },
    /// Un multiplicador mayor no puede costar menos que uno menor.
    PriceNotMonotonic { lower: u8, higher: u8 },
}

impl fmt::Display for TierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TierError::TtlNotPositive { multiplier } => {
                write!(f, "TTL no positivo para x{}", multiplier)
            }
            TierError::PriceNotMonotonic { lower, higher } => write!(
                f,
                "precio de x{} menor que el de x{}: la tabla no es monótona",
                higher, lower
            ),
        }
    }
}

impl TierTable {
    /// Tabla por defecto: x3 = 3 USDC / 7d, x5 = 5 USDC / 15d,
    /// x10 = 10 USDC / 30d, x20 = 20 USDC / 30d.
    pub const DEFAULT: TierTable = TierTable {
        price_x3: 3 * ONE_USDC,
        ttl_x3_secs: 7 * SECS_PER_DAY,
        price_x5: 5 * ONE_USDC,
        ttl_x5_secs: 15 * SECS_PER_DAY,
        price_x10: 10 * ONE_USDC,
        ttl_x10_secs: 30 * SECS_PER_DAY,
        price_x20: 20 * ONE_USDC,
        ttl_x20_secs: 30 * SECS_PER_DAY,
    };

    /// Devuelve el tier pedido, o `None` si el multiplicador no existe.
    pub const fn tier(&self, multiplier: u8) -> Option<Tier> {
        let (price_usdc_units, ttl_secs) = match multiplier {
            3 => (self.price_x3, self.ttl_x3_secs),
            5 => (self.price_x5, self.ttl_x5_secs),
            10 => (self.price_x10, self.ttl_x10_secs),
            20 => (self.price_x20, self.ttl_x20_secs),
            _ => return None,
        };
        Some(Tier {
            multiplier,
            price_usdc_units,
            ttl_secs,
        })
    }

    /// `true` si el multiplicador es uno de los cuatro tiers.
    pub const fn is_valid_multiplier(multiplier: u8) -> bool {
        matches!(multiplier, 3 | 5 | 10 | 20)
    }

    /// Valida la tabla completa antes de publicarla on-chain.
    pub const fn validate(&self) -> Result<(), TierError> {
        if self.ttl_x3_secs <= 0 {
            return Err(TierError::TtlNotPositive { multiplier: 3 });
        }
        if self.ttl_x5_secs <= 0 {
            return Err(TierError::TtlNotPositive { multiplier: 5 });
        }
        if self.ttl_x10_secs <= 0 {
            return Err(TierError::TtlNotPositive { multiplier: 10 });
        }
        if self.ttl_x20_secs <= 0 {
            return Err(TierError::TtlNotPositive { multiplier: 20 });
        }
        if self.price_x5 < self.price_x3 {
            return Err(TierError::PriceNotMonotonic {
                lower: 3,
                higher: 5,
            });
        }
        if self.price_x10 < self.price_x5 {
            return Err(TierError::PriceNotMonotonic {
                lower: 5,
                higher: 10,
            });
        }
        if self.price_x20 < self.price_x10 {
            return Err(TierError::PriceNotMonotonic {
                lower: 10,
                higher: 20,
            });
        }
        Ok(())
    }

    /// Los cuatro tiers en orden ascendente.
    pub const fn all(&self) -> [Tier; 4] {
        [
            Tier {
                multiplier: 3,
                price_usdc_units: self.price_x3,
                ttl_secs: self.ttl_x3_secs,
            },
            Tier {
                multiplier: 5,
                price_usdc_units: self.price_x5,
                ttl_secs: self.ttl_x5_secs,
            },
            Tier {
                multiplier: 10,
                price_usdc_units: self.price_x10,
                ttl_secs: self.ttl_x10_secs,
            },
            Tier {
                multiplier: 20,
                price_usdc_units: self.price_x20,
                ttl_secs: self.ttl_x20_secs,
            },
        ]
    }
}
