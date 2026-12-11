//! Acumulación de puntos por transacción, límite diario y valor efectivo.

use crate::tiers::SECS_PER_DAY;

/// Máximo de transacciones que pueden acreditar puntos por dirección BTQ y día UTC.
pub const DAILY_LIMIT: u8 = 10;

/// Error al acreditar una transacción.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditError {
    /// Ya se acreditaron [`DAILY_LIMIT`] transacciones hoy (UTC).
    DailyLimitReached,
    /// Desbordamiento de `u64` al sumar puntos o incrementar contadores.
    Overflow,
}

/// Vista plana de `PointCounter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CounterView {
    pub points: u64,
    pub tx_count: u64,
    pub last_reset_day: i64,
    pub daily_tx_count: u8,
}

impl CounterView {
    pub const EMPTY: CounterView = CounterView {
        points: 0,
        tx_count: 0,
        last_reset_day: 0,
        daily_tx_count: 0,
    };
}

/// Día UTC (índice desde epoch). `div_euclid` mantiene el comportamiento
/// correcto para timestamps negativos, a diferencia de `/`.
pub fn day_index(now: i64) -> i64 {
    now.div_euclid(SECS_PER_DAY)
}

/// Resetea el contador diario si cambió el día UTC.
pub fn ensure_today(counter: &mut CounterView, now: i64) {
    let today = day_index(now);
    if counter.last_reset_day != today {
        counter.last_reset_day = today;
        counter.daily_tx_count = 0;
    }
}

/// Acredita una transacción: +1 al contador diario, +1 al total y +`points`
/// a los puntos base. Debe llamarse una vez por transacción observada on-chain.
pub fn credit(counter: &mut CounterView, points: u64, now: i64) -> Result<(), CreditError> {
    ensure_today(counter, now);

    if counter.daily_tx_count >= DAILY_LIMIT {
        return Err(CreditError::DailyLimitReached);
    }

    counter.daily_tx_count = counter
        .daily_tx_count
        .checked_add(1)
        .ok_or(CreditError::Overflow)?;
    counter.points = counter
        .points
        .checked_add(points)
        .ok_or(CreditError::Overflow)?;
    counter.tx_count = counter
        .tx_count
        .checked_add(1)
        .ok_or(CreditError::Overflow)?;
    Ok(())
}

/// Multiplicador realmente aplicable en `now` (1 si no hay registro o expiró).
pub fn effective_multiplier(multiplier: u8, expires_at: i64, now: i64) -> u8 {
    if multiplier > 0 && now < expires_at {
        multiplier
    } else {
        1
    }
}

/// Puntos efectivos: `base × multiplicador` si sigue vigente, si no `base`.
pub fn effective_points(base_points: u64, multiplier: u8, expires_at: i64, now: i64) -> u64 {
    base_points.saturating_mul(effective_multiplier(multiplier, expires_at, now) as u64)
}
