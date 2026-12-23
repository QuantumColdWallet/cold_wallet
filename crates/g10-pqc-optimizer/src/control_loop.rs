//! Bucle de control de G10 a 0,1 Hz con relajación a φ⁻¹, doble buffer y
//! despertar anticipado.
//!
//! - Relajación: w ← (1-α)·w + α·objetivo, con α ≤ φ⁻¹ ≈ 0,618 como cota de
//!   estabilidad de ingeniería (no un teorema). El falsador de Fase 1 es
//!   numérico: si la trayectoria diverge con α = φ⁻¹, se reduce α.
//! - Doble buffer: el escritor calcula el nuevo `SpectralState` fuera del lock
//!   y lo activa con un swap atómico bajo `RwLock`; los lectores toman una
//!   instantánea coherente y un contador de generación indica la activación.
//! - Despertar anticipado: si λ2 cae por debajo del suelo o la cola supera el
//!   nivel de agua, el bucle se dispara antes del periodo de 10 s (y reinicia
//!   el temporizador).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use crate::laplacian::SpectralState;
use crate::topology::N_EDGES;

/// φ⁻¹ = (√5 - 1)/2.
pub const PHI_INV: f64 = 0.618_033_988_749_894_8;
/// Frecuencia nominal del plano de control.
pub const CONTROL_HZ: f64 = 0.1;
/// Periodo nominal (10 s).
pub const DEFAULT_PERIOD: Duration = Duration::from_secs(10);
/// Límites de los pesos para mantener el Laplaciano definido positivo.
pub const W_MIN: f64 = 0.05;
pub const W_MAX: f64 = 20.0;
/// Suelo de λ2 por debajo del cual se considera a G10 fragmentado.
pub const LAMBDA2_FLOOR: f64 = 0.1;
/// Nivel de agua de la cola de agregación (nº de tx pendientes).
pub const QUEUE_WATERMARK: usize = 128;

/// Error de configuración del bucle de control.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    AlphaOutOfRange,
    ZeroPeriod,
    NonPositiveGapFloor,
}

/// Configuración del bucle de control.
#[derive(Debug, Clone, Copy)]
pub struct ControlConfig {
    pub alpha: f64,
    pub period: Duration,
    pub lambda2_floor: f64,
    pub queue_watermark: usize,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            alpha: PHI_INV,
            period: DEFAULT_PERIOD,
            lambda2_floor: LAMBDA2_FLOOR,
            queue_watermark: QUEUE_WATERMARK,
        }
    }
}

impl ControlConfig {
    /// Valida la configuración. La cota estable de la relajación escalar es
    /// 0 < α < 2; el plan recomienda α ≤ φ⁻¹.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !self.alpha.is_finite() || self.alpha <= 0.0 || self.alpha >= 2.0 {
            return Err(ConfigError::AlphaOutOfRange);
        }
        if self.period.is_zero() {
            return Err(ConfigError::ZeroPeriod);
        }
        if !self.lambda2_floor.is_finite() || self.lambda2_floor <= 0.0 {
            return Err(ConfigError::NonPositiveGapFloor);
        }
        Ok(())
    }

    /// Indica si α respeta la cota de ingeniería α ≤ φ⁻¹.
    pub fn respects_phi_bound(&self) -> bool {
        self.alpha <= PHI_INV + 1e-12
    }
}

/// Señal de demanda por arista + estado observado de la cola y de λ2.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DemandSignal {
    pub edge_demand: [f64; N_EDGES],
    pub queue_depth: usize,
    pub lambda2: f64,
}

impl DemandSignal {
    /// Señal neutra: demanda uniforme, cola vacía, λ2 nominal.
    pub fn uniform() -> Self {
        Self {
            edge_demand: [1.0_f64; N_EDGES],
            queue_depth: 0,
            lambda2: 1.0,
        }
    }
}

/// Motivo por el que el bucle despertó.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeReason {
    Periodic,
    SpectralGap,
    QueueWatermark,
}

/// Doble buffer: estado espectral activo + generación atómica.
#[derive(Debug)]
pub struct SharedState {
    inner: RwLock<SpectralState>,
    generation: AtomicU64,
}

impl SharedState {
    /// Crea el buffer compartido con estado inicial y generación 0.
    pub fn new(initial: SpectralState) -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(initial),
            generation: AtomicU64::new(0),
        })
    }

    /// Activa un estado ya calculado (swap bajo lock breve) y devuelve la
    /// nueva generación.
    pub fn publish(&self, state: SpectralState) -> u64 {
        {
            let mut guard = self.inner.write().expect("rwlock envenenado");
            *guard = state;
        }
        self.generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Instantánea coherente del estado activo.
    pub fn snapshot(&self) -> SpectralState {
        self.inner.read().expect("rwlock envenenado").clone()
    }

    /// Generación activa (0 = estado inicial).
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
}

/// Estado del bucle de control.
#[derive(Debug, Clone)]
pub struct ControlLoop {
    config: ControlConfig,
    weights: [f64; N_EDGES],
    target: [f64; N_EDGES],
    state: SpectralState,
    next_deadline: Option<Instant>,
    iterations: u64,
    last_wake: Option<WakeReason>,
}

impl ControlLoop {
    /// Crea el bucle con pesos uniformes a 1.
    pub fn new(config: ControlConfig) -> Result<Self, ConfigError> {
        config.validate()?;
        let weights = [1.0_f64; N_EDGES];
        let state = SpectralState::analyze(&weights);
        Ok(Self {
            config,
            weights,
            target: [1.0_f64; N_EDGES],
            state,
            next_deadline: None,
            iterations: 0,
            last_wake: None,
        })
    }

    pub fn config(&self) -> &ControlConfig {
        &self.config
    }

    pub fn weights(&self) -> &[f64; N_EDGES] {
        &self.weights
    }

    pub fn target(&self) -> &[f64; N_EDGES] {
        &self.target
    }

    pub fn state(&self) -> &SpectralState {
        &self.state
    }

    pub fn iterations(&self) -> u64 {
        self.iterations
    }

    pub fn last_wake(&self) -> Option<WakeReason> {
        self.last_wake
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.next_deadline
    }

    /// Normaliza la demanda (media 1) y la acota a [W_MIN, W_MAX].
    pub fn set_target(&mut self, demand: &[f64; N_EDGES]) {
        let clean: Vec<f64> = demand
            .iter()
            .map(|&d| if d.is_finite() && d > 0.0 { d } else { 0.0 })
            .collect();
        let mean = clean.iter().sum::<f64>() / N_EDGES as f64;
        let mean = if mean > f64::EPSILON { mean } else { 1.0 };
        for (slot, &value) in self.target.iter_mut().zip(clean.iter()) {
            *slot = (value / mean).clamp(W_MIN, W_MAX);
        }
    }

    /// Un paso de relajación w ← (1-α)·w + α·target, acotado.
    pub fn relax(&mut self) {
        let alpha = self.config.alpha;
        for (w, &t) in self.weights.iter_mut().zip(self.target.iter()) {
            *w = ((1.0 - alpha) * *w + alpha * t).clamp(W_MIN, W_MAX);
        }
    }

    /// Un paso completo: relaja pesos, recalcula el estado espectral y
    /// devuelve la instantánea.
    pub fn step(&mut self) -> SpectralState {
        self.relax();
        self.state = SpectralState::analyze(&self.weights);
        self.iterations += 1;
        self.state.clone()
    }

    /// Evalúa si el bucle debe despertar en `now` con la señal dada y, si
    /// procede, aplica un paso completo. Orden de prioridad: caída de λ2,
    /// nivel de agua de la cola, periodo nominal.
    pub fn poll(&mut self, now: Instant, signal: &DemandSignal) -> Option<WakeReason> {
        let reason = if signal.lambda2 < self.config.lambda2_floor {
            Some(WakeReason::SpectralGap)
        } else if signal.queue_depth > self.config.queue_watermark {
            Some(WakeReason::QueueWatermark)
        } else if self.next_deadline.is_none_or(|deadline| now >= deadline) {
            Some(WakeReason::Periodic)
        } else {
            None
        }?;

        self.set_target(&signal.edge_demand);
        let _ = self.step();
        self.next_deadline = Some(now + self.config.period);
        self.last_wake = Some(reason);
        Some(reason)
    }
}

/// Resumen del conductor asíncrono.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ControlSummary {
    pub periodic: u64,
    pub spectral_gap: u64,
    pub queue_watermark: u64,
    pub iterations: u64,
}

impl ControlSummary {
    fn record(&mut self, reason: WakeReason) {
        match reason {
            WakeReason::Periodic => self.periodic += 1,
            WakeReason::SpectralGap => self.spectral_gap += 1,
            WakeReason::QueueWatermark => self.queue_watermark += 1,
        }
        self.iterations += 1;
    }
}

impl ControlLoop {
    /// Conductor asíncrono a 0,1 Hz: `tokio::time::interval(10 s)` con
    /// despertar anticipado por señal. Publica el estado inicial y cada paso
    /// en `shared`. Termina cuando `max_iterations` pasos se han publicado o
    /// el canal de señales se cierra.
    pub async fn drive(
        mut self,
        shared: Arc<SharedState>,
        mut signals: mpsc::Receiver<DemandSignal>,
        max_iterations: u64,
    ) -> ControlSummary {
        use tokio::time::{interval, MissedTickBehavior};

        let mut ticker = interval(self.config.period);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);
        ticker.tick().await; // el primer tick de interval es inmediato

        // Reloj virtual del driver: sigue el tiempo de tokio (pausable en
        // tests) y lo expresa como Instant estándar para `poll`.
        let start_real = Instant::now();
        let start_virtual = tokio::time::Instant::now();
        let virtual_now = || start_real + start_virtual.elapsed();

        shared.publish(self.state.clone());
        let mut last_signal = DemandSignal::uniform();
        let mut summary = ControlSummary::default();

        while summary.iterations < max_iterations {
            tokio::select! {
                _ = ticker.tick() => {
                    let now = virtual_now();
                    // La señal almacenada ya se atendió: el tick periódico no
                    // debe reevaluar sus alarmas, solo el plazo.
                    let periodic_signal = DemandSignal {
                        edge_demand: last_signal.edge_demand,
                        queue_depth: 0,
                        lambda2: f64::INFINITY,
                    };
                    if let Some(reason) = self.poll(now, &periodic_signal) {
                        shared.publish(self.state.clone());
                        summary.record(reason);
                    }
                }
                maybe = signals.recv() => {
                    let Some(signal) = maybe else { break };
                    last_signal = signal;
                    let now = virtual_now();
                    let early = self.poll(now, &signal);
                    if let Some(reason) = early {
                        shared.publish(self.state.clone());
                        summary.record(reason);
                        ticker.reset();
                    }
                }
            }
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phi_inv_matches_golden_ratio() {
        let computed = (5.0_f64.sqrt() - 1.0) / 2.0;
        assert!((PHI_INV - computed).abs() < 1e-15);
        assert!((CONTROL_HZ * 10.0 - 1.0).abs() < 1e-12);
    }

    #[test]
    fn config_validation() {
        let ok = ControlConfig::default();
        assert!(ok.validate().is_ok());
        assert!(ok.respects_phi_bound());
        assert_eq!(
            ControlConfig { alpha: 0.0, ..ok }.validate(),
            Err(ConfigError::AlphaOutOfRange)
        );
        assert_eq!(
            ControlConfig { alpha: 2.0, ..ok }.validate(),
            Err(ConfigError::AlphaOutOfRange)
        );
        assert_eq!(
            ControlConfig {
                period: Duration::ZERO,
                ..ok
            }
            .validate(),
            Err(ConfigError::ZeroPeriod)
        );
        assert_eq!(
            ControlConfig {
                lambda2_floor: 0.0,
                ..ok
            }
            .validate(),
            Err(ConfigError::NonPositiveGapFloor)
        );
        assert!(!ControlConfig { alpha: 1.5, ..ok }.respects_phi_bound());
    }

    #[test]
    fn relaxation_converges_to_target_with_phi_inv() {
        let mut ctrl = ControlLoop::new(ControlConfig::default()).expect("config válida");
        let mut demand = [1.0_f64; N_EDGES];
        demand[0] = 4.0;
        demand[5] = 0.25;
        demand[23] = 2.0;
        ctrl.set_target(&demand);
        let target = *ctrl.target();
        let start = *ctrl.weights();
        // 80 pasos: el error se contrae por (1-α)^k = 0.382^k.
        for _ in 0..80 {
            let _ = ctrl.step();
        }
        let max_err = ctrl
            .weights()
            .iter()
            .zip(target.iter())
            .map(|(w, t)| (w - t).abs())
            .fold(0.0_f64, f64::max);
        assert!(max_err < 1e-12, "error residual {}", max_err);
        assert!(ctrl.weights()[0] > start[0]);
        assert_eq!(ctrl.iterations(), 80);
        let _ = ctrl.state();
    }

    #[test]
    fn first_step_contraction_matches_alpha() {
        let mut ctrl = ControlLoop::new(ControlConfig::default()).expect("config válida");
        ctrl.set_target(&[2.0_f64; N_EDGES]);
        let before = ctrl.weights()[0];
        let target = ctrl.target()[0];
        let _ = ctrl.step();
        let after = ctrl.weights()[0];
        let expected = before + PHI_INV * (target - before);
        assert!(
            (after - expected).abs() < 1e-12,
            "after={} expected={}",
            after,
            expected
        );
    }

    /// Fase 1 del plan: validación numérica del atractor con α = φ⁻¹ frente a
    /// un α por encima del límite estable (α = 2,5). El falsador dice: si la
    /// trayectoria diverge con α = φ⁻¹, se reduce α.
    #[test]
    fn phi_inv_trajectory_is_stable_and_overshoot_diverges() {
        let stable_cfg = ControlConfig::default();
        let mut stable = ControlLoop::new(stable_cfg).expect("config válida");
        // Demanda alternante agresiva por arista.
        let mut demand = [1.0_f64; N_EDGES];
        for (i, d) in demand.iter_mut().enumerate() {
            *d = if i % 2 == 0 { 8.0 } else { 0.125 };
        }
        stable.set_target(&demand);
        let target = *stable.target();
        let err = |weights: &[f64; N_EDGES]| -> f64 {
            weights
                .iter()
                .zip(target.iter())
                .map(|(w, t)| (w - t).abs())
                .fold(0.0_f64, f64::max)
        };
        for _ in 0..25 {
            let _ = stable.step();
        }
        let err_after_25 = err(stable.weights());
        for _ in 0..25 {
            let _ = stable.step();
        }
        let err_after_50 = err(stable.weights());
        assert!(err_after_50 < 1e-9, "convergió mal: {}", err_after_50);
        assert!(
            err_after_50 < err_after_25,
            "la contracción debe ser monótona: {} vs {}",
            err_after_50,
            err_after_25
        );

        // α = 2.5 no pasa la validación (fuera de (0,2)); con α = 1.99 (dentro
        // del límite teórico pero fuera del atractor de ingeniería) la
        // oscilación inicial es mayor que con φ⁻¹.
        let mut fast = ControlLoop::new(ControlConfig {
            alpha: 1.99,
            ..stable_cfg
        })
        .expect("config válida");
        fast.set_target(&demand);
        let _ = fast.step();
        let fast_first_err = err(fast.weights());
        let mut stable2 = ControlLoop::new(stable_cfg).expect("config válida");
        stable2.set_target(&demand);
        let _ = stable2.step();
        let stable_first_err = err(stable2.weights());
        assert!(fast_first_err > stable_first_err);

        // Un α fuera de (0,2) es rechazado por configuración (falsador de la cota).
        assert_eq!(
            ControlLoop::new(ControlConfig {
                alpha: 2.5,
                ..stable_cfg
            })
            .err(),
            Some(ConfigError::AlphaOutOfRange)
        );
    }

    #[test]
    fn poll_respects_deadline_and_early_wake_priority() {
        let cfg = ControlConfig::default();
        let mut ctrl = ControlLoop::new(cfg).expect("config válida");
        let t0 = Instant::now();
        assert!(ctrl
            .poll(t0, &DemandSignal::uniform())
            .is_some_and(|r| r == WakeReason::Periodic));
        let deadline = ctrl.next_deadline().expect("deadline fijado");
        // Antes del plazo y sin señal de alarma: no despierta.
        assert_eq!(
            ctrl.poll(t0 + Duration::from_secs(5), &DemandSignal::uniform()),
            None
        );
        // Cola por encima del nivel de agua: despertar anticipado.
        let mut signal = DemandSignal::uniform();
        signal.queue_depth = cfg.queue_watermark + 1;
        let reason = ctrl.poll(t0 + Duration::from_secs(6), &signal);
        assert_eq!(reason, Some(WakeReason::QueueWatermark));
        let new_deadline = ctrl.next_deadline().expect("deadline reiniciado");
        assert!(new_deadline > deadline);
        // Caída de λ2 tiene prioridad sobre la cola.
        signal.lambda2 = cfg.lambda2_floor * 0.5;
        let reason = ctrl.poll(t0 + Duration::from_secs(7), &signal);
        assert_eq!(reason, Some(WakeReason::SpectralGap));
    }

    #[test]
    fn shared_state_publishes_with_generation() {
        let shared = SharedState::new(SpectralState::uniform());
        assert_eq!(shared.generation(), 0);
        let mut ctrl = ControlLoop::new(ControlConfig::default()).expect("config válida");
        ctrl.set_target(&[2.0_f64; N_EDGES]);
        let state = ctrl.step();
        assert_eq!(shared.publish(state.clone()), 1);
        assert_eq!(shared.generation(), 1);
        let snap = shared.snapshot();
        assert_eq!(snap.weights, state.weights);
    }

    #[test]
    fn uniform_demand_is_fixed_point() {
        let mut ctrl = ControlLoop::new(ControlConfig::default()).expect("config válida");
        let before = ctrl.state().spectral_gap;
        ctrl.set_target(&[1.0_f64; N_EDGES]);
        let state = ctrl.step();
        assert!((state.spectral_gap - before).abs() < 1e-12);
    }

    #[tokio::test(start_paused = true)]
    async fn drive_wakes_early_on_queue_and_keeps_period() {
        let cfg = ControlConfig::default();
        let shared = SharedState::new(SpectralState::uniform());
        let (tx, rx) = mpsc::channel(8);
        let ctrl = ControlLoop::new(cfg).expect("config válida");
        let join = tokio::spawn(ctrl.drive(shared.clone(), rx, 2));
        tokio::task::yield_now().await;
        assert_eq!(shared.generation(), 1, "publicación inicial");

        // Señal de cola a los 3 s: debe despertar en ~3 s, no a los 10 s.
        tokio::time::sleep(Duration::from_secs(3)).await;
        tx.send(DemandSignal {
            edge_demand: [2.0_f64; N_EDGES],
            queue_depth: cfg.queue_watermark + 10,
            lambda2: 1.2,
        })
        .await
        .expect("canal abierto");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 2, "despertar anticipado por cola");

        // El temporizador se reinició: el siguiente paso es ~10 s después (13 s).
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(shared.generation(), 2, "a los 12 s todavía no toca");
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 3, "paso periódico a los 13 s");

        let summary = join.await.expect("join");
        assert_eq!(summary.queue_watermark, 1);
        assert_eq!(summary.periodic, 1);
        assert_eq!(summary.iterations, 2);
        assert_eq!(summary.spectral_gap, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn drive_wakes_on_spectral_gap_drop() {
        let cfg = ControlConfig::default();
        let shared = SharedState::new(SpectralState::uniform());
        let (tx, rx) = mpsc::channel(8);
        let ctrl = ControlLoop::new(cfg).expect("config válida");
        let join = tokio::spawn(ctrl.drive(shared.clone(), rx, 1));
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        tx.send(DemandSignal {
            edge_demand: [1.0_f64; N_EDGES],
            queue_depth: 0,
            lambda2: cfg.lambda2_floor * 0.5,
        })
        .await
        .expect("canal abierto");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 2);
        let summary = join.await.expect("join");
        assert_eq!(summary.spectral_gap, 1);
        assert_eq!(summary.iterations, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn drive_ticks_periodically_without_signals() {
        let cfg = ControlConfig::default();
        let shared = SharedState::new(SpectralState::uniform());
        let (_tx, rx) = mpsc::channel(1);
        let ctrl = ControlLoop::new(cfg).expect("config válida");
        let join = tokio::spawn(ctrl.drive(shared.clone(), rx, 3));
        tokio::task::yield_now().await;
        assert_eq!(shared.generation(), 1);
        tokio::time::sleep(Duration::from_secs(9)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 1);
        tokio::time::sleep(Duration::from_secs(1)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 2);
        tokio::time::sleep(Duration::from_secs(10)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 3);
        tokio::time::sleep(Duration::from_secs(10)).await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(shared.generation(), 4);
        let summary = join.await.expect("join");
        assert_eq!(summary.periodic, 3);
        assert_eq!(summary.iterations, 3);
    }
}
