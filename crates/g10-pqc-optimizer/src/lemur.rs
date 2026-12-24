//! Backend de agregación Lemur+ sobre el árbol generador de G10 (Fase 3).
//!
//! Lemur+ (IACR ePrint 2026/2054) es una multifirma lattice sincronizada con
//! agregación recursiva multi-hop: ~56 KB de firma agregada hasta 10^6
//! firmantes, 7,75 s de agregación y 0,29 s de verificación con 2^13 = 8 192
//! firmantes. Este módulo **no reimplementa la criptografía de Lemur+**:
//! modela la ronda de agregación con esos parámetros publicados y la apoya en
//! un árbol generador de G10 (9 aristas, todas pertenecientes a las 24 de G10;
//! no se añade ninguna arista).
//!
//! El matiz multi-hop: Lemur+ permite agregar agregados recursivamente sobre
//! un árbol. Aquí la ronda se reparte entre los 10 vértices de G10 y se eleva
//! al raíz por el árbol generador; el tamaño agregado sigue acotado por los
//! ~56 KB del esquema.

use serde::{Deserialize, Serialize};

use crate::pqc::LemurPlusParams;
use crate::topology::{G10Topology, EDGES, N_VERTICES};

/// Nombre del backend.
pub const LEMUR_BACKEND_NAME: &str = "lemur+";
/// Tamaño máximo agregado del falsador (56 KiB).
pub const AGGREGATE_SIZE_LIMIT_BYTES: u32 = 56 * 1024;
/// Tiempo máximo de agregación del falsador (7,75 s para 2^13 firmantes).
pub const AGGREGATE_TIME_LIMIT_SECS: f64 = 7.75;
/// Firmantes de referencia de la medición publicada (2^13).
pub const REFERENCE_SIGNERS: u32 = 8_192;

/// Árbol generador de G10 (BFS desde `root`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanningTree {
    /// Aristas del árbol en orientación padre → hijo.
    pub edges: Vec<(usize, usize)>,
    /// Padre de cada vértice (`None` solo en la raíz).
    pub parent: [Option<usize>; N_VERTICES],
    /// Profundidad desde la raíz.
    pub depth: [u32; N_VERTICES],
    /// True si todas las aristas del árbol están en las 24 de G10.
    pub uses_only_g10_edges: bool,
}

impl SpanningTree {
    /// Vértices ordenados por profundidad decreciente (hojas primero).
    pub fn postorder(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..N_VERTICES).collect();
        order.sort_by(|&a, &b| self.depth[b].cmp(&self.depth[a]).then(a.cmp(&b)));
        order
    }

    /// Altura del árbol (nº de niveles con aristas).
    pub fn height(&self) -> u32 {
        self.depth.iter().copied().max().unwrap_or(0)
    }
}

/// Construye el árbol generador de G10 por BFS usando solo `G10Topology::edges()`.
pub fn spanning_tree(topology: &G10Topology, root: usize) -> SpanningTree {
    let root = root.min(N_VERTICES - 1);
    let mut parent: [Option<usize>; N_VERTICES] = [None; N_VERTICES];
    let mut depth = [u32::MAX; N_VERTICES];
    let mut queue = std::collections::VecDeque::new();
    depth[root] = 0;
    queue.push_back(root);
    while let Some(u) = queue.pop_front() {
        for &(a, b) in topology.edges() {
            let next = if a == u {
                Some(b)
            } else if b == u {
                Some(a)
            } else {
                None
            };
            if let Some(v) = next {
                if depth[v] == u32::MAX {
                    depth[v] = depth[u] + 1;
                    parent[v] = Some(u);
                    queue.push_back(v);
                }
            }
        }
    }
    let edges: Vec<(usize, usize)> = (0..N_VERTICES)
        .filter_map(|v| parent[v].map(|p| (p, v)))
        .collect();
    let uses_only_g10_edges = edges.iter().all(|&(u, v)| {
        topology.edge_index(u, v).is_some() && EDGES.iter().any(|&e| e == (u, v) || e == (v, u))
    });
    SpanningTree {
        edges,
        parent,
        depth,
        uses_only_g10_edges,
    }
}

/// Resultado de una ronda de agregación Lemur+ con N firmantes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LemurRound {
    pub backend: String,
    pub signers: u32,
    pub applicable: bool,
    /// Bytes de la firma agregada (modelo del paper).
    pub aggregate_bytes: u32,
    /// Tiempo de agregación (modelo: 7,75 s a 2^13 firmantes, lineal en N).
    pub aggregation_secs: f64,
    /// Tiempo de verificación (constante: 0,29 s a 2^13).
    pub verification_secs: f64,
    pub size_limit_bytes: u32,
    pub time_limit_secs: f64,
    pub size_ok: bool,
    pub time_ok: bool,
    /// Paramétrico: true (el tamaño/tiempo salen de ePrint 2026/2054).
    pub parametric: bool,
}

/// Ejecuta (modela) una ronda de agregación de `signers` firmas con Lemur+.
pub fn aggregate_round(signers: u32, params: &LemurPlusParams) -> LemurRound {
    let applicable = params.applicable_to(signers);
    let scale = f64::from(signers) / f64::from(params.measured_signers.max(1));
    let aggregation_secs = params.aggregate_secs * scale.max(1.0);
    let aggregate_bytes = params.aggregate_bytes;
    let size_ok = applicable && aggregate_bytes <= AGGREGATE_SIZE_LIMIT_BYTES;
    let time_ok = applicable && aggregation_secs <= AGGREGATE_TIME_LIMIT_SECS;
    LemurRound {
        backend: LEMUR_BACKEND_NAME.to_string(),
        signers,
        applicable,
        aggregate_bytes,
        aggregation_secs,
        verification_secs: params.verify_secs,
        size_limit_bytes: AGGREGATE_SIZE_LIMIT_BYTES,
        time_limit_secs: AGGREGATE_TIME_LIMIT_SECS,
        size_ok,
        time_ok,
        parametric: true,
    }
}

/// Ronda multi-hop: firmantes repartidos por vértice de G10 y árbol generador.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultiHopReport {
    pub root: usize,
    pub signers_per_vertex: [u32; N_VERTICES],
    pub total_signers: u32,
    pub tree: SpanningTree,
    /// Vértices no vacíos, hojas agregadas primero.
    pub active_vertices: usize,
    /// Rondas de elevación por nivel del árbol con firmantes bajo ese nivel.
    pub multi_hop_rounds: u32,
    pub aggregate_bytes: u32,
    pub aggregation_secs: f64,
    pub verification_secs: f64,
    pub size_ok: bool,
    pub time_ok: bool,
}

/// Ejecuta (modela) una ronda multi-hop de Lemur+ sobre el árbol generador.
pub fn multi_hop_round(
    signers_per_vertex: [u32; N_VERTICES],
    params: &LemurPlusParams,
    root: usize,
) -> MultiHopReport {
    let topology = G10Topology::new();
    let tree = spanning_tree(&topology, root);
    let total: u32 = signers_per_vertex.iter().sum();
    let active_vertices = signers_per_vertex.iter().filter(|&&n| n > 0).count();
    // Niveles con algún firmante en su subárbol: se agrega de hojas a raíz.
    let mut subtree_has_signers = [false; N_VERTICES];
    for v in tree.postorder() {
        if signers_per_vertex[v] > 0 || subtree_has_signers[v] {
            subtree_has_signers[v] = true;
            if let Some(p) = tree.parent[v] {
                subtree_has_signers[p] = true;
            }
        }
    }
    let mut levels_with_signers = std::collections::BTreeSet::new();
    for (v, has_signers) in subtree_has_signers.iter().enumerate() {
        if *has_signers && tree.depth[v] < u32::MAX {
            levels_with_signers.insert(tree.depth[v]);
        }
    }
    let multi_hop_rounds = levels_with_signers.len() as u32;
    let single = aggregate_round(total.max(1), params);
    MultiHopReport {
        root,
        signers_per_vertex,
        total_signers: total,
        tree,
        active_vertices,
        multi_hop_rounds,
        aggregate_bytes: single.aggregate_bytes,
        aggregation_secs: single.aggregation_secs,
        verification_secs: single.verification_secs,
        size_ok: single.size_ok,
        time_ok: single.time_ok,
    }
}

/// Reparto determinista de `total` firmantes entre los 10 vértices de G10.
pub fn distribute_signers(total: u32) -> [u32; N_VERTICES] {
    let base = total / N_VERTICES as u32;
    let rem = total % N_VERTICES as u32;
    let mut out = [base; N_VERTICES];
    for item in out.iter_mut().take(rem as usize) {
        *item += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc::LemurPlusParams;

    #[test]
    fn spanning_tree_uses_only_g10_edges() {
        let topo = G10Topology::new();
        let tree = spanning_tree(&topo, 9);
        assert_eq!(tree.edges.len(), N_VERTICES - 1);
        assert!(tree.uses_only_g10_edges);
        assert_eq!(tree.parent[9], None);
        assert_eq!(tree.depth[9], 0);
        assert!(tree
            .parent
            .iter()
            .enumerate()
            .all(|(v, p)| v == 9 || p.is_some()));
        // 9 aristas únicas y <= 24 de G10.
        let mut uniq = tree.edges.clone();
        uniq.sort_unstable();
        uniq.dedup();
        assert_eq!(uniq.len(), 9);
        assert!(tree.height() >= 2);
    }

    #[test]
    fn spanning_tree_is_connected_and_acyclic() {
        let topo = G10Topology::new();
        for root in 0..N_VERTICES {
            let tree = spanning_tree(&topo, root);
            assert_eq!(tree.edges.len(), N_VERTICES - 1);
            assert_eq!(tree.parent[root], None);
            assert!(tree.parent.iter().filter(|p| p.is_none()).count() == 1);
            // Profundidades finitas y estrictamente crecientes desde la raíz.
            for v in 0..N_VERTICES {
                if v != root {
                    let p = tree.parent[v].expect("padre");
                    assert_eq!(tree.depth[v], tree.depth[p] + 1);
                }
            }
        }
    }

    #[test]
    fn lemur_round_meets_published_targets() {
        let p = LemurPlusParams::default();
        let r = aggregate_round(REFERENCE_SIGNERS, &p);
        assert!(r.applicable);
        assert_eq!(r.aggregate_bytes, 57_344);
        assert!(r.size_ok, "tamaño agregado <= 56 KiB");
        assert!((r.aggregation_secs - 7.75).abs() < 1e-12);
        assert!(r.time_ok, "tiempo de agregación <= 7.75 s");
        assert!((r.verification_secs - 0.29).abs() < 1e-12);
        assert!(r.parametric);
    }

    #[test]
    fn lemur_round_rejects_single_signer_and_scales() {
        let p = LemurPlusParams::default();
        let one = aggregate_round(1, &p);
        assert!(!one.applicable);
        assert!(!one.size_ok);
        assert!(!one.time_ok);
        let two = aggregate_round(2, &p);
        assert!(two.applicable);
        assert!(two.time_ok);
        let big = aggregate_round(1_000_000, &p);
        assert!(big.applicable);
        assert!(big.size_ok, "~56 KB hasta 10^6 firmantes");
        assert!(!big.time_ok, "modelo lineal supera 7,75 s a 10^6");
    }

    #[test]
    fn multi_hop_round_stays_within_budget() {
        let p = LemurPlusParams::default();
        let split = distribute_signers(REFERENCE_SIGNERS);
        assert_eq!(split.iter().sum::<u32>(), REFERENCE_SIGNERS);
        assert!(split.iter().all(|&n| n == 819 || n == 820));
        let report = multi_hop_round(split, &p, 9);
        assert_eq!(report.total_signers, REFERENCE_SIGNERS);
        assert!(report.tree.uses_only_g10_edges);
        assert_eq!(report.active_vertices, N_VERTICES);
        assert!(report.multi_hop_rounds >= 2);
        assert!(report.size_ok);
        assert!(report.time_ok);
        assert_eq!(report.aggregate_bytes, 57_344);
    }
}
