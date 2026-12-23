//! G10: grafo planar maximal de 10 vértices y 24 aristas (3n - 6 = 24).
//!
//! La línea roja del plan prohíbe añadir aristas: toda comunicación extra se
//! resuelve modulando los 24 pesos o reutilizando un árbol generador.
//!
//! El certificado de planaridad es la lista de 16 caras triangulares con
//! orientación consistente: define un sistema de rotación (cada arista dirigida
//! aparece exactamente una vez como frontera de una cara) y, como la
//! característica de Euler n - m + f = 10 - 24 + 16 = 2 con todas las caras de
//! longitud 3, el mapa combinatorio es una triangulación del plano (género 0).

use std::collections::{HashMap, HashSet, VecDeque};

/// Número de vértices del grafo de control.
pub const N_VERTICES: usize = 10;
/// Número de aristas del grafo (planar maximal: 3n - 6).
pub const N_EDGES: usize = 24;
/// Número de caras triangulares (2n - 4).
pub const N_FACES: usize = 16;
/// Vértice de salida (Malkut): todo UTXO/tx se mide contra él.
pub const MALKUT: usize = 9;

/// Nombres funcionales de los 10 vértices (roles, no cuentas).
pub const VERTEX_NAMES: [&str; N_VERTICES] = [
    "Keter", "Chokmah", "Binah", "Chesed", "Geburah", "Tiferet", "Netzach", "Hod", "Yesod",
    "Malkut",
];

/// Lista canónica de las 24 aristas; el índice es el de su peso en el Laplaciano.
pub const EDGES: [(usize, usize); N_EDGES] = [
    (0, 1),
    (0, 2),
    (0, 3),
    (0, 4),
    (0, 6),
    (0, 8),
    (0, 9),
    (1, 2),
    (1, 3),
    (1, 4),
    (1, 5),
    (1, 6),
    (1, 8),
    (2, 3),
    (2, 4),
    (2, 5),
    (2, 7),
    (2, 9),
    (3, 8),
    (3, 9),
    (4, 5),
    (4, 6),
    (4, 7),
    (5, 7),
];

/// Caras orientadas de la triangulación (certificado de planaridad).
pub const FACES: [[usize; 3]; N_FACES] = [
    [1, 3, 2],
    [2, 0, 4],
    [1, 2, 5],
    [4, 1, 5],
    [0, 1, 6],
    [1, 4, 6],
    [4, 0, 6],
    [2, 4, 7],
    [4, 5, 7],
    [5, 2, 7],
    [0, 3, 8],
    [3, 1, 8],
    [1, 0, 8],
    [0, 2, 9],
    [2, 3, 9],
    [3, 0, 9],
];

/// Error de validación de la planaridad de G10.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanarityError {
    VertexOutOfRange,
    SelfLoop,
    DuplicateEdge,
    DegenerateFace,
    FaceEdgeMissing,
    DirectedEdgeRepeated,
    EulerCharacteristic { computed: i64 },
    NotMaximal { edges: usize, max: usize },
    Disconnected,
}

/// Resultado de `planarity_check`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanarityReport {
    pub vertices: usize,
    pub edges: usize,
    pub faces: usize,
    pub euler_characteristic: i64,
    pub max_edges_bound: usize,
    pub all_faces_triangles: bool,
    pub connected: bool,
}

/// Topología G10 de 10 vértices / 24 aristas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct G10Topology {
    edges: [(usize, usize); N_EDGES],
}

impl Default for G10Topology {
    fn default() -> Self {
        Self::new()
    }
}

impl G10Topology {
    /// Construye G10 con la lista canónica de aristas.
    pub const fn new() -> Self {
        Self { edges: EDGES }
    }

    /// Las 24 aristas (índice = índice de peso).
    pub const fn edges(&self) -> &[(usize, usize); N_EDGES] {
        &self.edges
    }

    /// Índice de la arista que une `u` y `v`, si existe.
    pub fn edge_index(&self, u: usize, v: usize) -> Option<usize> {
        self.edges
            .iter()
            .position(|&(a, b)| (a == u && b == v) || (a == v && b == u))
    }

    /// Grado de cada vértice.
    pub fn degrees(&self) -> [usize; N_VERTICES] {
        let mut deg = [0_usize; N_VERTICES];
        for &(u, v) in &self.edges {
            deg[u] += 1;
            deg[v] += 1;
        }
        deg
    }

    /// Distancia en saltos a Malkut (BFS).
    pub fn hops_from_malkut(&self) -> [u32; N_VERTICES] {
        let mut dist = [u32::MAX; N_VERTICES];
        let mut queue = VecDeque::new();
        dist[MALKUT] = 0;
        queue.push_back(MALKUT);
        while let Some(u) = queue.pop_front() {
            for &(a, b) in &self.edges {
                let next = if a == u {
                    Some(b)
                } else if b == u {
                    Some(a)
                } else {
                    None
                };
                if let Some(w) = next {
                    if dist[w] == u32::MAX {
                        dist[w] = dist[u] + 1;
                        queue.push_back(w);
                    }
                }
            }
        }
        dist
    }

    /// Verifica que G10 es un grafo planar maximal de 10 vértices y 24 aristas.
    ///
    /// Comprueba: aristas válidas y únicas, caras triangulares cuyas aristas
    /// existen, sistema de rotación consistente (cada arista dirigida aparece
    /// una sola vez), conectividad, cota 3n - 6 ajustada y característica de
    /// Euler igual a 2 (género 0).
    pub fn planarity_check(&self) -> Result<PlanarityReport, PlanarityError> {
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        for &(u, v) in &self.edges {
            if u >= N_VERTICES || v >= N_VERTICES {
                return Err(PlanarityError::VertexOutOfRange);
            }
            if u == v {
                return Err(PlanarityError::SelfLoop);
            }
            let key = if u < v { (u, v) } else { (v, u) };
            if !seen.insert(key) {
                return Err(PlanarityError::DuplicateEdge);
            }
        }

        // Cada arista dirigida como frontera de exactamente una cara.
        let mut directed: HashMap<(usize, usize), u32> = HashMap::new();
        for face in &FACES {
            let [a, b, c] = *face;
            if a == b || b == c || a == c || a >= N_VERTICES || b >= N_VERTICES || c >= N_VERTICES {
                return Err(PlanarityError::DegenerateFace);
            }
            for (x, y) in [(a, b), (b, c), (c, a)] {
                let key = if x < y { (x, y) } else { (y, x) };
                // La cara debe usar aristas de la lista canónica.
                if !seen.contains(&key) {
                    return Err(PlanarityError::FaceEdgeMissing);
                }
                *directed.entry((x, y)).or_insert(0) += 1;
            }
        }
        if directed.values().any(|&count| count != 1) {
            return Err(PlanarityError::DirectedEdgeRepeated);
        }
        if directed.len() != 2 * self.edges.len() {
            // Alguna arista no pertenece a ninguna cara: el mapa no es cerrado.
            return Err(PlanarityError::FaceEdgeMissing);
        }

        let n = N_VERTICES as i64;
        let m = self.edges.len() as i64;
        let f = FACES.len() as i64;
        let euler = n - m + f;
        if euler != 2 {
            return Err(PlanarityError::EulerCharacteristic { computed: euler });
        }

        let max_edges = 3 * N_VERTICES - 6;
        if self.edges.len() != max_edges {
            return Err(PlanarityError::NotMaximal {
                edges: self.edges.len(),
                max: max_edges,
            });
        }

        // Conectividad (BFS).
        let mut visited = [false; N_VERTICES];
        let mut stack = vec![0_usize];
        visited[0] = true;
        let mut reached = 1_usize;
        while let Some(u) = stack.pop() {
            for &(a, b) in &self.edges {
                let next = if a == u {
                    Some(b)
                } else if b == u {
                    Some(a)
                } else {
                    None
                };
                if let Some(w) = next {
                    if !visited[w] {
                        visited[w] = true;
                        reached += 1;
                        stack.push(w);
                    }
                }
            }
        }
        if reached != N_VERTICES {
            return Err(PlanarityError::Disconnected);
        }

        Ok(PlanarityReport {
            vertices: N_VERTICES,
            edges: self.edges.len(),
            faces: FACES.len(),
            euler_characteristic: euler,
            max_edges_bound: max_edges,
            // FACES es [[usize; 3]; N_FACES]: cada cara es un triángulo por tipo.
            all_faces_triangles: true,
            connected: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn g10_is_planar_maximal() {
        let topo = G10Topology::new();
        let report = topo.planarity_check().expect("G10 debe ser planar maximal");
        assert_eq!(report.vertices, 10);
        assert_eq!(report.edges, 24);
        assert_eq!(report.faces, 16);
        assert_eq!(report.euler_characteristic, 2);
        assert_eq!(report.max_edges_bound, 24);
        assert!(report.connected);
    }

    #[test]
    fn edges_are_unique_and_in_range() {
        let topo = G10Topology::new();
        let mut set = HashSet::new();
        for &(u, v) in topo.edges() {
            assert!(u < N_VERTICES && v < N_VERTICES && u != v);
            assert!(set.insert((u.min(v), u.max(v))));
        }
        assert_eq!(set.len(), N_EDGES);
    }

    #[test]
    fn degree_sum_and_hop_distances() {
        let topo = G10Topology::new();
        let deg = topo.degrees();
        assert_eq!(deg.iter().sum::<usize>(), 2 * N_EDGES);
        let hops = topo.hops_from_malkut();
        assert_eq!(hops[MALKUT], 0);
        assert!(hops.iter().all(|&d| d != u32::MAX && d <= 2));
        assert_eq!(hops[0], 1);
        assert_eq!(hops[8], 2);
    }

    #[test]
    fn edge_lookup_is_symmetric() {
        let topo = G10Topology::new();
        assert_eq!(topo.edge_index(0, 1), Some(0));
        assert_eq!(topo.edge_index(1, 0), Some(0));
        assert_eq!(topo.edge_index(5, 7), Some(23));
        assert_eq!(topo.edge_index(5, 6), None);
    }
}
