use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;

use crate::services::ipc;
use crate::types::{network_label, use_wallets};

#[function_component(Home)]
pub fn home() -> Html {
    let version = use_state(|| None::<String>);
    let error = use_state(|| None::<String>);
    let wallets = use_wallets();

    {
        let version = version.clone();
        let error = error.clone();
        use_effect_with((), move |_| {
            spawn_local(async move {
                match ipc::invoke::<(), String>("version", ()).await {
                    Ok(v) => version.set(Some(v)),
                    Err(e) => error.set(Some(e.to_string())),
                }
            });
            || ()
        });
    }

    let by_network = wallets
        .iter()
        .map(|w| (w.network.clone(), ()))
        .fold(std::collections::BTreeMap::new(), |mut m, (k, _)| {
            *m.entry(k).or_insert(0usize) += 1;
            m
        });

    html! {
        <div class="page">
            <h1>{ "Inicio" }</h1>

            <div class="card">
                <p>{ "Cold wallet con firmas post-cuánticas (BTQ P2MR / ML-DSA-87)." }</p>
                <p class="muted" style="margin-top:0.6rem">
                    { "La GUI no implementa criptografía: orquesta el binario " }
                    <code>{ "qwallet-testnet" }</code>
                    { " como sidecar y guarda solo metadatos." }
                </p>
                if let Some(v) = &*version {
                    <p class="success">{ format!("Backend v{v} conectado") }</p>
                }
                if let Some(e) = &*error {
                    <p class="error">{ e }</p>
                }
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ "Wallets registradas" }</h2>
                <p style="font-size:1.8rem;font-weight:700">{ wallets.len() }</p>
                { for by_network.iter().map(|(net, n)| html! {
                    <p class="muted">{ format!("{n} × {}", network_label(net)) }</p>
                }) }
                if wallets.is_empty() {
                    <p class="muted">{ "Todavía no hay wallets. Crea una en la pestaña Wallets." }</p>
                }
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ "Alcance de esta versión" }</h2>
                <ul style="margin-left:1.1rem;line-height:1.7;color:var(--text-dim)">
                    <li>{ "Wallets: crear (seed generada por el sidecar) y listar" }</li>
                    <li>{ "Direcciones: receive por red + QR estático" }</li>
                    <li>{ "Balance: consulta por red" }</li>
                    <li>{ "Monitor: exposición PQ con reporte JSON" }</li>
                </ul>
                <p class="muted" style="margin-top:0.75rem">
                    { "Pendiente: firma/PSBT, compra de multiplicadores y NFC (ver README)." }
                </p>
            </div>
        </div>
    }
}
