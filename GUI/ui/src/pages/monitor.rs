use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;

use crate::services::ipc;
use crate::types::{network_label, use_wallet_selection, use_wallets, NETWORKS};

#[derive(serde::Serialize)]
struct MonitorArgs {
    wallet: String,
    networks: Vec<String>,
}

#[function_component(Monitor)]
pub fn monitor() -> Html {
    let wallets = use_wallets();
    let (wallet_path, on_wallet) = use_wallet_selection(&wallets);

    let selected = use_state(|| {
        vec![
            "bitcoin-quantum-testnet".to_string(),
            "bitcoin-testnet4".to_string(),
        ]
    });
    let report = use_state(|| None::<String>);
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let on_run = {
        let wallet_path = wallet_path.clone();
        let selected = selected.clone();
        let report = report.clone();
        let busy = busy.clone();
        let error = error.clone();
        Callback::from(move |_: MouseEvent| {
            if *busy {
                return;
            }
            if wallet_path.is_empty() {
                error.set(Some("no hay ninguna wallet seleccionada".into()));
                return;
            }
            if selected.is_empty() {
                error.set(Some("marca al menos una red".into()));
                return;
            }
            busy.set(true);
            error.set(None);
            report.set(None);

            let args = MonitorArgs {
                wallet: wallet_path.clone(),
                networks: (*selected).clone(),
            };
            let busy = busy.clone();
            let report = report.clone();
            let error = error.clone();
            spawn_local(async move {
                match ipc::invoke::<MonitorArgs, serde_json::Value>("run_monitor", args).await {
                    Ok(json) => {
                        let pretty = serde_json::to_string_pretty(&json)
                            .unwrap_or_else(|_| json.to_string());
                        report.set(Some(pretty));
                    }
                    Err(e) => error.set(Some(e.to_string())),
                }
                busy.set(false);
            });
        })
    };

    html! {
        <div class="page">
            <h1>{ "Monitor PQ" }</h1>

            <div class="card">
                <div class="row">
                    <label>{ "Wallet" }</label>
                    <select onchange={on_wallet}>
                        { for wallets.iter().map(|w| html! {
                            <option value={w.path.clone()}>{ format!("{} · {}", w.name, w.network) }</option>
                        }) }
                    </select>
                    <button class="btn" onclick={on_run} disabled={*busy}>
                        { if *busy { "Ejecutando…" } else { "Analizar exposición" } }
                    </button>
                </div>

                <div class="checkbox-row">
                    { for NETWORKS.iter().map(|(id, label)| {
                        let checked = selected.contains(&id.to_string());
                        let id_owned = id.to_string();
                        let selected = selected.clone();
                        let on_toggle = Callback::from(move |e: Event| {
                            let input: web_sys::HtmlInputElement = e.target_unchecked_into();
                            let mut v = (*selected).clone();
                            if input.checked() {
                                if !v.contains(&id_owned) { v.push(id_owned.clone()); }
                            } else {
                                v.retain(|x| x != &id_owned);
                            }
                            selected.set(v);
                        });
                        html! {
                            <label>
                                <input type="checkbox" checked={checked} onchange={on_toggle} />
                                { *label }
                            </label>
                        }
                    }) }
                </div>

                <p class="muted">
                    { "Solo lectura: consulta qué claves y direcciones tienen exposición clásica. " }
                    { "El reporte se guarda en el directorio de datos de la app." }
                </p>
                if let Some(e) = &*error { <p class="error">{ e }</p> }
            </div>

            if let Some(r) = &*report {
                <div class="card">
                    <h2 style="margin-top:0">
                        { format!("Reporte ({})", selected.iter().map(|n| network_label(n)).collect::<Vec<_>>().join(", ")) }
                    </h2>
                    <pre>{ r }</pre>
                </div>
            }
        </div>
    }
}
