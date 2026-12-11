use wasm_bindgen_futures::spawn_local;
use web_sys::HtmlSelectElement;
use yew::prelude::*;

use crate::services::ipc;
use crate::types::{use_wallet_selection, use_wallets, BalanceView, NETWORKS};

#[derive(serde::Serialize)]
struct BalanceArgs {
    wallet: String,
    network: String,
}

#[function_component(Balance)]
pub fn balance() -> Html {
    let wallets = use_wallets();
    let (wallet_path, on_wallet) = use_wallet_selection(&wallets);

    let network = use_state(|| NETWORKS[0].0.to_string());
    let view = use_state(|| None::<BalanceView>);
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let on_network = {
        let network = network.clone();
        Callback::from(move |e: Event| {
            let select: HtmlSelectElement = e.target_unchecked_into();
            network.set(select.value());
        })
    };

    let on_query = {
        let wallet_path = wallet_path.clone();
        let network = network.clone();
        let view = view.clone();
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
            busy.set(true);
            error.set(None);
            view.set(None);

            let args = BalanceArgs {
                wallet: wallet_path.clone(),
                network: (*network).clone(),
            };
            let busy = busy.clone();
            let view = view.clone();
            let error = error.clone();
            spawn_local(async move {
                match ipc::invoke::<BalanceArgs, BalanceView>("balance", args).await {
                    Ok(v) => view.set(Some(v)),
                    Err(e) => error.set(Some(e.to_string())),
                }
                busy.set(false);
            });
        })
    };

    html! {
        <div class="page">
            <h1>{ "Balance" }</h1>

            <div class="card">
                <div class="row">
                    <label>{ "Wallet" }</label>
                    <select onchange={on_wallet}>
                        { for wallets.iter().map(|w| html! {
                            <option value={w.path.clone()}>{ format!("{} · {}", w.name, w.network) }</option>
                        }) }
                    </select>
                    <label>{ "Red" }</label>
                    <select onchange={on_network} value={(*network).clone()}>
                        { for NETWORKS.iter().map(|(id, label)| html! {
                            <option value={*id}>{ *label }</option>
                        }) }
                    </select>
                    <button class="btn" onclick={on_query} disabled={*busy}>
                        { if *busy { "Consultando…" } else { "Consultar" } }
                    </button>
                </div>
                <p class="muted">
                    { "La consulta va al nodo público de la red elegida; puede tardar unos segundos." }
                </p>
                if let Some(e) = &*error { <p class="error">{ e }</p> }
            </div>

            if let Some(v) = &*view {
                <div class="card">
                    <p class="muted">{ "Saldo (unidad mínima de la red)" }</p>
                    <p style="font-size:2rem;font-weight:700">{ &v.amount }</p>
                    <p class="mono muted" style="margin-top:0.5rem">{ &v.address }</p>
                </div>
            }
        </div>
    }
}
