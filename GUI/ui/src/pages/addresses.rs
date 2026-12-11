use wasm_bindgen_futures::spawn_local;
use web_sys::HtmlSelectElement;
use yew::prelude::*;

use crate::services::ipc;
use crate::types::{use_wallet_selection, use_wallets, AddressView, NETWORKS};

#[derive(serde::Serialize)]
struct ReceiveArgs {
    wallet: String,
    network: String,
}

#[function_component(Addresses)]
pub fn addresses() -> Html {
    let wallets = use_wallets();
    let (wallet_path, on_wallet) = use_wallet_selection(&wallets);

    let network = use_state(|| NETWORKS[0].0.to_string());
    let view = use_state(|| None::<AddressView>);
    let qr = use_state(|| None::<String>);
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let on_network = {
        let network = network.clone();
        Callback::from(move |e: Event| {
            let select: HtmlSelectElement = e.target_unchecked_into();
            network.set(select.value());
        })
    };

    let on_fetch = {
        let wallet_path = wallet_path.clone();
        let network = network.clone();
        let view = view.clone();
        let qr = qr.clone();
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
            qr.set(None);

            let args = ReceiveArgs {
                wallet: wallet_path.clone(),
                network: (*network).clone(),
            };
            let busy = busy.clone();
            let view = view.clone();
            let qr = qr.clone();
            let error = error.clone();
            spawn_local(async move {
                match ipc::invoke::<ReceiveArgs, AddressView>("receive_address", args).await {
                    Ok(v) => {
                        match ipc::invoke::<String, String>("qr_svg", v.address.clone()).await {
                            Ok(data) => qr.set(Some(data)),
                            Err(e) => error.set(Some(format!("QR: {e}"))),
                        }
                        view.set(Some(v));
                    }
                    Err(e) => error.set(Some(e.to_string())),
                }
                busy.set(false);
            });
        })
    };

    html! {
        <div class="page">
            <h1>{ "Direcciones" }</h1>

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
                    <button class="btn" onclick={on_fetch} disabled={*busy}>
                        { if *busy { "Consultando…" } else { "Obtener dirección" } }
                    </button>
                </div>
                if wallets.is_empty() {
                    <p class="muted">{ "Crea una wallet primero." }</p>
                }
                if let Some(e) = &*error { <p class="error">{ e }</p> }
            </div>

            if let Some(v) = &*view {
                <div class="card">
                    <p class="muted">{ format!("Dirección en {}", v.network) }</p>
                    <p class="mono" style="font-size:1rem;margin-top:0.5rem">{ &v.address }</p>
                    <div class="qr">
                        if let Some(data) = &*qr {
                            <img src={data.clone()} alt="QR de la dirección" />
                        }
                    </div>
                    <div class="row" style="margin-top:1rem">
                        if let Some(f) = &v.faucet {
                            <a href={f.clone()} target="_blank" rel="noopener">{ "Faucet" }</a>
                        }
                        if let Some(e) = &v.explorer {
                            <a href={e.clone()} target="_blank" rel="noopener">{ "Explorer" }</a>
                        }
                    </div>
                </div>
            }
        </div>
    }
}
