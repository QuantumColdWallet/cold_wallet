use wasm_bindgen_futures::spawn_local;
use web_sys::{HtmlInputElement, HtmlTextAreaElement};
use yew::prelude::*;

use crate::app::Route;
use crate::services::ipc;
use crate::types::{
    network_label, use_wallet_selection, use_wallets, PendingIntentView, VerifyView,
};

#[derive(Properties, PartialEq)]
pub struct SignProps {
    pub on_navigate: Callback<Route>,
}

#[derive(serde::Serialize)]
struct PrepareArgs {
    wallet: String,
    message: String,
}

#[derive(serde::Serialize)]
struct VerifyArgs {
    wallet: Option<String>,
    message: String,
    signature: String,
    #[serde(rename = "publicKey")]
    public_key: String,
}

/// Firma en modo D (air-gap manual): la GUI prepara la intención, el usuario
/// firma en el dispositivo que tiene la seed y pega el resultado aquí para
/// verificarlo. La GUI nunca ve la seed.
#[function_component(Sign)]
pub fn sign(props: &SignProps) -> Html {
    let wallets = use_wallets();
    let (wallet_path, on_wallet) = use_wallet_selection(&wallets);

    let message = use_state(String::new);
    let prepared = use_state(|| None::<PendingIntentView>);
    let busy = use_state(|| false);
    let error = use_state(|| None::<String>);

    let signature = use_state(String::new);
    let public_key = use_state(String::new);
    let result = use_state(|| None::<VerifyView>);
    let verifying = use_state(|| false);
    let verify_error = use_state(|| None::<String>);

    let on_message = {
        let message = message.clone();
        Callback::from(move |e: InputEvent| {
            let area: HtmlTextAreaElement = e.target_unchecked_into();
            message.set(area.value());
        })
    };

    let on_signature = {
        let signature = signature.clone();
        Callback::from(move |e: InputEvent| {
            let area: HtmlTextAreaElement = e.target_unchecked_into();
            signature.set(area.value());
        })
    };

    let on_public_key = {
        let public_key = public_key.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            public_key.set(input.value());
        })
    };

    let on_prepare = {
        let wallet_path = wallet_path.clone();
        let message = message.clone();
        let prepared = prepared.clone();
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
            let args = PrepareArgs {
                wallet: wallet_path.clone(),
                message: (*message).clone(),
            };
            busy.set(true);
            error.set(None);
            prepared.set(None);

            let busy = busy.clone();
            let error = error.clone();
            let prepared = prepared.clone();
            spawn_local(async move {
                match ipc::invoke::<PrepareArgs, PendingIntentView>("prepare_signature", args).await
                {
                    Ok(p) => prepared.set(Some(p)),
                    Err(e) => error.set(Some(e.to_string())),
                }
                busy.set(false);
            });
        })
    };

    let on_verify = {
        let wallet_path = wallet_path.clone();
        let message = message.clone();
        let signature = signature.clone();
        let public_key = public_key.clone();
        let result = result.clone();
        let verifying = verifying.clone();
        let verify_error = verify_error.clone();
        Callback::from(move |_: MouseEvent| {
            if *verifying {
                return;
            }
            let args = VerifyArgs {
                wallet: (!wallet_path.is_empty()).then(|| wallet_path.clone()),
                message: (*message).clone(),
                signature: (*signature).clone(),
                public_key: (*public_key).clone(),
            };
            verifying.set(true);
            verify_error.set(None);
            result.set(None);

            let verifying = verifying.clone();
            let verify_error = verify_error.clone();
            let result = result.clone();
            spawn_local(async move {
                match ipc::invoke::<VerifyArgs, VerifyView>("verify_signature", args).await {
                    Ok(v) => result.set(Some(v)),
                    Err(e) => verify_error.set(Some(e.to_string())),
                }
                verifying.set(false);
            });
        })
    };

    let on_show_qr = {
        let prepared = prepared.clone();
        let on_navigate = props.on_navigate.clone();
        Callback::from(move |_: MouseEvent| {
            if let Some(p) = &*prepared {
                on_navigate.emit(Route::SignQr {
                    wallet: p.wallet.clone(),
                    message: p.message.clone(),
                });
            }
        })
    };

    html! {
        <div class="page">
            <h1>{ "Firmar (air-gap manual)" }</h1>
            <p class="muted">
                { "La GUI no guarda la seed: solo prepara el mensaje y verifica la firma. " }
                { "La firma se produce en el dispositivo que custodia la seed." }
            </p>

            <div class="card">
                <h2 style="margin-top:0">{ "1. Preparar la intención" }</h2>
                <div class="row">
                    <select onchange={on_wallet} value={wallet_path.clone()}>
                        { for wallets.iter().map(|w| html! {
                            <option value={w.path.clone()}>
                                { format!("{} · {}", w.name, network_label(&w.network)) }
                            </option>
                        }) }
                    </select>
                </div>
                <div class="row">
                    <textarea rows="3"
                              placeholder="mensaje a firmar, p. ej. compra:10:puntos"
                              value={(*message).clone()} oninput={on_message} />
                </div>
                <div class="row">
                    <button class="btn" onclick={on_prepare} disabled={*busy}>
                        { if *busy { "Preparando…" } else { "Preparar intención" } }
                    </button>
                </div>
                <p class="muted">
                    { "Se escribe en el directorio de datos de la app y no contiene material secreto." }
                </p>
                if let Some(p) = &*prepared {
                    <p class="success">{ format!("Intención guardada en {}", p.path) }</p>
                    <p class="muted">{ "Ejecuta este comando en el dispositivo que tiene la seed (sin red):" }</p>
                    <pre>{ &p.command }</pre>
                    <p class="muted">
                        { "Copia la firma completa (hex) y la clave pública que imprime. " }
                        { "No cambies el mensaje: la verificación comprueba que sea el de la intención." }
                    </p>
                    <button class="btn btn-secondary" onclick={on_show_qr.clone()}>
                        { "Mostrar QR (firmar con el teléfono)" }
                    </button>
                }
                if let Some(e) = &*error { <p class="error">{ e }</p> }
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ "2. Verificar la firma" }</h2>
                <div class="row">
                    <textarea rows="4" class="mono"
                              placeholder="firma hex (ML-DSA-87: 4627 bytes = 9254 caracteres)"
                              value={(*signature).clone()} oninput={on_signature} />
                </div>
                <div class="row">
                    <input type="text" class="mono"
                           placeholder="clave pública hex (ML-DSA-87: 2592 bytes)"
                           value={(*public_key).clone()} oninput={on_public_key} />
                    <button class="btn" onclick={on_verify}
                            disabled={*verifying
                                || signature.trim().is_empty()
                                || public_key.trim().is_empty()}>
                        { if *verifying { "Verificando…" } else { "Verificar" } }
                    </button>
                </div>
                if let Some(r) = &*result {
                    if r.valid {
                        <p class="success">
                            { format!("Firma válida. Registro guardado en {}.", r.saved.as_deref().unwrap_or("…")) }
                        </p>
                        <pre>{ &r.detail }</pre>
                    } else {
                        <p class="error">{ &r.detail }</p>
                    }
                }
                if let Some(e) = &*verify_error { <p class="error">{ e }</p> }
            </div>
        </div>
    }
}
