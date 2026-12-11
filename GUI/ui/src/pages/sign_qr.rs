use wasm_bindgen_futures::spawn_local;
use yew::prelude::*;

use crate::app::Route;
use crate::services::ipc;

#[derive(Properties, PartialEq)]
pub struct SignQrProps {
    pub wallet: String,
    pub message: String,
    pub on_navigate: Callback<Route>,
}

/// Argumentos del comando `qr_static`. Tauri invoca con un objeto JSON, así que
/// el payload va como `{ "text": "..." }` (el plan pasaba un string suelto y
/// habría fallado con «invalid args»).
#[derive(serde::Serialize)]
struct QrArgs {
    text: String,
}

/// Pantalla de firma con QR estático (modelo D, paso 1).
#[function_component(SignQr)]
pub fn sign_qr(props: &SignQrProps) -> Html {
    let qr_data_url = use_state(|| None::<String>);
    let error = use_state(|| None::<String>);

    {
        let qr_data_url = qr_data_url.clone();
        let error = error.clone();
        let payload = serde_json::json!({
            "version": 1,
            "wallet": props.wallet,
            "message": props.message,
        })
        .to_string();

        use_effect_with(payload.clone(), move |payload| {
            let payload = payload.clone();
            spawn_local(async move {
                match ipc::invoke::<QrArgs, String>("qr_static", QrArgs { text: payload }).await {
                    Ok(url) => qr_data_url.set(Some(url)),
                    Err(e) => error.set(Some(e.to_string())),
                }
            });
            || ()
        });
    }

    let on_back = {
        let on_navigate = props.on_navigate.clone();
        Callback::from(move |_: MouseEvent| on_navigate.emit(Route::Sign))
    };

    html! {
        <div class="page">
            <h1>{ "Firmar con QR" }</h1>

            <div class="card">
                <h2 style="margin-top:0">{ "1. Escanea este QR con tu teléfono" }</h2>
                <p class="hint">
                    { "El QR contiene el mensaje a firmar y la wallet. " }
                    { "Llévalo al cold wallet para firmar sin conexión." }
                </p>

                if let Some(url) = &*qr_data_url {
                    <div class="qr-container">
                        <img src={url.clone()} alt="QR para firmar" class="qr-image" />
                    </div>
                }
                if let Some(e) = &*error {
                    <p class="error">{ e }</p>
                }

                <details>
                    <summary>{ "Ver el mensaje y el comando" }</summary>
                    <pre class="mono">{ &props.message }</pre>
                </details>
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ "2. Firma en el cold wallet" }</h2>
                <p class="hint">{ "Ejecuta en el dispositivo cold:" }</p>
                <pre class="mono">{ format!(
                    "qwallet-testnet sign --btq --wallet {} --message {}",
                    shell_quote(&props.wallet),
                    shell_quote(&props.message)
                ) }</pre>
                <p class="hint">
                    { "Copia la firma y la clave pública; se pegan en el paso 3." }
                </p>
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ "3. Verificar la firma" }</h2>
                <button class="btn" onclick={on_back}>{ "Ir a verificar" }</button>
            </div>
        </div>
    }
}

/// Comilla para un shell POSIX: mismo criterio que el backend.
fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}
