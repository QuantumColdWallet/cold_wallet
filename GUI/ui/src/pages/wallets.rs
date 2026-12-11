use wasm_bindgen_futures::spawn_local;
use web_sys::{HtmlInputElement, HtmlSelectElement};
use yew::prelude::*;

use crate::services::ipc;
use crate::types::{network_label, WalletRow, NETWORKS};

#[derive(serde::Serialize)]
struct CreateArgs {
    name: String,
    network: String,
}

#[derive(serde::Serialize)]
struct ImportArgs {
    name: String,
    /// Tauri recibe los argumentos snake_case del backend como camelCase.
    #[serde(rename = "seedHex")]
    seed_hex: String,
    network: String,
}

#[function_component(Wallets)]
pub fn wallets() -> Html {
    let list = use_state(Vec::<WalletRow>::new);
    let reload = use_state(|| 0u32);
    let name = use_state(String::new);
    let network = use_state(|| NETWORKS[0].0.to_string());
    let busy = use_state(|| false);
    let message = use_state(|| None::<String>);
    let error = use_state(|| None::<String>);

    // Import de una seed existente (la seed solo vive en el estado del
    // formulario mientras se envía; nunca se persiste en la GUI).
    let import_name = use_state(String::new);
    let import_seed = use_state(String::new);
    let import_network = use_state(|| NETWORKS[0].0.to_string());
    let import_busy = use_state(|| false);
    let import_message = use_state(|| None::<String>);
    let import_error = use_state(|| None::<String>);

    {
        let list = list.clone();
        let reload_value = *reload;
        use_effect_with(reload_value, move |_| {
            spawn_local(async move {
                if let Ok(rows) = ipc::invoke::<(), Vec<WalletRow>>("list_wallets", ()).await {
                    list.set(rows);
                }
            });
            || ()
        });
    }

    let on_name = {
        let name = name.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            name.set(input.value());
        })
    };

    let on_network = {
        let network = network.clone();
        Callback::from(move |e: Event| {
            let select: HtmlSelectElement = e.target_unchecked_into();
            network.set(select.value());
        })
    };

    let on_create = {
        let name = name.clone();
        let network = network.clone();
        let busy = busy.clone();
        let message = message.clone();
        let error = error.clone();
        let reload = reload.clone();
        Callback::from(move |_: MouseEvent| {
            if *busy {
                return;
            }
            let wallet_name = (*name).trim().to_string();
            if wallet_name.is_empty() {
                error.set(Some("escribe un nombre".into()));
                return;
            }
            busy.set(true);
            message.set(None);
            error.set(None);

            let args = CreateArgs {
                name: wallet_name,
                network: (*network).clone(),
            };
            let busy = busy.clone();
            let message = message.clone();
            let error = error.clone();
            let reload = reload.clone();
            let name_handle = name.clone();
            spawn_local(async move {
                match ipc::invoke::<CreateArgs, WalletRow>("create_wallet", args).await {
                    Ok(w) => {
                        message.set(Some(format!("Wallet «{}» creada", w.name)));
                        name_handle.set(String::new());
                        reload.set(*reload + 1);
                    }
                    Err(e) => error.set(Some(e.to_string())),
                }
                busy.set(false);
            });
        })
    };

    let on_import_name = {
        let import_name = import_name.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            import_name.set(input.value());
        })
    };

    let on_import_seed = {
        let import_seed = import_seed.clone();
        Callback::from(move |e: InputEvent| {
            let input: HtmlInputElement = e.target_unchecked_into();
            import_seed.set(input.value());
        })
    };

    let on_import_network = {
        let import_network = import_network.clone();
        Callback::from(move |e: Event| {
            let select: HtmlSelectElement = e.target_unchecked_into();
            import_network.set(select.value());
        })
    };

    let on_import = {
        let import_name = import_name.clone();
        let import_seed = import_seed.clone();
        let import_network = import_network.clone();
        let import_busy = import_busy.clone();
        let import_message = import_message.clone();
        let import_error = import_error.clone();
        let reload = reload.clone();
        Callback::from(move |_: MouseEvent| {
            if *import_busy {
                return;
            }
            let wallet_name = (*import_name).trim().to_string();
            if wallet_name.is_empty() {
                import_error.set(Some("escribe un nombre".into()));
                return;
            }
            let args = ImportArgs {
                name: wallet_name,
                seed_hex: (*import_seed).clone(),
                network: (*import_network).clone(),
            };

            import_busy.set(true);
            import_message.set(None);
            import_error.set(None);

            let import_busy = import_busy.clone();
            let import_message = import_message.clone();
            let import_error = import_error.clone();
            let reload = reload.clone();
            let import_seed = import_seed.clone();
            let import_name = import_name.clone();
            spawn_local(async move {
                match ipc::invoke::<ImportArgs, WalletRow>("import_wallet", args).await {
                    Ok(w) => {
                        // La seed deja el estado en cuanto el sidecar la consume.
                        import_seed.set(String::new());
                        import_name.set(String::new());
                        import_message.set(Some(format!("Wallet «{}» importada", w.name)));
                        reload.set(*reload + 1);
                    }
                    Err(e) => import_error.set(Some(e.to_string())),
                }
                import_busy.set(false);
            });
        })
    };

    html! {
        <div class="page">
            <h1>{ "Wallets" }</h1>

            <div class="card">
                <h2 style="margin-top:0">{ "Crear wallet" }</h2>
                <div class="row">
                    <input type="text" placeholder="nombre (a-z, 0-9, - y _)"
                           value={(*name).clone()} oninput={on_name} />
                    <select onchange={on_network} value={(*network).clone()}>
                        { for NETWORKS.iter().map(|(id, label)| html! {
                            <option value={*id}>{ *label }</option>
                        }) }
                    </select>
                    <button class="btn" onclick={on_create} disabled={*busy}>
                        { if *busy { "Creando…" } else { "Crear" } }
                    </button>
                </div>
                <p class="muted">
                    { "La seed la genera el binario en el directorio de datos de la app. " }
                    { "No se muestra ni se envía a la UI." }
                </p>
                if let Some(m) = &*message { <p class="success">{ m }</p> }
                if let Some(e) = &*error { <p class="error">{ e }</p> }
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ "Importar desde seed" }</h2>
                <p class="muted">
                    { "Restaura una wallet a partir de su seed hex (96 caracteres = 48 bytes). " }
                    { "La seed se envía por stdin al binario y no se guarda en la GUI ni en la base de datos." }
                </p>
                <div class="row">
                    <input type="text" placeholder="nombre (a-z, 0-9, - y _)"
                           value={(*import_name).clone()} oninput={on_import_name} />
                    <input type="password" class="seed" placeholder="seed hex (96 caracteres)"
                           autocomplete="off" spellcheck="false"
                           value={(*import_seed).clone()} oninput={on_import_seed} />
                    <select onchange={on_import_network} value={(*import_network).clone()}>
                        { for NETWORKS.iter().map(|(id, label)| html! {
                            <option value={*id}>{ *label }</option>
                        }) }
                    </select>
                    <button class="btn" onclick={on_import}
                            disabled={*import_busy
                                || import_name.trim().is_empty()
                                || import_seed.len() != 96}>
                        { if *import_busy { "Importando…" } else { "Importar" } }
                    </button>
                </div>
                if let Some(m) = &*import_message { <p class="success">{ m }</p> }
                if let Some(e) = &*import_error { <p class="error">{ e }</p> }
            </div>

            <div class="card">
                <h2 style="margin-top:0">{ format!("Registradas ({})", list.len()) }</h2>
                if list.is_empty() {
                    <p class="muted">{ "No hay wallets todavía." }</p>
                } else {
                    <table>
                        <thead>
                            <tr>
                                <th>{ "Nombre" }</th>
                                <th>{ "Red" }</th>
                                <th>{ "Ruta" }</th>
                            </tr>
                        </thead>
                        <tbody>
                            { for list.iter().map(|w| html! {
                                <tr key={w.id}>
                                    <td>{ &w.name }</td>
                                    <td>{ network_label(&w.network) }</td>
                                    <td class="mono">{ &w.path }</td>
                                </tr>
                            }) }
                        </tbody>
                    </table>
                }
            </div>
        </div>
    }
}
