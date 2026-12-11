//! Tipos compartidos con el backend y catálogo de redes.

use serde::Deserialize;
use yew::prelude::*;
use wasm_bindgen_futures::spawn_local;

use crate::services::ipc;

pub const NETWORKS: [(&str, &str); 4] = [
    ("bitcoin-quantum-testnet", "BTQ testnet"),
    ("bitcoin-testnet4", "Bitcoin testnet4"),
    ("ethereum-sepolia", "Ethereum Sepolia"),
    ("solana-devnet", "Solana Devnet"),
];

#[derive(Clone, PartialEq, Deserialize, Debug)]
pub struct WalletRow {
    pub id: i64,
    pub name: String,
    pub path: String,
    pub created_at: i64,
    pub network: String,
}

#[derive(Clone, PartialEq, Deserialize, Debug)]
pub struct AddressView {
    pub address: String,
    pub network: String,
    pub faucet: Option<String>,
    pub explorer: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize, Debug)]
pub struct BalanceView {
    pub address: String,
    pub amount: String,
    pub raw: String,
}

#[derive(Clone, PartialEq, Deserialize, Debug)]
pub struct PendingIntentView {
    pub path: String,
    pub message: String,
    pub wallet: String,
    pub command: String,
}

#[derive(Clone, PartialEq, Deserialize, Debug)]
pub struct VerifyView {
    pub valid: bool,
    pub detail: String,
    pub saved: Option<String>,
}

pub fn network_label(id: &str) -> &'static str {
    NETWORKS
        .iter()
        .find(|(k, _)| *k == id)
        .map(|(_, v)| *v)
        .unwrap_or("red desconocida")
}

/// Hook: carga la lista de wallets una vez.
#[hook]
pub fn use_wallets() -> UseStateHandle<Vec<WalletRow>> {
    let wallets = use_state(Vec::<WalletRow>::new);
    {
        let wallets = wallets.clone();
        use_effect_with((), move |_| {
            spawn_local(async move {
                if let Ok(w) = ipc::invoke::<(), Vec<WalletRow>>("list_wallets", ()).await {
                    wallets.set(w);
                }
            });
            || ()
        });
    }
    wallets
}

/// Hook: gestiona la selección de wallet sobre una lista ya cargada.
/// Devuelve (ruta seleccionada, callback onchange) listos para un `<select>`.
#[hook]
pub fn use_wallet_selection(wallets: &[WalletRow]) -> (String, Callback<Event>) {
    let selected = use_state(String::new);
    let current = if selected.is_empty() {
        wallets.first().map(|w| w.path.clone()).unwrap_or_default()
    } else {
        (*selected).clone()
    };

    let on_change = {
        let selected = selected.clone();
        Callback::from(move |e: Event| {
            let select: web_sys::HtmlSelectElement = e.target_unchecked_into();
            selected.set(select.value());
        })
    };

    (current, on_change)
}
