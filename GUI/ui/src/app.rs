use yew::prelude::*;

use crate::pages::addresses::Addresses;
use crate::pages::balance::Balance;
use crate::pages::home::Home;
use crate::pages::monitor::Monitor;
use crate::pages::sign::Sign;
use crate::pages::sign_qr::SignQr;
use crate::pages::wallets::Wallets;

#[derive(Clone, PartialEq)]
pub enum Route {
    Home,
    Wallets,
    Addresses,
    Balance,
    Sign,
    /// Firmar con QR: lleva el contexto de la intención preparada.
    SignQr {
        wallet: String,
        message: String,
    },
    Monitor,
}

impl Route {
    fn label(&self) -> &'static str {
        match self {
            Route::Home => "Inicio",
            Route::Wallets => "Wallets",
            Route::Addresses => "Direcciones",
            Route::Balance => "Balance",
            Route::Sign => "Firma",
            Route::SignQr { .. } => "Firma QR",
            Route::Monitor => "Monitor PQ",
        }
    }
}

const ROUTES: [Route; 6] = [
    Route::Home,
    Route::Wallets,
    Route::Addresses,
    Route::Balance,
    Route::Sign,
    Route::Monitor,
];

#[function_component(App)]
pub fn app() -> Html {
    let route = use_state(|| Route::Home);

    let on_navigate = {
        let route = route.clone();
        Callback::from(move |target: Route| route.set(target))
    };

    let nav = ROUTES
        .iter()
        .map(|r| {
            let target = r.clone();
            let active = *route == target;
            let onclick = {
                let route = route.clone();
                let target = target.clone();
                Callback::from(move |_| route.set(target.clone()))
            };
            html! {
                <button class={classes!(active.then_some("active"))} {onclick}>
                    { target.label() }
                </button>
            }
        })
        .collect::<Html>();

    html! {
        <div class="app">
            <nav class="nav">
                <div class="brand">
                    { "Quantum Cold Wallet" }
                    <span>{ "GUI 0.1.0 · testnet" }</span>
                </div>
                { nav }
            </nav>
            <main class="main">
                { match &*route {
                    Route::Home => html! { <Home /> },
                    Route::Wallets => html! { <Wallets /> },
                    Route::Addresses => html! { <Addresses /> },
                    Route::Balance => html! { <Balance /> },
                    Route::Sign => html! { <Sign on_navigate={on_navigate.clone()} /> },
                    Route::SignQr { wallet, message } => html! {
                        <SignQr
                            wallet={wallet.clone()}
                            message={message.clone()}
                            on_navigate={on_navigate.clone()}
                        />
                    },
                    Route::Monitor => html! { <Monitor /> },
                }}
            </main>
        </div>
    }
}
