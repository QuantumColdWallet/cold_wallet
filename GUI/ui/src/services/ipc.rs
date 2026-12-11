//! Wrapper de `window.__TAURI__.core.invoke`.
//!
//! Requiere `withGlobalTauri: true` en `tauri.conf.json`. No añade ninguna
//! dependencia JavaScript: usa `wasm_bindgen` para acceder al global.

use serde::de::DeserializeOwned;
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn tauri_invoke(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("error del comando: {0}")]
    Command(String),
    #[error("error de deserialización: {0}")]
    Deserialize(String),
}

pub async fn invoke<A, R>(cmd: &str, args: A) -> Result<R, IpcError>
where
    A: Serialize,
    R: DeserializeOwned,
{
    let args_js = serde_wasm_bindgen::to_value(&args)
        .map_err(|e| IpcError::Deserialize(e.to_string()))?;

    let result = tauri_invoke(cmd, args_js)
        .await
        .map_err(|e| IpcError::Command(js_err_to_string(e)))?;

    serde_wasm_bindgen::from_value(result).map_err(|e| IpcError::Deserialize(e.to_string()))
}

fn js_err_to_string(v: JsValue) -> String {
    if let Some(s) = v.as_string() {
        s
    } else {
        format!("{v:?}")
    }
}
