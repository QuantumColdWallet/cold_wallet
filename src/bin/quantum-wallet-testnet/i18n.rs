//! Minimal two-language strings for the interactive mode.
//!
//! The wizard is the first thing a non-expert sees, so it speaks both Spanish
//! and English. `--lang` overrides detection; otherwise `LANG`/`LC_ALL` decide.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Es,
}

impl Lang {
    pub fn from_code(code: &str) -> Option<Lang> {
        match code.to_lowercase().as_str() {
            "en" | "english" | "ingles" | "inglés" => Some(Lang::En),
            "es" | "spanish" | "espanol" | "español" => Some(Lang::Es),
            _ => None,
        }
    }

    /// Falls back to English unless the environment looks Spanish.
    pub fn detect() -> Lang {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(value) = std::env::var(var) {
                if value.to_lowercase().starts_with("es") {
                    return Lang::Es;
                }
            }
        }
        Lang::En
    }
}

pub fn t(lang: Lang, en: &'static str, es: &'static str) -> &'static str {
    match lang {
        Lang::En => en,
        Lang::Es => es,
    }
}
