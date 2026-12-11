mod app;
mod pages;
mod services;
mod types;

use app::App;

fn main() {
    yew::Renderer::<App>::new().render();
}
