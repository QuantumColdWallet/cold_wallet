// build.rs
fn main() {
    // Esto es necesario para compilar la librería para Android.
    // Cargo usará automáticamente el NDK si está configurado.
    println!("cargo:rerun-if-changed=build.rs");

    // Aquí se podrían añadir pasos específicos si se necesita compilar
    // código C o C++ adicional.
}
