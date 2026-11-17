# Genera vectores de prueba para el módulo Rust de Shamir
using SHA

secret = rand(UInt8, 48)
shares = ... # Implementar misma lógica o llamar a Rust vía FFI

println("// Vector de prueba generado por Julia")
println("const SECRET: [u8; 48] = $(repr(secret));")
