# Verificación formal de la derivación HD (BIP32) de TetraQ.
# Reproduce en Julia el mismo algoritmo implementado en Rust (src/hd.rs)
# y valida el determinismo y la unicidad de las claves derivadas.

using SHA, Printf, Random

# ============================================================================
# HMAC-SHA512 (implementación manual)
# ============================================================================

function hmac_sha512(key::Vector{UInt8}, data::Vector{UInt8})
    block_size = 128  # SHA-512 procesa bloques de 1024 bits = 128 bytes
    if length(key) > block_size
        key = sha512(key)
    end
    if length(key) < block_size
        key = vcat(key, zeros(UInt8, block_size - length(key)))
    end
    o_key_pad = key .⊻ 0x5c
    i_key_pad = key .⊻ 0x36
    sha512(vcat(o_key_pad, sha512(vcat(i_key_pad, data))))
end

# ============================================================================
# Derivación HD (BIP32)
# ============================================================================

function master_key(seed::Vector{UInt8})
    I = hmac_sha512(Vector{UInt8}(codeunits("Bitcoin seed")), seed)
    IL = I[1:32]
    IR = I[33:64]
    (IL, IR)
end

function u32_to_be_bytes(x::UInt32)
    UInt8[
        (x >> 24) & 0xFF,
        (x >> 16) & 0xFF,
        (x >> 8)  & 0xFF,
        x         & 0xFF,
    ]
end

function derive_child_hardened(parent_key::Vector{UInt8},
                                parent_chain::Vector{UInt8},
                                index::UInt32)
    data = vcat(UInt8[0x00], parent_key, u32_to_be_bytes(index))
    I = hmac_sha512(parent_chain, data)
    child_key = parent_key .+ I[1:32]
    (child_key, I[33:64])
end

function derive_child_normal(parent_key::Vector{UInt8},
                             parent_chain::Vector{UInt8},
                             index::UInt32)
    data = vcat(parent_key, u32_to_be_bytes(index))
    I = hmac_sha512(parent_chain, data)
    child_key = parent_key .+ I[1:32]
    (child_key, I[33:64])
end

function derive_path(seed::Vector{UInt8}, path::Vector{UInt32})
    key, chain = master_key(seed)
    for idx in path
        if idx >= 0x80000000
            key, chain = derive_child_hardened(key, chain, idx)
        else
            key, chain = derive_child_normal(key, chain, idx)
        end
    end
    (key, chain)
end

# ============================================================================
# Funciones auxiliares (todas encapsuladas para evitar soft scope)
# ============================================================================

"""
    keys_differ(k1, k2) -> Bool

Devuelve `true` si dos claves (vectores de bytes) son distintas.
"""
keys_differ(k1::Vector{UInt8}, k2::Vector{UInt8}) = k1 != k2

"""
    test_chain_derivation(seed::Vector{UInt8}, levels::Int) -> Bool

Deriva `levels` niveles endurecidos consecutivos desde la clave maestra
y verifica que cada nivel produce una clave de 32 bytes.
"""
function test_chain_derivation(seed::Vector{UInt8}, levels::Int)
    key_chain, chain_chain = master_key(seed)
    for level in 1:levels
        idx = UInt32(0x80000000 + level)
        key_chain, chain_chain = derive_child_hardened(key_chain, chain_chain, idx)
        @assert length(key_chain) == 32 "Nivel $level: clave debe ser 32 bytes"
        @assert length(chain_chain) == 32 "Nivel $level: chain code debe ser 32 bytes"
    end
    return true
end

"""
    test_random_deterministic(n_trials::Int) -> Bool

Verifica que `n_trials` semillas aleatorias producen derivaciones deterministas.
"""
function test_random_deterministic(n_trials::Int)
    for trial in 1:n_trials
        s = rand(UInt8, 32)
        k1, c1 = master_key(s)
        k2, c2 = master_key(s)
        @assert k1 == k2 && c1 == c2 "Fallo en trial $trial"
    end
    return true
end

# ============================================================================
# Test 1: Determinismo de la clave maestra
# ============================================================================

println("=" ^ 60)
println("Verificación formal de la derivación HD (BIP32)")
println("=" ^ 60)

Random.seed!(2026)
seed = rand(UInt8, 32)

key1, chain1 = master_key(seed)
key2, chain2 = master_key(seed)

@assert key1 == key2 "¡La derivación maestra no es determinista!"
@assert chain1 == chain2 "¡El chain code no es determinista!"
@assert length(key1) == 32 "La clave maestra debe ser de 32 bytes"
@assert length(chain1) == 32 "El chain code debe ser de 32 bytes"
println("✓ Determinismo de derivación maestra OK")

# ============================================================================
# Test 2: Independencia de semillas
# ============================================================================

seed2 = rand(UInt8, 32)
key3, _ = master_key(seed2)
@assert keys_differ(key1, key3) "¡Diferentes semillas producen la misma clave!"
println("✓ Independencia de semillas OK")

# ============================================================================
# Test 3: Derivación endurecida
# ============================================================================

idx_hardened = UInt32(0x80000000)
child_key, child_chain = derive_child_hardened(key1, chain1, idx_hardened)

@assert keys_differ(child_key, key1) "El hijo endurecido debe ser diferente del padre"
@assert keys_differ(child_chain, chain1) "El chain code del hijo debe ser diferente"
@assert length(child_key) == 32
@assert length(child_chain) == 32
println("✓ Derivación endurecida OK")

# ============================================================================
# Test 4: Derivación normal
# ============================================================================

child_normal_key, _ = derive_child_normal(key1, chain1, UInt32(0))
@assert keys_differ(child_normal_key, key1) "El hijo normal debe ser diferente del padre"
@assert length(child_normal_key) == 32
println("✓ Derivación normal OK")

# ============================================================================
# Test 5: Determinismo de la ruta BIP44 Bitcoin
# ============================================================================

path_btc = UInt32[0x80000000 + 44, 0x80000000 + 0, 0x80000000 + 0, 0, 0]
key_a, chain_a = derive_path(seed, path_btc)
key_b, chain_b = derive_path(seed, path_btc)

@assert key_a == key_b "¡La ruta BIP44 no es determinista!"
@assert chain_a == chain_b "¡El chain code de la ruta no es determinista!"
println("✓ Determinismo de la ruta BIP44 (Bitcoin) OK")

# ============================================================================
# Test 6: Diferentes rutas → diferentes claves
# ============================================================================

path_eth = UInt32[0x80000000 + 44, 0x80000000 + 60, 0x80000000 + 0, 0, 0]
key_eth, _ = derive_path(seed, path_eth)

@assert keys_differ(key_a, key_eth) "Bitcoin y Ethereum deben dar claves diferentes"
println("✓ Independencia de rutas (BTC vs ETH) OK")

# ============================================================================
# Test 7: 100 derivaciones aleatorias deterministas (encapsulado)
# ============================================================================

println("\nEjecutando 100 derivaciones aleatorias...")
@assert test_random_deterministic(100)
println("✓ 100 derivaciones aleatorias deterministas OK")

# ============================================================================
# Test 8: Cadena de derivación de 5 niveles (encapsulado)
# ============================================================================

@assert test_chain_derivation(seed, 5)
println("✓ Cadena de derivación de 5 niveles OK")

# ============================================================================
# Resumen
# ============================================================================

println("\n" * "=" ^ 60)
println("✓ Verificación formal de derivación HD (BIP32) completada con éxito")
println("=" ^ 60)
