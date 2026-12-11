# Simulación de red tetraédrica de 4 canales de comunicación
using Random, Printf

struct Channel
    name::String
    latency_ms::Float64
    reliability::Float64
end

channels = [
    Channel("QR", 500.0, 0.99),
    Channel("NFC", 50.0, 0.95),
    Channel("BLE", 30.0, 0.90),
    Channel("USB", 5.0, 0.999),
]

function simulate_tetrahedral(n_iterations::Int)
    successes = 0
    for _ in 1:n_iterations
        results = [rand() < ch.reliability for ch in channels]
        if count(results) >= 2
            successes += 1
        end
    end
    successes / n_iterations
end

println("Simulación de red tetraédrica (redundancia 2-de-4)")
println("=" ^ 50)
for ch in channels
    @printf("  %s: latencia %.1f ms, fiabilidad %.3f\n",
            ch.name, ch.latency_ms, ch.reliability)
end

rate = simulate_tetrahedral(10_000)
@printf("\nTasa de éxito con redundancia 2-de-4: %.4f\n", rate)
@assert rate > 0.99 "¡La tasa de éxito es demasiado baja!"
println("✓ Simulación tetraédrica exitosa")
