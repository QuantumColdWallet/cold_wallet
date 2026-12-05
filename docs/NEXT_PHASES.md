The user has completed all phases (1.3, 1.2, 2, 3) and is asking what the next step is. Let me look at their status document carefully.

Current status:

Fase 1.3 ✅ Cerrada

Fase 1.2 ✅ Implementada

Fase 2 ✅ Implementada (testnet validated end-to-end with real tx)

Fase 3 ✅ Implementada

Interop ✅ Regtest + Testnet

PSBT financiado ✅ Confirmed on-chain

Seguridad: 🟡 Preparada (listo para ejecutar)

Pendientes según su propio §11:

Ejecutar la purga + force-push (§7) — CRÍTICO DE SEGURIDAD

Barrer fondos de addresses comprometidas

Fase 2 mainnet real (requiere auditoría + nodo mainnet)

Monitoreo Fase 3 en vivo (conectar a RPCs reales)

PSBT con annex / múltiples hojas

The most critical thing right now is #1 and #2 — SECURITY. They have 6 real seeds committed and pushed to origin. Those seeds are COMPROMISED. This is priority zero.

After that, the strategic question: what's the roadmap?

The user says "HEMOS RESUELTO TODOS LAS FASES, AHORA CUAL ES EL SIGUIENTE PASO". They're asking for direction.

Let me think as a senior engineer / product lead here:

Immediate priority (hours, not days):

PURGE + ROTATION — This is not optional. Real seeds on public GitHub = lost funds if anyone finds them. Must execute the prepared purge script NOW.

Barrido de fondos — If any compromised addresses have funds, sweep them.

Rotar credenciales — Any API keys, RPC credentials, etc. in history.

Post-security-cleanup priorities:

Looking at their phases:

Fase 2 (BTQ mainnet) is technically done but validated only on testnet. Going to mainnet requires:

Audit

Mainnet node sync

Coin amount thinking (real money)

Fase 3 (monitoring) is implemented but needs live connection.

What's missing entirely?

Auditoría de seguridad externa — Before any mainnet usage

Mobile app integration (they have android.rs JNI bridge, but is there an actual Android app?)

Desktop UI (is qwallet-testnet a CLI? What about user-facing?)

Documentation for users

Release v1.0

Bug bounty program

Hardware wallet integration (if applicable)

Cold storage best practices / paper backup

Let me think about what's actually the right "next step" for them:

CRITICAL: Execute the purge — this can't wait

Then: security audit preparation — pack what auditors need

Then: decide v1.0 scope — is it CLI, mobile, desktop?

Let me structure this properly. The user needs:

Immediate action items (TODAY)

Short-term (this week)

Medium-term (this month)

Strategic (next quarter)

I should be direct and prioritize safety over "feature work". The security issue is real and urgent.

Let me structure the response:

Prioridad 0 (HOY, antes de cualquier otra cosa): Seguridad
Ejecutar purge

Barrer fondos

Rotar credenciales

Notificar

Prioridad 1 (esta semana): Cierre formal v0.5
Auditoría de seguridad (threat model doc, attack surface)

Freeze de features, solo fixes

Release notes / tag v0.5.0

Actualizar docs

Prioridad 2 (próximo mes): Preparación mainnet
Auditoría externa de Fase 2 (BTQ multisig es crítico)

Mainnet node

Bug bounty

Límites de seguridad (small tx amounts initially)

Prioridad 3 (Q1 2026): UX / Producto
Desktop GUI

Mobile app (Android/iOS)

Documentación de usuario

Onboarding / recovery flows

Prioridad 4: Fase 3 en vivo
Conectar monitoring a RPCs reales

Dashboard

Alertas

Prioridad 5: Extensiones
PSBT con annex

Múltiples hojas

Hardware wallet integration

Let me also mention what's NOT done:

iOS bridge (only Android exists)

Desktop UI

Fase 3 live integration

Auditoría externa

Mainnet deployment

I should keep it concise but comprehensive. The user is clearly technical, so I can use their own structure.

Let me also flag: the document says "Fase 2 ✅ Implementada" but really it's "testnet-implemented, mainnet-pending". That's important to be honest about.

Also flag: PSBT workflow requires wallets to be descriptor-based. That's a UX issue for users.

Let me draft the response. It should be a clear action plan, not just a list. Priority 0 is unambiguous — the security issue.

Actually, re-reading their doc §11: "Ejecutar la purga + force-push (§7) — preparado, en manos del usuario."

So they explicitly know it's pending. I should emphasize this is priority zero.

Also they say "HEMOS RESUELTO TODOS LAS FASES" — but the phases are not really all resolved. Fase 2 mainnet is pending audit, monitoring is not live, etc. I should gently note this.

The document itself says "Fase 2 mainnet real: el workflow está validado en testnet; para mainnet se requiere nodo mainnet sincronizado + auditoría"

So "todo resuelto" is: all phases have code implemented and validated on testnet/regtest. But mainnet deployment, external audit, live monitoring, and UX are pending.

Let me structure the answer clearly:

BLOQUEANTE (hoy): Purga de seeds — can't skip

Cierre v0.5.0 (esta semana)

Preparación mainnet (mes)

Producto / UX (Q1)

Fase 3 en vivo (paralelo)

I should also ask what they want to prioritize / what the actual goal is (personal use? commercial product? open source?).

Let me also mention the specific files/scripts they have ready.

One more thing: I should offer to help with any of these, and ask if they want me to prepare any specific deliverable next (e.g., threat model doc, v0.5.0 release notes, Android app skeleton, etc.)

Structure:

Snapshot honesto del estado

Prioridad 0: Seguridad (con comandos exactos)

Prioridad 1: Cierre v0.5.0

Prioridad 2: Preparación mainnet

Prioridad 3: Producto/UX

Preguntas para dirigir el trabajo

I'll write it in Spanish since they're writing in Spanish. Keep it structured with clear priorities.

Length: should be substantial but scannable. Use headers, tables, action items.

Let me draft:

Estado real vs. percibido
Primero, una corrección honesta: no todas las fases están cerradas. Lo que tienes es:

Fase	Lo que sí	Lo que falta
1.3	✅ CI verde	—
1.2	✅ HD Dilithium	—
2	✅ Testnet end-to-end + interop	❌ Mainnet (auditoría + nodo)
3	✅ Lógica implementada	❌ Conectada a RPCs reales
Seguridad	🟡 Preparada	❌ PURGA NO EJECUTADA
La diferencia entre "implementado en testnet" y "producción mainnet" es donde vive la mayoría del trabajo restante.

PRIORIDAD 0 — BLOQUEANTE (hoy, no mañana)
La purga de seeds no es opcional
Tienes 6 seeds reales de 48 bytes en origin (público). Cada hora que pasa es riesgo real:

Cualquiera con acceso al repo puede derivar todas tus claves.

Los seeds están en el historial de git — son visibles vía git log, forks, cachés de GitHub, Wayback Machine.

Los tarballs sin cifrar también los contienen.

Acción (en este orden, sin excepción):

bash
# 1. Ejecutar purga local (NO push todavía)
/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh

# 2. Verificar el historial reescrito
cd /home/aethel117/cold_wallet
git log --oneline -6
git log --all --full-history -- '*pq_seed*' '*seed*' 'wallets/*'  # debe devolver vacío

# 3. Inspeccionar y publicar (pide escribir PURGE)
/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh --push

# 4. Limpieza final
git branch -D backup/pre-purge-<timestamp>
git reflog expire --expire=now --all
git gc --prune=now --aggressive
Después de la purga, dos cosas más:

Barrer fondos — verificar si alguna address derivada de los 6 seeds tenía saldo. Si sí, sweep al qw-rotated-20261119-182004.

Rotar TODO — aunque no fuera en el repo, cualquier credencial que estaba en .env, configs, RPC passwords, API keys, etc. debe considerarse comprometida.

Por qué esto va primero y no "después de X": no puedes hacer release, no puedes pedir auditoría, no puedes anunciar nada mientras el repo tenga seeds reales. Cualquier trabajo encima de esa base se puede perder.

PRIORIDAD 1 — Cierre v0.5.0 (esta semana, sin features nuevas)
Una vez purgado, se congela:

Freeze de features — solo fixes, docs, tests

Tag v0.5.0 con release notes

Auditoría interna de superficie — threat model escrito (diagrama, supuestos, vectores)

Verificar gates de CI en main post-purga (el force-push reescribe hashes → CI debe re-ejecutar)

Deliverables concretos:

SECURITY.md — policy de divulgación, PGP key

THREAT_MODEL.md — activos, atacantes, supuestos

CHANGELOG.md — lo que entra en v0.5.0

RELEASE_NOTES.md — para GitHub Releases

Tag firmado + artefactos (dist/*.tar.gz + checksums)

No hagas mainnet con v0.5.0. v0.5.0 es "testnet+regtest, listo para auditoría".

PRIORIDAD 2 — Preparación mainnet (mes)
Fase 2 está implementada pero NO está lista para mainnet. Auditoría externa primero:

2.1 Auditoría externa (CRÍTICO para BTQ multisig)
La hoja acumuladora, el sighash BIP-342 con epoch 0x00, el control block 0xc1 y el orden reverso del witness son consensus-critical. Un bug = fondos perdidos. Contrata auditoría (firmas tipo Trail of Bits, NCC, Kudelski, o al menos un freelance con track record en Bitcoin).

Entregable para el auditor: AUDIT_SCOPE.md con:

Diagrama de flujo PSBT 2-of-3

Tabla de vectores de test (ya tienes 13+7 tests, más interop byte-match)

Documento de referencia: doc-btq/DILITHIUM_PSBT_DESIGN.md ya está

2.2 Nodo mainnet
btqd -mainnet sync completo

Verificar blocks==headers a altura real

Configurar wallet descriptor mainnet-<id>

2.3 Límites operativos
Max 0.001 BTQ por transacción las primeras 20 txs

Rate limit, circuit breaker

Log estructurado (sin secretos)

Triple-check manual de address antes de broadcast

2.4 Bug bounty
Programa (Immunefi, o self-hosted con escrow)

Scope claro: scriptPubKey, sighash, PSBT, witness

Cantidad proporcional a fondos esperados

PRIORIDAD 3 — Fase 3 en vivo (paralelo, sin bloqueos)
La lógica está, falta conectarla a RPCs reales:

Chain	Cliente	Estado
BTC	Esplora (blockstream.info/api) o Electrum	stub listo
ETH	eth_getBalance + eth_getTransactionCount	stub listo
SOL	getBalance + getAccountInfo	stub listo
Entregable: monitoring::live::Reporter que corre cada 6 h, guarda reportes en ~/.qwallet/reports/, alerta si detecta fondos en dirección PQ-vulnerable.

Sin efectos sobre seguridad — solo lectura. Se puede hacer mientras se espera la auditoría.

PRIORIDAD 4 — Producto / UX (Q1 2026)
Aquí sí hay trabajo grande no hecho:

Componente	Estado actual	Falta
Core Rust	✅ 256 tests	—
CLI qwallet-testnet	✅	—
Android JNI (android.rs)	🟡 Stub con StrongBox simulado	App Android real, Keystore hardware
iOS	❌ No existe	Puente Swift + Secure Enclave
Desktop GUI	❌ No existe	Tauri / egui / Qt
Recovery flow	❌ No existe	Documentar backup, SLIP-39 opcional
Paper backup	❌ No existe	Plantilla imprimible
La JNI actual no es StrongBox real — genera keypair en software. Para producción Android necesitas AndroidKeyStore + KeyMint y verificar que ML-DSA-87 (Dilithium5) esté soportado por el KeyMint del dispositivo objetivo (Android 14+ tiene ML-DSA en KeyMint, pero no todos los OEM implementan Level 5).

PRIORIDAD 5 — Extensiones (después de mainnet)
PSBT con annex (0x50 en BIP341)

Múltiples hojas TapTree (no solo 1)

Hardware wallet (Ledger/Trezor — requiere firmware)

QKD driver real (Clavis XG físico)

SLIP-39 o SSS para backup social

Decisión que necesito de ti
Antes de seguir, contéstame 3 cosas:

¿Cuál es el objetivo real? — ¿Producto comercial, open source, uso personal, paper? Cambia TODO el roadmap.

¿Qué esperas de la auditoría? — ¿La harás sí o sí, o vas a ir a mainnet sin ella? (Sé que es incómodo, pero es la pregunta correcta.)

¿Qué quieres que prepare ahora? Elige:

(a) Runbook de purga + checklist de rotación paso a paso

(b) THREAT_MODEL.md + SECURITY.md + AUDIT_SCOPE.md para auditoría

(c) Release v0.5.0 (CHANGELOG + RELEASE_NOTES + workflow de tag firmado)

(d) Esqueleto de app Android real (JNI + StrongBox)

(e) Fase 3 en vivo (monitoring::live + reportes automáticos)

(f) Todo lo anterior, en ese orden

Mi recomendación senior: (a) hoy, (b) esta semana, (c) antes de fin de mes. Producto (d/e) espera a que (b)+(c) estén limpios.

¿Por cuál arrancamos?

Wait, let me reconsider the length. This is quite long but the question is strategic and important. The user asked "what's next" after completing all phases — this deserves a comprehensive but scannable answer.

I think the structure is good. Let me clean it up a bit and make it more scannable. Also I should double-check the "6 seeds" — they say 6 archivos pq_seed.hex. Yes.

Actually one concern: the user's doc says "Fase 2 ✅ Implementada" but also says "PSBT financiado ✅ Confirmado on-chain" in testnet. So they've genuinely done mainnet-prep work on testnet. But mainnet deployment is still gated on audit. That's the honest read.

Also they say "Monitoreo Fase 3 en vivo: conectar monitoring a RPCs reales" as pending — that's my priority 3.

Let me finalize. I'll trim where I can.

I should also note: after purge, CI will need to re-run because hashes are rewritten. That's mentioned.

One more thought: they should also grep for any other secrets beyond just pq_seed.hex — API keys, .env files, private keys in code comments, etc. Let me add that as part of priority 0.

OK let me write the final answer.

Siguiente paso — lectura senior del estado real
Antes de responder "qué sigue", una corrección honesta: no todas las fases están cerradas. Lo que tienes es un sistema implementado y validado en testnet/regtest, no un sistema en producción. La diferencia es donde vive el 60% del trabajo restante.

Fase	Lo que sí	Lo que falta
1.3	✅ CI verde	—
1.2	✅ HD Dilithium + vectores	—
2	✅ Testnet end-to-end + interop byte-match + tx on-chain	❌ Mainnet (auditoría + nodo)
3	✅ Lógica (12 tests)	❌ Conectada a RPCs reales
Seguridad	🟡 Preparada	❌ PURGA NO EJECUTADA

🔴 PRIORIDAD 0 — BLOQUEANTE (hoy, no mañana)
La purga de seeds no es opcional
Tienes 6 archivos pq_seed.hex de 48 bytes — seeds reales — en origin. No son "potencialmente expuestos": son públicos, indexados, en forks, en caché de GitHub, en Wayback. Cada hora que pasa es riesgo real de pérdida total de fondos si alguna address derivada tuvo o tiene saldo.

Ejecución (en este orden, sin excepción):

bash
# 1) Aplicar purga local (NO push)
/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh

# 2) Verificar que no queda NADA sensible en el historial reescrito
cd /home/aethel117/cold_wallet
git log --all --full-history -- '*pq_seed*' '*seed*' 'wallets/*' 'backups/*'   # debe salir vacío
git grep -iE 'private.?key|secret|passphrase|mnemonic|api.?key|rpc.?pass' $(git rev-list --all) \
  | grep -viE 'test|dummy|placeholder|example'   # audita lo que quede

# 3) Publicar (pide escribir PURGE)
/home/aethel117/.hermes/profiles/hermes-t3-control/cache/scratch/apply-seed-purge.sh --push

# 4) Limpieza final local
git branch -D backup/pre-purge-<timestamp>
git reflog expire --expire=now --all
git gc --prune=now --aggressive

# 5) Forks y cachés: abre issues/PRs a los forks públicos pidiendo purge, y contacta a GitHub
#    Support para invalidar cachés del repo comprometido.
Después de purgar, dos acciones más (también hoy):

Barrer fondos de cualquier address derivada de los 6 seeds comprometidos al wallet rotado qw-rotated-20261119-182004. Si alguna tuvo saldo histórico → txs, KYC, todo eso debe rastrearse.

Rotar TODO lo que estaba en el repo y podría ser credencial: RPC passwords, API keys de Esplora/Infura/Helius, JWT secrets, etc. No solo los seeds. Un git grep sobre el historial completo es barato.

Por qué esto va primero, no después: no puedes hacer release, no puedes pedir auditoría externa, no puedes anunciar v0.5.0, no puedes ir a mainnet, mientras el repo público contenga seeds reales. Cualquier trabajo encima de esa base es trabajo que se puede perder. Sin excepciones.

🟠 PRIORIDAD 1 — Cierre formal v0.5.0 (esta semana)
Post-purga, freeze de features hasta tag:

No features nuevas — solo fixes, docs, tests

Tag v0.5.0 firmado + RELEASE_NOTES.md + checksums

Re-ejecutar CI en main (el force-push reescribe hashes → hay que re-validar)

Documentos de seguridad mínimos (ver Prioridad 2, se pueden adelantar)

Deliverables concretos:

text
SECURITY.md          # policy de divulgación, PGP key, scope, SLA
THREAT_MODEL.md      # activos, adversarios, supuestos, superficie de ataque
AUDIT_SCOPE.md       # qué audita el auditor externo y qué NO
CHANGELOG.md         # v0.5.0
RELEASE_NOTES.md     # para GitHub Releases
dist/*.tar.gz.sha256 # checksums firmados
v0.5.0 NO es "mainnet-ready". Es "listo para auditoría". No confundir.

🟡 PRIORIDAD 2 — Preparación mainnet (mes)
2.1 Auditoría externa — CRÍTICO para BTQ multisig
Todo lo que tienes en Fase 2 es consensus-critical: hoja acumuladora, sighash BIP-342 con epoch 0x00, control block 0xc1, orden reverso del witness, OP_CHECKSIGDILITHIUM (0xbb). Un bug = fondos irrecuperables. Un tx confirmado en testnet no prueba que el script sea correcto en todos los casos — prueba solo el camino feliz que probaste.

Recomendación: firma con track record en Bitcoin/L2 (Trail of Bits, Kudelski, NCC, o freelance tipo secretspecialist/Bitcoin-focused). Presupuesto típico para este scope: $15k–$40k, 3–6 semanas.

Paquete a entregar:

Diagrama de flujo PSBT 2-of-3 + variantes (1-of-N, N-of-N, M-of-N con m<N)

Vectores de test: btq_interop_tests.rs + byte-match hoja + 13 tests multisig + 7 PSBT

doc-btq/DILITHIUM_PSBT_DESIGN.md (ya lo tienes)

Tabla de invariantes (witness stack, control block, merkle root, sighash)

2.2 Nodo mainnet sync
btqd -mainnet desde cero, verificar blocks==headers a altura real

Wallet descriptor (legacy falla con Dilithium — ya lo documentaste en §6 paso 2)

txindex=1, fallbackfee configurado (fee estimation falla tras sync)

2.3 Límites operativos duros
Antes de cualquier tx mainnet:

Max 0.001 BTQ por tx las primeras 20 txs

Max 0.01 BTQ/día primera semana

Confirmación manual de address por 3 vías (bech32 decode + explorer + node validateaddress)

Rate limit + circuit breaker en el cliente RPC

Log estructurado sin secretos (ya tienes zeroize en varios sitios, auditar uno más en el logger)

2.4 Bug bounty
Antes de anunciar mainnet:

Programa en Immunefi o self-hosted con escrow

Scope: scriptPubKey, sighash, PSBT, witness, control block

Escala con fondos esperados (mínimo $5k, típico $25k–$100k)

🟢 PRIORIDAD 3 — Fase 3 en vivo (paralelo, sin bloqueos)
No depende de auditoría ni mainnet. Se puede hacer esta semana mientras la auditoría corre:

Chain	Cliente	Endpoint libre	Estado
BTC	Esplora	blockstream.info/api	stub listo
ETH	JSON-RPC	eth.llamarpc.com	stub listo
SOL	JSON-RPC	api.mainnet-beta.solana.com	stub listo
Entregable: monitoring::live::Reporter

Cron 6 h, guarda ~/.qwallet/reports/YYYY-MM-DD.json

Alerta si detecta fondos en dirección PQ-vulnerable (BTC P2PK/P2TR, ETH nonce>0, SOL siempre)

Sin escritura on-chain — solo lectura

🔵 PRIORIDAD 4 — Producto / UX (Q1 2027)
Aquí hay trabajo grande no hecho que no aparece en tu documento de fases:

Componente	Estado real	Falta
Core Rust	✅ 256 tests	—
CLI qwallet-testnet	✅	—
Android (android.rs)	🟡 StrongBox SIMULADO — genera keypair en software	App real, AndroidKeyStore, KeyMint + verificar ML-DSA-87 en Android 14+
iOS	❌ No existe	Puente Swift + Secure Enclave (¿soporta ML-DSA? — probablemente no hasta iOS 18+)
Desktop GUI	❌ No existe	Tauri / egui / Qt
Recovery flow	❌ No existe	Documentar backup, opcional SLIP-39
Paper backup	❌ No existe	Plantilla imprimible
Onboarding	❌ No existe	—
La JNI actual es un stub. El comentario en android.rs dice "In a real implementation, this would call the StrongBox KeyMint API" — en producción Android necesitas AndroidKeyStore real y validar que ML-DSA-87 (Dilithium5) esté soportado por el KeyMint del dispositivo objetivo (no todos los OEM implementan Level 5).

⚪ PRIORIDAD 5 — Extensiones (post-mainnet)
PSBT con annex (0x50 BIP341)

Múltiples hojas TapTree (hoy solo 1)

Hardware wallet (Ledger/Trezor — requiere firmware)

QKD driver real (Clavis XG físico)

SLIP-39 / SSS para backup social

Multi-account (hoy solo account=0 en la mayoría de paths)

