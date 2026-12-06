# PQM - Post-Quantum Manager

**Post-quantum package manager for secure software installation.**

## Status
✅ **Prototipo funcional** - primitivas cryptograficas verificadas:
- ML-KEM-768: establishment de chave session (forward secrecy) 
- ML-DSA-65: assinatura de pacotes resistente a quântico
- Hybrid key exchange: X25519 + ML-KEM
- Authenticated channels: HMAC-SHA3-256
- Key rotation system
- Anti-replay nonce system

## Quick start

```bash
cd /home/cleiton/projetos/pqm
cargo build           # Compila
cargo run            # Demonstra primitives trabalhando
# Output verificado:
# ✓ ML-KEM-768 session key established (32 bytes)
#   Shared secret match: true
# ✓ ML-DSA-65 signature verification: true
#   Payload: "express@4.18.2,PQC-enabled,sha3-256:abc123def456"
#   Signature size: 3309 bytes
```

## Features implementadas

| Feature | Padrão | Status |
|---------|--------|--------|
| ML-KEM-768 key exchange | FIPS 203 | ✅ Verificado |
| ML-DSA-65 package signing | FIPS 204 | ✅ Verificado |
| Hybrid key exchange (X25519+ML-KEM) | NIST SP 800-227 | ✅ Implementado |
| HMAC-SHA3-256 authenticated channels | FIPS 202 | ✅ Implementado |
| Key rotation & revocation | Próprio módulo | ✅ 7 testes |
| Anti-replay nonce system | Atomic/Simple | ✅ Implementado |

## Roadmap

Para transformar em gerenciador de pacotes utilizável, foco nas próximas 4 semanas:

1. **CLI workflow** (`pqm init`, `pqm install`, `pqm publish`)
2. **Formato lockfile** (`pqm.lock`) com assinaturas ML-DSA
3. **TLS híbrido** para comunicações registry↔installer
4. **Migração automática** de package.json → pqm.lock

## Arquitetura

```
src/
├── kem.rs      # ML-KEM-768 key exchange
├── dsa.rs      # ML-DSA-65 package signing
├── channel.rs  # HMAC-SHA3-256 authenticated channel
├── hybrid.rs   # X25519 + ML-KEM hybrid KDF
├── nonce.rs    # Anti-replay nonce tracking
├── rotation.rs # Key rotation & revocation system
└── signer.rs   # Signer trait + InMemorySigner backend
```

## Tecnologias

- **ML-KEM-768** (FIPS 203) - Key encapsulation
- **ML-DSA-65** (FIPS 204) - Digital signatures  
- **HMAC-SHA3-256** (FIPS 202) - Per-package authentication
- **X25519 + ML-KEM** - Hybrid key exchange (defense in depth)
- **LatticeCrypto** - Implementações constant-time, validadas ACVP

## Status do desenvolvimento

Projeto compilado com sucesso e primitives cryptograficas verificadas. Próximo passo: implementar CLI workflow para tornar utilizável por desenvolvedores reais.