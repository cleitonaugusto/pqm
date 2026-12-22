# CFP tracker — venues para pqm / pós-quântico supply chain

Verificado em 2026-12-21. Datas mudam; reconferir no site oficial antes de agir.

## Imediato (sem prazo)
- **IACR ePrint** (eprint.iacr.org) e **arXiv cs.CR** — SEM deadline, publica quando quiser.
  Rascunho pronto: `docs/paper/eprint-draft.md`. Este é o movimento agora: vira a
  credencial citável que se leva pros CFPs do próximo ciclo.

## Fechados (perdemos o ciclo de início de 2027 — estamos em fim de dez/2026)
- **Real World Crypto 2027** (Seattle, 5–7/abr/2027): talks fecharam 15/out/2026. [FECHADO]
- **FOSDEM 2027** (Bruxelas, 30–31/jan/2027): Security devroom fechou CfP em 01/dez/2026. [FECHADO]
- **PQCrypto 2027** (Waterloo, 12–14/mai/2027): papers fecharam 17–24/nov/2026. [FECHADO]

## Alvos futuros (ainda vão abrir — mirar com o ePrint já na mão)
- **RustConf 2027**: CfP costuma abrir na primavera (hemisfério norte) p/ con em set. VIGIAR.
- **NIST 7th PQC Standardization Conference (2027)**: csrc.nist.gov/Events/2027 — altíssimo
  prestígio e on-topic. VIGIAR abertura/participação.
- **Open Source Summit NA / SupplyChainSecurityCon 2027** (Linux Foundation): CfP geralmente
  abre no inverno/primavera p/ con no verão. Encaixe forte (supply chain + DSSE/SLSA). VIGIAR.
- **USENIX Security 2027 / IEEE S&P 2027**: ciclos acadêmicos com múltiplos deadlines; pesado,
  só se o ePrint evoluir p/ paper com avaliação. Opcional.
- **Próximo ciclo**: RWC 2028, FOSDEM 2028, PQCrypto 2028 — abrem no 2º semestre de 2027.

## Abstract-base (reaproveitar do ePrint)
Título: "A Hash-Based Root of Trust for Post-Quantum Software Supply-Chain Signing".
Pitch de 2 frases: assinatura de pacote é longeva e cai no pós-quântico; trocar o algoritmo
é metade. A outra metade é gestão de chaves sem reintroduzir hipótese clássica — raiz
SLH-DSA assinando um key log encadeado por hash, chaves ML-DSA-87 operacionais, âncora de
32 bytes, recuperação que sobrevive a quebra do reticulado. Construído sobre RustCrypto.
Enquadramento sempre humilde: modelo + interop, buscando revisão; não auditado.

## Kit de submissão pronto
Propostas prontas (3 versões, uma por audiência: RustConf / NIST PQC / OSS-SupplyChainSecurityCon)
em `docs/cfp-submission-kit.md`. Reconferir formato e limites no site oficial quando o CFP abrir,
colar a URL do ePrint, preencher o bio. Submissão é ação do usuário (conta + submit final).
