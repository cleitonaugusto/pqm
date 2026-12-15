# PQM - Post-Quantum Manager

## Roadmap - Strategic Positioning: Compliance-Ready PQC for Enterprises

### 🎯 Strategic Positioning (Elevator Pitch)

**PQM is not trying to replace npm.** That battle is unwinnable with 1 trillion downloads and 2M+ packages.

**PQM's winning position:** *"Mandatory post-quantum cryptography for npm compliance - ready for NSA CNSA 2.0 (2027 deadline), with audit-ready lockfiles and key rotation systems that enterprises can show to regulators."*

This creates a **new category** instead of fighting in a saturated one.

---

### 🏢 Beachhead Markets (First 3-6 Months)

Don't try to sell to everyone. Start with who **has the problem and budget**:

| Segment | Why They Buy | Decision Maker | Approach |
|---------|-------------|----------------|----------|
| **Regulated Enterprises** (banks, health, defense) | NSA CNSA 2.0 mandate, audit requirements, quantum risk | CISO, Compliance Officer | **Direct** - speak their language (compliance, risk, mandates) |
| **Tech Companies de-risking** | Want to be "quantum-ready" before it's mandatory | CTO, Security Team | **Product-qualified leads** - demo the compliance features |
| **Government Agencies** | Public procurement requires compliance | Procurement Officers | **Government sales cycle** - longer, but high value |
| **Open Source Maintainers** | Signal security to users, differentiate | Maintainers, Foundations | **Community-first** - open core model, free CLI |

**Don't waste time on:** Individual developers who just want "faster installs". They stay with npm/snpm.

---

### 💰 Business Model: Open Core

| Tier | Features | Pricing |
|------|----------|-----------|
| **Free (CLI)** | `init`, `install`, `publish`, `verify`, `hybrid`, basic lockfile | MIT license, GitHub, community |
| **Pro (Enterprise)** | Compliance reports, audit logs, migration tools, key rotation policies, DSSE attestation validation, priority support | Monthly per-org, sales-led |
| **Enterprise+** | SOC 2 reports, FedRAMP-ready templates, custom key policies, dedicated support, on-premise | Annual contract, large enterprises |

**Revenue goal:** Not "millions of downloads" - **3-5 enterprise pilots in first 6 months = sustainable business**.

---

### 📅 Phase 1: Validation (Current - Weeks 1-4) *[AGORA]*

**Goal:** Validate that enterprises care about the problem and will talk to us.

| Deliverable | Status |
|-------------|--------|
| ✅ CLI workflow (init/publish/verify/install/rotate-key/keys/compliance-report/hybrid) | **Real cryptography, end-to-end tested** |
| ✅ Cryptographic primitives (ML-KEM-1024 + ML-DSA-87, NIST Category 5) | **Verified via cargo test** |
| ✅ Lockfile format `pqm.lock/v1` with ML-DSA-87 + SHA3-256 + pinned key fingerprints | **Defined and tested** |
| ✅ SLH-DSA root of trust + hash-chained key log (no classical algorithm in the trust chain) | **Differentiator** |
| ✅ 70 tests (52 unit, 11 CLI end-to-end, 7 doctests) + CI on stable and MSRV | **Quality gate** |
| 🎯 **Key metric:** 3-5 enterprise conversations about compliance needs | **Next step** |

**Weekly objectives:**
- Week 1: Finish current features, prepare demo script
- Week 2: Reach out to 3-5 target enterprises (banks, health tech, gov contractors)
- Week 3: Show demo, collect feedback on "what would make you pay for this?"
- Week 4: Decide open core feature set based on feedback

**Success = enterprises saying "we need this for compliance", not "cool tool"**.

---

### 🛡️ Phase 2: Compliance Features (Weeks 5-8)

**Goal:** Build the features that enterprises actually need for audit/compliance.

| Feature | Why It Matters | Implementation |
|---------|---------------|----------------|
| **Compliance reports** | CISOs need PDF/JSON reports for auditors | Generate from pqm.lock data |
| **Audit logs** | Track who installed what, when, with which keys | Append-only log in .pqm/ directory |
| **Key rotation policies** | Mandated by compliance frameworks | Configurable min-age, key versioning in lockfile |
| **DSSE attestation validation** | Prove package provenance to regulators | Validate signature chains from registry |
| **Min-release-age policy** | Prevents zero-day package uploads | Configurable days in pqm.lock |
| **Migration tool `pqm migrate`** | Enterprises have existing npm projects | Convert package.json → pqm.lock with retention |

**Success metric:** "Our auditors can verify package authenticity in 2 days instead of 2 weeks."

---

### 🌐 Phase 3: Ecosystem & Partnerships (Weeks 9-12)

**Goal:** Credibility through partnerships and integrations.

| Partnership | Value |
|-------------|-------|
| **Security audit firms** (NCC Group, Cure53) | "Independently tested PQC workflow" |
| **NIST/standards bodies** | Alignment with FIPS 203/204 referenced |
| **GitHub Marketplace** | Discoverability for enterprise buyers |
| **Compliance consultancies** | Channel to reach CISOs |
| **Container security scanners** | Integrate with tools like Trivy, Grype |

**Success metric:** 1-2 co-marketing partnerships that open doors to target enterprises.

---

### 🚀 Phase 4: Revenue & Growth (Months 4-6)

**Goal:** Convert pilots to paying customers.

| Motion | Description |
|--------|-------------|
| **Pilot → Paid** | Free 30-day trial → compliance report feature unlock |
| **Self-serve Pro** | Credit card → monthly subscription for Pro tier |
| **Sales-assisted** | For enterprises > $50K ARR, custom contract |
| **Reference customers** | 3 companies publicly say "PQM helped our compliance" |

**Revenue target:** $15K-$50K MRR by month 6 (not millions - just 3-5 serious enterprises).

---

### 📊 Success Metrics That Matter (Not Vanity)

| ❌ Wrong (Vanity) | ✅ Right (Business) |
|-------------------|----------------------|
| "1M downloads" | "5 enterprises in pilot" |
| "More stars than competitors" | "PQM-Certified packages in the wild" |
| "Faster than npm" | "Time to compliance audit: 2 weeks → 2 days" |
| "Trillion npm downloads" | "Enterprises can show regulators PQC compliance" |

**PQM wins when:** CISOs can tell their board "our npm packages are quantum-resistant and auditable", not when more developers install the manager.

---

### 🛤️ Strategic Roadmap Timeline

| Mês | Foco Principal | Entregável Chave |
|-----|----------------|------------------|
| **1** | **Validação** | CLI completo + pqm.lock + 3-5 conversations target |
| **2** | **Feedback → Features** | Compliant reports prototype + feature list open core |
| **3** | **Primeiro piloto** | 1 enterprise a bordo + roadmap validado |
| **4** | **Open core definition** | Documento free vs paid features |
| **5** | **Sales motion** | First paid enterprise contract |
| **6** | **MRR $15K-50K** | Business validated, roadmap para Série A ou bootstrap |

---

### 💡 Lições Aprendidas (Do Market Research)

1. **Não tente "matar o npm"** - não dá para competir com 1 trilhão de downloads e 2M+ pacotes. **Crie uma nova categoria** em vez disso.

2. **Venda compliance, não tecnologia** - CISOs e compliance officers compram risco mitigation, não "cool crypto". Fale a linguagem deles.

3. **Modelo open core funciona** - CLI gratuito constrói comunidade e mindshare; features enterprise pagam as contas. Não tente ser "tudo para todos de graça".

4. **Praia de ataque certa** - Enterprises reguladas têm orçamento e autoridade para mudar. Devs individuais não. Segmente corretamente.

5. **Métricas erradas matam negócios** - Não meça downloads meça pilots, compliance relatórios, receita de enterprises. O que importa para o negócio, não para o ego.

---

### ✅ Status Atual (December 2026)

**Concluído (Fase 1):**
- ✅ CLI workflow: `init`, `publish`, `verify`, `install`, `rotate-key`, `keys`, `compliance-report`, `hybrid`
- ✅ Primitivas criptográficas: ML-KEM-1024 + ML-DSA-87 verificadas e testadas
- ✅ Roadmap 4 fases reestruturado com posição estratégica
- ✅ Documentação: README.md + ROADMAP.md atualizados com positioning estratégico
- ✅ 70 testes passando (unitários, end-to-end do CLI e doctests) + CI
- ✅ Relatórios de compliance que re-verificam cada pacote (`pqm compliance-report`)
- ✅ Audit log append-only e rotação/revogação de chaves
- ✅ **Raiz de confiança SLH-DSA (FIPS 205) + log de chaves encadeado por hash**: instaladores
  verificam pacotes com apenas a impressão digital da raiz (`pqm verify --trust --root`)

**Próximos (Fase 2 - Compliance Features):**
- 🔄 Políticas de rotação (idade mínima/máxima de chave)
- 🔄 Testemunhas (witnesses) que co-assinam o head do log, contra ataques de congelamento
- 🔄 `pqm-hybrid-v2`: combinador que vincula ciphertext e chaves públicas (estilo X-Wing)
- 🔄 Co-assinatura Ed25519 opcional e chaves cifradas em repouso
- 🔄 Envelope DSSE/in-toto para interoperar com SLSA
- 🔄 DSSE attestation validation
- 🔄 Migração `pqm migrate` de package.json

**Posicionamento:** PQM é a **referência em package managers com PQC obrigatório para compliance regulatório**, não "o próximo npm". Mercado: enterprises reguladas que precisam atender mandatos NSA CNSA 2.0 (2027). Modelo: open core - CLI gratuito + features enterprise pagas.

---

### 📞 Próximos Passos Imediatos

| Tarefa | Dono | Prazo |
|--------|------|-------|
| Preparar demo script para 3 empresas target | [Próximo dono] | Semana 1 |
| Identificar 5 enterprises reguladas para contato | [Próximo dono] | Semana 1 |
| Definir features open core (free vs paid) | [Próximo dono] | Semana 2 |
| First outreach a CISOs/compliance officers | [Próximo dono] | Semana 3 |
| Coletar feedback e iterar product roadmap | [Contínuo] | Ongoing |

---

*Para contribuir ou discussão sobre positioning, visite as discussions no GitHub.*