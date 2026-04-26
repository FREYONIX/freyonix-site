# Care-Audit Framework

**KI-gestütztes, audit-zentriertes Dokumentationsprüfungssystem für KMU im Gesundheitswesen**

---

## 🏗️ Architekturprinzipien

| Prinzip | Umsetzung | Compliance-Bezug |
|---------|-----------|------------------|
| 🛡️ **Local-First** | SQLite lokal, keine Cloud für Patientendaten | DSGVO Art. 25, EU AI Act Art. 10 |
| 👤 **Human-in-the-Loop** | Explizite HITL-Overrides bei Gelb/Rot | ISO 42001 A.6, EU AI Act Art. 14 |
| 📉 **Datenminimalismus** | Nur Hashes, keine PII-Speicherung | DSGVO Art. 5(1)(c), ISO 19011 Kap. 5.3 |
| 🔍 **Auditable Transparenz** | Jede Empfehlung mit Quellenangabe (CoT) | EU AI Act Art. 13, ISO 42001 A.9 |
| 🧘 **Burnout-sichere UX** | Max. 2 Maßnahmen pro Prüfschritt, async | Human-Centered AI Design |

---

## 🚀 Quick Start

### Voraussetzungen
- Docker & Docker Compose
- Python 3.11+ (für lokale Entwicklung)

### Installation mit Docker

```bash
# Repository klonen
cd care-audit-framework

# Container starten
docker-compose up -d

# Health Check
curl http://localhost:8000/health

# API Dokumentation öffnen
http://localhost:8000/docs
```

### Lokale Entwicklung

```bash
# Virtuelle Umgebung erstellen
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# oder: .venv\Scripts\activate  # Windows

# Dependencies installieren
pip install -r requirements.txt

# Server starten
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

---

## 📋 API Endpoints

### 1. Sanitization Layer (DSGVO-konforme Anonymisierung)

```bash
POST /api/v1/sanitize
```

Anonymisiert medizinische Dokumente durch Entfernen von PII:
- Namen → `[PAT]`
- Geburtsdaten → `[DAT]`
- Fallnummern → `[KAS]`
- Diagnosen → `[DIAG]`

**Beispiel Request:**
```json
{
  "document_text": "Patient Max Mustermann, geb. 12.05.1965, Fallnr. 2024-001...",
  "document_type": "aufnahme"
}
```

---

### 2. Audit Engine (3 Pattern)

#### Pattern 1: Aufnahmeprüfung
```bash
POST /api/v1/audit/admission
```
Prüft 3-W-Regel: Was? Wann? Warum?

#### Pattern 2: Verlaufsmonitoring
```bash
POST /api/v1/audit/process
```
Überwacht Dokumentationskontinuität (>24h Lücken).

#### Pattern 3: Entlassungs-Audit (Pre-Billing)
```bash
POST /api/v1/audit/pre-discharge
```
DRG-Konsistenzcheck vor Abrechnung.

**Beispiel Request:**
```json
{
  "sanitized_text": "[PAT] wurde am [DAT] aufgenommen mit Diagnose [DIAG]...",
  "pattern": "admission",
  "icd10_codes": ["I21.9"],
  "ops_codes": ["8-980"],
  "pkms_level": 3
}
```

---

### 3. Compliance Report

```bash
GET /api/v1/compliance/report
```

Generiert automatischen Report für externe QM-Audits mit Mapping zu:
- ISO 9001:2015
- ISO/IEC 42001
- ISO 19011
- EU AI Act

---

### 4. HITL Override

```bash
POST /api/v1/hitl/override
```

Dokumentiert menschliche Überstimmung von AI-Empfehlungen.

**Beispiel Request:**
```json
{
  "session_id": "audit-20240101-120000-abc123",
  "finding_id": "finding-xyz789",
  "override_decision": "override_ai",
  "justification": "Medizinische Sondersituation: Patient hatte atypischen Verlauf...",
  "reviewer_id": "user-123",
  "reviewer_role": "arzt"
}
```

---

## 🔐 Datenschutz & Compliance

### DSGVO-Konformität

| Anforderung | Umsetzung |
|-------------|-----------|
| **Art. 5(1)(c) Datenminimalismus** | Nur Hashes gespeichert, keine Rohdaten |
| **Art. 25 Privacy by Design** | Sanitization VOR jeder Verarbeitung |
| **Art. 30 Verzeichnis von Verarbeitungstätigkeiten** | Audit-Trail dokumentiert alle Aktionen |
| **Art. 32 Sicherheit der Verarbeitung** | SHA-256 Hashes, Zugriffskontrolle |

### ISO-Standards Mapping

#### ISO 9001:2015 (Qualitätsmanagement)
- **Kap. 8.1 Prozessansatz**: Audit Pattern Workflow (`app/core/prompt_engine.py`)
- **Kap. 6.1 Risikobasierte Steuerung**: Decision Tree Risk Scaler (`app/core/decision_tree.py`)
- **Kap. 10.2 PDCA-Zyklus**: Audit → Finding → Korrektur → Re-Audit

#### ISO/IEC 42001 (AI Management System)
- **A.5 AI-Policy**: Prompt-Templates mit Quellenangaben (`app/data/prompts.json`)
- **A.6 Human Oversight**: HITL-Override-Mechanismus (`app/routes/hitl.py`)
- **A.7 AI-Lifecycle**: Versionierte Prompt-Templates
- **A.9 Transparenz**: Chain-of-Thought Begründungen

#### ISO 19011 (Audit-Leitfaden)
- **5.1 Integrität**: Unveränderliche Audit Trails
- **5.2 Objektivität**: Quellenbasierte Findings
- **5.3 Vertraulichkeit**: Sanitization Layer (`app/core/sanitization.py`)

#### EU AI Act
- **Art. 10 Daten-Governance**: Sanitization vor AI-Einsatz
- **Art. 13 Transparenz**: Quellenangaben in jedem Finding
- **Art. 14 Human-in-the-Loop**: HITL-Override bei Gelb/Rot
- **Anhang III Hochrisiko**: Medizinische Dokumentation

---

## 🌳 Projektstruktur

```
care-audit-framework/
├── app/
│   ├── __init__.py
│   ├── main.py                 # FastAPI Router, Dependency Injection
│   ├── core/
│   │   ├── __init__.py
│   │   ├── sanitization.py     # PII-Entfernung, Hash-Logik
│   │   ├── prompt_engine.py    # CoT-Loader, Router, HITL-Logik
│   │   ├── compliance_mapper.py # ISO/EU-AI-Act Mapping
│   │   └── decision_tree.py    # Regelbasierte MD/DRG/PKMS Prüfung
│   ├── models/
│   │   ├── __init__.py
│   │   └── schemas.py          # Pydantic v2 Models
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── sanitize.py         # (in main.py integriert)
│   │   ├── audit.py            # (in main.py integriert)
│   │   ├── compliance.py       # (in main.py integriert)
│   │   └── hitl.py             # (in main.py integriert)
│   └── data/
│       └── prompts.json        # 5 Core-Prompts mit CoT-Struktur
├── data/
│   └── audit_trail.db          # SQLite (nur Hashes, keine PII!)
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## 🔍 HITL-Workflow

```
┌─────────────────┐     ┌──────────────┐     ┌─────────────────┐
│  Dokument ein   │ --> │  Sanitize    │ --> │  Audit Engine   │
│  (mit PII)      │     │  (PII entfernen)│   │  (Pattern prüfen)│
└─────────────────┘     └──────────────┘     └─────────────────┘
                                                    │
                                                    v
                                          ┌─────────────────┐
                                          │  Risiko-Stufe   │
                                          │  Grün/Gelb/Rot  │
                                          └─────────────────┘
                                                    │
                    ┌───────────────────────────────┼───────────────────────────────┐
                    │                               │                               │
                    v                               v                               v
            ┌───────────────┐              ┌───────────────┐              ┌───────────────┐
            │  GRÜN (<500€) │              │  GELB         │              │  ROT (>2000€) │
            │  Auto-Freigabe│              │  Review empf. │              │  Blockiert!   │
            │  dokumentiert │              │  HITL optional│              │  HITL Pflicht │
            └───────────────┘              └───────────────┘              └───────────────┘
                                                                                │
                                                                                v
                                                                      ┌─────────────────┐
                                                                      │  HITL Override  │
                                                                      │  (dokumentiert) │
                                                                      │  Hash speichern │
                                                                      └─────────────────┘
```

---

## 📊 Risikostufen

| Stufe | Finanzielles Risiko | Aktion | HITL |
|-------|---------------------|--------|------|
| 🟢 **GRÜN** | <500€ | Automatische Freigabe | Optional |
| 🟡 **GELB** | 500–2000€ | Review empfohlen | Optional, aber dokumentiert |
| 🔴 **ROT** | >2000€ oder DRG-Ablehnung | Abrechnung blockiert | **Pflicht** mit Begründung |

---

## 🧪 Testing

```bash
# Health Check
curl http://localhost:8000/health

# Sanitization testen
curl -X POST http://localhost:8000/api/v1/sanitize \
  -H "Content-Type: application/json" \
  -d '{"document_text": "Patient Max Mustermann, geb. 12.05.1965", "document_type": "aufnahme"}'

# Compliance Report abrufen
curl http://localhost:8000/api/v1/compliance/report

# Prüfregeln anzeigen
curl http://localhost:8000/api/v1/rules
```

---

## ⚠️ Wichtige Hinweise

### Keine Cloud-Speicherung
Dieses System ist explizit als **Local-First/Edge-Architektur** konzipiert. Patientendaten verlassen niemals die lokale Infrastruktur.

### Audit-Trail
Gespeichert werden ausschließlich:
- SHA-256 Hashes der anonymisierten Dokumente
- Platzhalter-Statistiken (Anzahl [PAT], [DAT], etc.)
- Audit-Entscheidungen mit Begründungen
- HITL-Overrides mit gehashter Justifikation

### Produktionsreife
Dies ist ein **Prototyp** für Proof-of-Concept. Für den Produktiveinsatz sind folgende Erweiterungen erforderlich:
- Vollständige Integration mit lokalem LLM (Ollama, LM Studio)
- Datenbank-Migration von SQLite zu PostgreSQL (lokal gehostet)
- Zugriffskontrolle und Authentifizierung (OAuth2/OpenID Connect)
- Backup- und Recovery-Prozesse
- Formale Zertifizierung nach ISO 27001 / ISO 42001

---

## 📄 Lizenz

Dieses Framework dient als Referenzimplementierung für compliant AI im Gesundheitswesen.

---

## 🤝 Support

Für Fragen zur Implementierung oder Compliance-Anpassungen wenden Sie sich an Ihr QM-Team.

**Version:** 1.0.0  
**Letzte Aktualisierung:** 2024
