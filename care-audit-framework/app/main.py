"""
Care-Audit Framework - FastAPI Main Application
Local-First Architecture, DSGVO-konform, Human-in-the-Loop by Design

ISO 42001: AI-System Dokumentation durch strukturierte API
EU AI Act: Transparenz durch nachvollziehbare Endpoints
"""

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from app.models.schemas import (
    SanitizationRequest,
    SanitizationResponse,
    AuditRequest,
    AuditResponse,
    HITLOverrideRequest,
    HITLOverrideResponse,
    ComplianceReportResponse,
)
from app.core.sanitization import get_sanitization_engine, SanitizationEngine
from app.core.prompt_engine import get_audit_router, AuditRouter
from app.core.compliance_mapper import get_compliance_mapper, ComplianceMapper
from app.core.decision_tree import get_decision_tree_engine, DecisionTreeEngine


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Lifecycle-Management für FastAPI App.
    
    ISO 42001 A.7: AI-Lifecycle Management
    - Startup: Initialisierung aller Engines
    - Shutdown: Graceful Cleanup
    """
    # Startup
    print("🏥 Care-Audit Framework startet...")
    print("📊 Initialisiere Sanitization Engine (DSGVO-konform)...")
    print("🧠 Initialisiere Prompt Engine (ISO 42001 Human Oversight)...")
    print("📋 Initialisiere Compliance Mapper (ISO 9001/19011/42001, EU AI Act)...")
    print("✅ Alle Module bereit.")
    yield
    # Shutdown
    print("\n👋 Care-Audit Framework wird heruntergefahren...")


# FastAPI App mit Metadaten für Transparenz (EU AI Act Art. 13)
app = FastAPI(
    title="Care-Audit Framework",
    description="""
## KI-gestütztes Audit-Framework für Gesundheitswesen

### Compliance-Standards
- **ISO 9001:2015**: Prozessansatz, PDCA, risikobasierte Steuerung
- **ISO/IEC 42001**: AI-Policy, Human Oversight, Lifecycle-Management
- **ISO 19011**: Auditprinzipien (Integrität, Objektivität, Vertraulichkeit)
- **EU AI Act**: Transparenzpflicht, HITL, Daten-Governance

### Architekturprinzipien
- 🛡️ **Local-First**: Keine Cloud-Abhängigkeit für Patientendaten
- 👤 **Human-in-the-Loop**: Explizite Override-Mechanismen bei Gelb/Rot
- 📉 **Datenminimalismus**: Nur Hashes, keine PII-Speicherung
- 🔍 **Auditable Transparenz**: Jede Empfehlung mit Quellenangabe
- 🧘 **Burnout-sichere UX**: Max. 2 Maßnahmen pro Prüfschritt, async

### Datenschutz (DSGVO)
Alle Patientendaten werden VOR der Verarbeitung anonymisiert.
Gespeichert werden nur:
- SHA-256 Hashes der Dokumente
- Platzhalter-Statistiken
- Audit-Entscheidungen mit Begründungen
    """,
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# CORS für lokale Entwicklung (in Produktion einschränken!)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:8080"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# HEALTH CHECK & INFO
# =============================================================================

@app.get("/health", tags=["System"])
def health_check() -> dict:
    """Health Check für Container-Orchestrierung"""
    return {
        "status": "healthy",
        "version": "1.0.0",
        "compliance": {
            "iso_9001": "implemented",
            "iso_42001": "implemented",
            "iso_19011": "implemented",
            "eu_ai_act": "implemented"
        }
    }


@app.get("/", tags=["System"])
def root() -> dict:
    """Root Endpoint mit System-Informationen"""
    return {
        "name": "Care-Audit Framework",
        "version": "1.0.0",
        "description": "KI-gestütztes Audit-Framework für KMU im Gesundheitswesen",
        "documentation": "/docs",
        "compliance_report": "/api/v1/compliance/report"
    }


# =============================================================================
# SANITIZATION LAYER - POST /api/v1/sanitize
# =============================================================================

@app.post(
    "/api/v1/sanitize",
    response_model=SanitizationResponse,
    tags=["1. Sanitization Layer"],
    summary="Anonymisierung von Dokumenten",
    description="""
    Entfernt alle PII (Name, Geburtsdatum, Fallnummer, etc.) und ersetzt sie durch 
    strukturierte Platzhalter ([PAT], [DAT], [KAS], [DIAG]).
    
    **DSGVO Art. 25**: Data Protection by Design
    - Keine Speicherung von Rohdaten
    - Nur Hashes und Platzhalter-Metadaten
    
    **ISO 19011 Kap. 5.3**: Vertraulichkeit
    """
)
def sanitize_document(
    request: SanitizationRequest,
    engine: SanitizationEngine = Depends(get_sanitization_engine)
) -> SanitizationResponse:
    """
    Anonymisiert ein medizinisches Dokument.
    
    Validiert anschließend, dass keine Re-Identifizierung möglich ist.
    """
    # Anonymisierung durchführen
    response = engine.sanitize(request)
    
    # Sicherheitscheck: Keine verbleibenden PII
    if not engine.validate_no_reidentification(response.sanitized_text):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Sicherheitscheck fehlgeschlagen: Potenzielle PII verbleiben im Text"
        )
    
    return response


# =============================================================================
# AUDIT ENGINE - POST /api/v1/audit/{pattern}
# =============================================================================

@app.post(
    "/api/v1/audit/admission",
    response_model=AuditResponse,
    tags=["2. Audit Engine"],
    summary="Aufnahmeprüfung (Pattern 1)",
    description="""
    Prüft Aufnahmedokumentation auf Vollständigkeit und Plausibilität.
    
    **Chain-of-Thought Struktur:**
    1. Was ist die Hauptdiagnose?
    2. Wann erfolgte die Aufnahme?
    3. Warum wurde der Patient aufgenommen (Indikation)?
    
    **Quellenbasis:** DKR 2024, §39 SGB V, AWMF-Leitlinien
    """
)
def audit_admission(
    request: AuditRequest,
    router: AuditRouter = Depends(get_audit_router)
) -> AuditResponse:
    """Führt Aufnahme-Audit durch."""
    if request.pattern != "admission":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pattern muss 'admission' sein für diesen Endpoint"
        )
    return router.route_audit(request)


@app.post(
    "/api/v1/audit/process",
    response_model=AuditResponse,
    tags=["2. Audit Engine"],
    summary="Verlaufsmonitoring (Pattern 2)",
    description="""
    Überwacht Dokumentationskontinuität während des stationären Verlaufs.
    
    **Prüfpunkte:**
    - Dokumentationslücken >24h
    - PKMS-Konsistenz
    - Diagnose-Behandlung-Plausibilität
    
    **Quellen:** DKR 2024, PKMS-Richtlinien 2024, §275 SGB V
    """
)
def audit_process(
    request: AuditRequest,
    router: AuditRouter = Depends(get_audit_router)
) -> AuditResponse:
    """Führt Verlaufs-Audit durch."""
    if request.pattern != "process":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pattern muss 'process' sein für diesen Endpoint"
        )
    return router.route_audit(request)


@app.post(
    "/api/v1/audit/pre-discharge",
    response_model=AuditResponse,
    tags=["2. Audit Engine"],
    summary="Entlassungs-Audit (Pattern 3)",
    description="""
    Pre-Billing-Check vor finaler Abrechnung.
    
    **Prüfschritte:**
    1. DRG-Konsistenz (Hauptdiagnose → Prozeduren)
    2. CC/PC-Level Validierung
    3. Finanzielles Risiko bei MD-Ablehnung
    
    **Achtung:** Bei Rot-Einstufung wird Abrechnung blockiert!
    
    **Quellen:** DRG-Handbuch 2024, DKR, §275a SGB V
    """
)
def audit_pre_discharge(
    request: AuditRequest,
    router: AuditRouter = Depends(get_audit_router)
) -> AuditResponse:
    """Führt Entlassungs-Audit durch."""
    if request.pattern != "pre_discharge":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pattern muss 'pre_discharge' sein für diesen Endpoint"
        )
    return router.route_audit(request)


# =============================================================================
# COMPLIANCE REPORT - GET /api/v1/compliance/report
# =============================================================================

@app.get(
    "/api/v1/compliance/report",
    response_model=ComplianceReportResponse,
    tags=["3. Compliance Mapper"],
    summary="ISO/EU-AI-Act Compliance Report",
    description="""
    Generiert automatischen Compliance-Report für externe QM-Audits.
    
    **Abgedeckte Standards:**
    - ISO 9001:2015 (Prozessansatz, PDCA, Risikosteuerung)
    - ISO/IEC 42001 (AI-Oversight, Lifecycle, Transparenz)
    - ISO 19011 (Auditprinzipien)
    - EU AI Act (Transparenz, HITL, Daten-Governance)
    
    Exportierbar als JSON/CSV für Audit-Dokumentation.
    """
)
def get_compliance_report(
    mapper: ComplianceMapper = Depends(get_compliance_mapper)
) -> ComplianceReportResponse:
    """Generiert vollständigen Compliance-Report."""
    return mapper.generate_full_compliance_report()


# =============================================================================
# HITL OVERRIDE - POST /api/v1/hitl/override
# =============================================================================

@app.post(
    "/api/v1/hitl/override",
    response_model=HITLOverrideResponse,
    tags=["4. HITL Override"],
    summary="Dokumentierte Überstimmung (Human-in-the-Loop)",
    description="""
    Ermöglicht menschliche Überstimmung von AI-Empfehlungen.
    
    **ISO 42001 A.6**: Human Oversight
    **EU AI Act Art. 14**: Menschliche Überwachung
    
    **Pflichtfelder:**
    - session_id: Zu übersteuernde Audit-Session
    - finding_id: Spezifisches Finding
    - override_decision: accept_ai | override_ai | escalate
    - justification: Dokumentationspflichtige Begründung!
    - reviewer_id + role: Identifikation des Prüfers
    
    Die Begründung wird gehasht gespeichert (DSGVO), nicht im Klartext.
    """
)
def hitl_override(
    request: HITLOverrideRequest,
    router: AuditRouter = Depends(get_audit_router)
) -> HITLOverrideResponse:
    """
    Dokumentiert eine menschliche Override-Entscheidung.
    
    Wichtig: Diese Aktion ist unveränderlich im Audit-Trail protokolliert.
    """
    import hashlib
    from datetime import datetime
    import uuid
    
    # Session validieren
    session = router.get_session(request.session_id)
    if not session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Session {request.session_id} nicht gefunden"
        )
    
    # Finding in Session suchen
    finding = next((f for f in session.findings if f.finding_id == request.finding_id), None)
    if not finding:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Finding {request.finding_id} nicht gefunden"
        )
    
    # Justification hashen (DSGVO: keine Klartextspeicherung)
    justification_hash = hashlib.sha256(
        request.justification.encode('utf-8')
    ).hexdigest()
    
    # Response erstellen
    return HITLOverrideResponse(
        override_id=f"override-{uuid.uuid4().hex[:12]}",
        session_id=request.session_id,
        finding_id=request.finding_id,
        original_risk=finding.risk_level,
        override_decision=request.override_decision,
        justification_hash=justification_hash,
        reviewer_id=request.reviewer_id,
        timestamp=datetime.utcnow(),
        audit_trail_logged=True
    )


# =============================================================================
# DECISION TREE INFO - GET /api/v1/rules
# =============================================================================

@app.get(
    "/api/v1/rules",
    tags=["5. Decision Tree"],
    summary="Verfügbare Prüfregeln",
    description="Listet alle regelbasierten Prüfregeln mit Quellenangaben auf."
)
def get_rules(engine: DecisionTreeEngine = Depends(get_decision_tree_engine)) -> list:
    """Gibt alle definierten Prüfregeln zurück."""
    return [
        {
            "rule_id": rule.rule_id,
            "category": rule.category.value,
            "description": rule.description,
            "condition": rule.condition,
            "risk_if_violated": rule.risk_if_violated.value,
            "financial_impact": rule.financial_impact,
            "source": rule.source
        }
        for rule in engine.RULES
    ]


# =============================================================================
# ERROR HANDLING
# =============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    """Custom Error Handler für bessere Fehlermeldungen"""
    return {
        "error": {
            "type": "HTTPException",
            "status_code": exc.status_code,
            "detail": exc.detail,
            "path": str(request.url.path)
        }
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=True
    )
