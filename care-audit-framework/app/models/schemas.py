# Care-Audit Framework - Pydantic v2 Schemas
# ISO 42001: AI-System Dokumentation & EU AI Act Transparenzpflichten

from pydantic import BaseModel, Field, field_validator
from typing import Optional, List, Dict, Any, Literal
from datetime import datetime
from enum import Enum


class RiskLevel(str, Enum):
    """EU AI Act Risikoklassifizierung + MD/DRG finanzielles Risiko"""
    GRUEN = "gruen"  # <500€, unkritisch
    GELB = "gelb"    # 500-2000€, prüfbedürftig
    ROT = "rot"      # >2000€ oder DRG-Ablehnung, HITL-Pflicht


class AuditPattern(str, Enum):
    """ISO 9001: Prozessansatz - definierte Prüfpunkte im PDCA-Zyklus"""
    ADMISSION = "admission"       # Pattern 1: Aufnahmeprüfung
    PROCESS = "process"           # Pattern 2: Verlaufsmonitoring
    PRE_DISCHARGE = "pre_discharge"  # Pattern 3: Entlassungs-Audit


class ComplianceStandard(str, Enum):
    """Mapping zu externen Standards (ISO 9001, ISO 19011, ISO 42001, EU AI Act)"""
    ISO_9001_PROCESS = "iso_9001_process"
    ISO_9001_PDCA = "iso_9001_pdca"
    ISO_9001_RISK = "iso_9001_risk_based"
    ISO_19011_INTEGRITY = "iso_19011_integrity"
    ISO_19011_OBJECTIVITY = "iso_19011_objectivity"
    ISO_19011_CONFIDENTIALITY = "iso_19011_confidentiality"
    ISO_42001_HUMAN_OVERSIGHT = "iso_42001_human_oversight"
    ISO_42001_LIFECYCLE = "iso_42001_lifecycle"
    ISO_42001_TRANSPARENCY = "iso_42001_transparency"
    EU_AI_ACT_TRANSPARENCY = "eu_ai_act_transparency"
    EU_AI_ACT_HITL = "eu_ai_act_hitl"
    EU_AI_ACT_DATA_GOVERNANCE = "eu_ai_act_data_governance"


# =============================================================================
# SANITIZATION LAYER - DSGVO Art. 25 (Data Protection by Design)
# =============================================================================

class SanitizationRequest(BaseModel):
    """Eingabe für Anonymisierungsschicht"""
    document_text: str = Field(..., min_length=1, max_length=50000)
    document_type: Literal["aufnahme", "verlauf", "entlassung"] = "aufnahme"
    
    class Config:
        json_schema_extra = {
            "example": {
                "document_text": "Patient Max Mustermann, geb. 12.05.1965, Fallnr. 2024-001...",
                "document_type": "aufnahme"
            }
        }


class SanitizationResponse(BaseModel):
    """Ausgabe der Anonymisierung (keine PII gespeichert!)"""
    sanitized_text: str = Field(..., description="Text mit Platzhaltern [PAT], [DAT], [KAS], [DIAG]")
    placeholder_map: Dict[str, str] = Field(default_factory=dict, description="Metadaten-Mapping")
    document_hash: str = Field(..., description="SHA-256 Hash der bereinigten Struktur")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    module_version: str = "1.0.0"
    
    # ISO 19011: Vertraulichkeit - nur Metadaten, keine Rohdaten
    pii_removed_count: int = Field(..., ge=0)
    

# =============================================================================
# AUDIT ENGINE - ISO 42001 Human Oversight & EU AI Act Transparenz
# =============================================================================

class AuditRequest(BaseModel):
    """Anfrage an AI Audit Engine"""
    sanitized_text: str = Field(..., description="Anonymisierter Text aus Sanitization Layer")
    pattern: AuditPattern
    icd10_codes: Optional[List[str]] = Field(default=None, description="ICD-10 Diagnosen")
    ops_codes: Optional[List[str]] = Field(default=None, description="OPS Prozeduren")
    pkms_level: Optional[int] = Field(default=None, ge=0, le=5, description="PKMS-Stufe 0-5")
    
    class Config:
        json_schema_extra = {
            "example": {
                "sanitized_text": "[PAT] wurde am [DAT] aufgenommen mit Diagnose [DIAG]...",
                "pattern": "admission",
                "icd10_codes": ["I21.9"],
                "ops_codes": ["8-980"],
                "pkms_level": 3
            }
        }


class ChainOfThought(BaseModel):
    """Strukturierte Begründung (CoT) für jede Empfehlung"""
    observation: str = Field(..., description="Was wurde festgestellt?")
    rule_reference: str = Field(..., description="Welche Regel wurde angewendet? (DKR, SGB V, etc.)")
    reasoning: str = Field(..., description="Warum ist dies relevant?")
    source: str = Field(..., description="Quelle der Regel (z.B. §39 SGB V, DKR 2024)")


class AuditFinding(BaseModel):
    """Einzelnes Prüfergebnis mit Quellenangabe"""
    finding_id: str
    category: Literal["3w_regel", "dkr_compliance", "pkms_plausibility", "documentation_gap"]
    risk_level: RiskLevel
    cot: ChainOfThought
    hitl_required: bool = Field(..., description="Human-in-the-Loop erforderlich bei Gelb/Rot")
    suggested_action: str
    iso_mapping: List[ComplianceStandard] = Field(default_factory=list)


class AuditResponse(BaseModel):
    """Vollständiges Audit-Ergebnis"""
    session_id: str
    pattern: AuditPattern
    findings: List[AuditFinding]
    overall_risk: RiskLevel
    financial_risk_estimate: float = Field(..., ge=0)
    blocking_recommendation: bool = Field(..., description="Nur bei Rot: Abrechnung blockieren")
    compliance_report: Dict[ComplianceStandard, str] = Field(default_factory=dict)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    model_config = {"json_schema_extra": {"example": {"session_id": "audit-2024-001"}}}


# =============================================================================
# HITL OVERRIDE - ISO 42001: Human Oversight & EU AI Act Art. 14
# =============================================================================

class HITLOverrideRequest(BaseModel):
    """Dokumentierte Überstimmung durch menschlichen Prüfer"""
    session_id: str
    finding_id: str
    override_decision: Literal["accept_ai", "override_ai", "escalate"]
    justification: str = Field(..., min_length=10, max_length=5000, 
                               description="Begründung für Override (dokumentationspflichtig!)")
    reviewer_id: str = Field(..., description="ID des menschlichen Prüfers")
    reviewer_role: Literal["pflege", "arzt", "kodierfachkraft", "qm_beauftragter"]
    
    class Config:
        json_schema_extra = {
            "example": {
                "session_id": "audit-2024-001",
                "finding_id": "finding-001",
                "override_decision": "override_ai",
                "justification": "Medizinische Sonder situation: Patient hatte atypischen Verlauf aufgrund von...",
                "reviewer_id": "user-123",
                "reviewer_role": "arzt"
            }
        }


class HITLOverrideResponse(BaseModel):
    """Bestätigung der dokumentierten Override-Entscheidung"""
    override_id: str
    session_id: str
    finding_id: str
    original_risk: RiskLevel
    override_decision: str
    justification_hash: str  # Nur Hash speichern, nicht den Volltext (DSGVO)
    reviewer_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    audit_trail_logged: bool = True


# =============================================================================
# COMPLIANCE REPORT - ISO 9001/19011/42001 & EU AI Act Mapping
# =============================================================================

class ComplianceReportRequest(BaseModel):
    """Anfrage für Compliance-Report"""
    session_ids: Optional[List[str]] = Field(default=None, description="Spezifische Sessions")
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None


class ComplianceReportEntry(BaseModel):
    """Einzelner Eintrag im Compliance-Report"""
    standard: ComplianceStandard
    requirement: str  # Konkrete Anforderung (z.B. "ISO 9001:2015 Kap. 8.1")
    implementation_status: Literal["implemented", "partial", "not_applicable"]
    evidence_location: str  # Wo im System ist dies abgebildet? (z.B. "app/core/sanitization.py")
    notes: Optional[str] = None


class ComplianceReportResponse(BaseModel):
    """Vollständiger Compliance-Report pro Session"""
    report_id: str
    generated_at: datetime = Field(default_factory=datetime.utcnow)
    sessions_analyzed: int
    entries: List[ComplianceReportEntry]
    summary: Dict[str, int] = Field(default_factory=dict, 
                                    description="Anzahl pro Implementierungsstatus")
    
    class Config:
        json_schema_extra = {
            "example": {
                "report_id": "compliance-report-2024-001",
                "sessions_analyzed": 10,
                "summary": {"implemented": 12, "partial": 2, "not_applicable": 0}
            }
        }


# =============================================================================
# AUDIT TRAIL - ISO 19011: Nachvollziehbarkeit & Unveränderlichkeit
# =============================================================================

class AuditTrailEntry(BaseModel):
    """Unveränderlicher Log-Eintrag (nur Hashes, keine Rohdaten)"""
    entry_id: str
    session_id: str
    timestamp: datetime
    module_name: str  # Welches Modul war aktiv?
    action_type: Literal["sanitize", "audit", "hitl_override", "compliance_check"]
    input_hash: str  # SHA-256 des Inputs (anonymisiert)
    output_hash: str  # SHA-256 des Outputs
    decision_metadata: Dict[str, Any] = Field(default_factory=dict)
    # KEINE Speicherung von Patientendaten, nur strukturelle Metadaten!
    
    # ISO 42001: AI-Lifecycle Dokumentation
    model_version: str = "1.0.0"
    prompt_template_version: str = "1.0.0"
