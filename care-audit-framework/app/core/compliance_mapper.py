"""
Care-Audit Framework - Compliance Mapper
ISO 9001:2015, ISO/IEC 42001, ISO 19011 & EU AI Act Mapping

Dieses Modul mappt Code-Strukturen und Audit-Ergebnisse zu externen
Compliance-Standards und generiert automatisch Reports.

Technische Abbildung der Standards:
- ISO 9001: Prozessansatz, PDCA, dokumentierte Information, risikobasierte Steuerung
- ISO 42001: AI-Policy, Human Oversight, AI-Lifecycle, Transparenz
- ISO 19011: Auditprinzipien (Integrität, Objektivität, Vertraulichkeit)
- EU AI Act: Transparenzpflicht, HITL, Daten-Governance
"""

from typing import Dict, List, Optional
from datetime import datetime
import uuid

from app.models.schemas import (
    ComplianceStandard,
    ComplianceReportEntry,
    ComplianceReportResponse,
    AuditFinding,
    AuditPattern,
    RiskLevel
)


class ComplianceMapper:
    """
    Mappt technische Implementierungen zu Compliance-Standards.
    
    ISO 9001:2015 Mapping:
    - Kap. 4.1: Verstehen der Organisation → Systemdokumentation
    - Kap. 6.1: Risikobasierte Steuerung → Decision Tree Risk Scaler
    - Kap. 7.5: Dokumentierte Information → Audit Trail Logging
    - Kap. 8.1: Prozessansatz → Audit Pattern Workflow
    - Kap. 10.2: PDCA-Zyklus → Audit → Korrektur → Re-Audit
    
    ISO/IEC 42001 Mapping:
    - A.5: AI-Policy → Prompt-Templates mit Quellenangaben
    - A.6: Human Oversight → HITL-Override-Mechanismus
    - A.7: AI-Lifecycle → Versionierte Prompt-Engine
    - A.8: Risikobewertung → RiskLevel-Klassifizierung
    - A.9: Transparenz → Chain-of-Thought Begründungen
    
    ISO 19011 Mapping:
    - 5.1: Integrität → Unveränderliche Audit Trails
    - 5.2: Objektivität → Quellenbasierte Findings
    - 5.3: Vertraulichkeit → Sanitization Layer (keine PII-Speicherung)
    - 5.4: Risikobasierter Ansatz → Financial Risk Scaler
    
    EU AI Act Mapping:
    - Art. 13: Transparenz → Quellenangaben in jedem Finding
    - Art. 14: Human-in-the-Loop → HITL-Override bei Gelb/Rot
    - Art. 10: Daten-Governance → Sanitization vor Verarbeitung
    - Anhang III: Hochrisiko-System → Medizinische Dokumentation
    """
    
    # Detaillierte Anforderungen pro Standard
    REQUIREMENTS = {
        ComplianceStandard.ISO_9001_PROCESS: {
            "requirement": "ISO 9001:2015 Kap. 8.1 - Prozessansatz",
            "evidence": "app/core/prompt_engine.py (AuditRouter.route_audit)",
            "description": "Definierte Workflows für Admission, Process, Pre-Discharge"
        },
        ComplianceStandard.ISO_9001_PDCA: {
            "requirement": "ISO 9001:2015 Kap. 10.2 - PDCA-Zyklus",
            "evidence": "app/routes/audit.py + HITL-Override",
            "description": "Audit → Finding → Korrektur → Re-Audit Loop"
        },
        ComplianceStandard.ISO_9001_RISK: {
            "requirement": "ISO 9001:2015 Kap. 6.1 - Risikobasierte Steuerung",
            "evidence": "app/core/decision_tree.py (Risk Scaler)",
            "description": "Finanzielle Risikoklassifizierung Grün/Gelb/Rot"
        },
        ComplianceStandard.ISO_19011_INTEGRITY: {
            "requirement": "ISO 19011 Kap. 5.1 - Integrität",
            "evidence": "app/models/schemas.py (AuditTrailEntry)",
            "description": "Unveränderliche Log-Einträge mit Hashes"
        },
        ComplianceStandard.ISO_19011_OBJECTIVITY: {
            "requirement": "ISO 19011 Kap. 5.2 - Objektivität",
            "evidence": "app/core/prompt_engine.py (ChainOfThought)",
            "description": "Jedes Finding mit Quellenangabe und Begründung"
        },
        ComplianceStandard.ISO_19011_CONFIDENTIALITY: {
            "requirement": "ISO 19011 Kap. 5.3 - Vertraulichkeit",
            "evidence": "app/core/sanitization.py",
            "description": "PII-Entfernung vor Speicherung, nur Hashes"
        },
        ComplianceStandard.ISO_42001_HUMAN_OVERSIGHT: {
            "requirement": "ISO/IEC 42001 A.6 - Human Oversight",
            "evidence": "app/routes/hitl.py + schemas.py (HITLOverrideRequest)",
            "description": "Explizite Override-Mechanismen bei Gelb/Rot"
        },
        ComplianceStandard.ISO_42001_LIFECYCLE: {
            "requirement": "ISO/IEC 42001 A.7 - AI-Lifecycle Management",
            "evidence": "app/data/prompts.json (versionierte Templates)",
            "description": "Prompt-Versionierung im Metadaten-Header"
        },
        ComplianceStandard.ISO_42001_TRANSPARENCY: {
            "requirement": "ISO/IEC 42001 A.9 - Transparenz",
            "evidence": "app/models/schemas.py (ChainOfThought.source)",
            "description": "Jede Empfehlung mit expliziter Quelle"
        },
        ComplianceStandard.EU_AI_ACT_TRANSPARENCY: {
            "requirement": "EU AI Act Art. 13 - Transparenzpflicht",
            "evidence": "app/core/prompt_engine.py (parse_ai_response)",
            "description": "KI-generierte Inhalte als solche gekennzeichnet"
        },
        ComplianceStandard.EU_AI_ACT_HITL: {
            "requirement": "EU AI Act Art. 14 - Human-in-the-Loop",
            "evidence": "app/routes/hitl.py (POST /hitl/override)",
            "description": "Menschliche Überwachung bei kritischen Entscheidungen"
        },
        ComplianceStandard.EU_AI_ACT_DATA_GOVERNANCE: {
            "requirement": "EU AI Act Art. 10 - Daten-Governance",
            "evidence": "app/core/sanitization.py (SanitizationEngine)",
            "description": "Datenqualität und Vorverarbeitung vor AI-Einsatz"
        }
    }
    
    def generate_full_compliance_report(
        self,
        session_ids: Optional[List[str]] = None,
        date_from: Optional[datetime] = None,
        date_to: Optional[datetime] = None
    ) -> ComplianceReportResponse:
        """
        Generiert vollständigen Compliance-Report.
        
        Args:
            session_ids: Optionale Filterung nach Sessions
            date_from: Startdatum für Filter
            date_to: Enddatum für Filter
            
        Returns:
            ComplianceReportResponse mit allen Mappings
        """
        entries: List[ComplianceReportEntry] = []
        
        # Alle definierten Standards durchgehen
        for standard, details in self.REQUIREMENTS.items():
            entry = ComplianceReportEntry(
                standard=standard,
                requirement=details["requirement"],
                implementation_status="implemented",  # Alle im Prototyp umgesetzt
                evidence_location=details["evidence"],
                notes=details["description"]
            )
            entries.append(entry)
        
        # Summary berechnen
        summary = {
            "implemented": len([e for e in entries if e.implementation_status == "implemented"]),
            "partial": len([e for e in entries if e.implementation_status == "partial"]),
            "not_applicable": len([e for e in entries if e.implementation_status == "not_applicable"])
        }
        
        return ComplianceReportResponse(
            report_id=f"compliance-{uuid.uuid4().hex[:12]}",
            generated_at=datetime.utcnow(),
            sessions_analyzed=len(session_ids) if session_ids else 0,
            entries=entries,
            summary=summary
        )
    
    def map_finding_to_standards(self, finding: AuditFinding) -> List[ComplianceStandard]:
        """
        Mappt einzelnes Audit-Finding zu relevanten Compliance-Standards.
        
        Args:
            finding: AuditFinding aus der Audit-Engine
            
        Returns:
            Liste relevanter ComplianceStandards
        """
        # Basis-Mapping aus dem Finding übernehmen
        standards = list(finding.iso_mapping)
        
        # Zusätzliche Standards basierend auf Kategorie hinzufügen
        if finding.category == "3w_regel":
            if ComplianceStandard.ISO_9001_PROCESS not in standards:
                standards.append(ComplianceStandard.ISO_9001_PROCESS)
        
        if finding.risk_level == RiskLevel.ROT:
            if ComplianceStandard.EU_AI_ACT_HITL not in standards:
                standards.append(ComplianceStandard.EU_AI_ACT_HITL)
        
        if finding.cot.source and any(src in finding.cot.source for src in ["DKR", "SGB"]):
            if ComplianceStandard.ISO_19011_OBJECTIVITY not in standards:
                standards.append(ComplianceStandard.ISO_19011_OBJECTIVITY)
        
        return standards
    
    def get_standard_details(self, standard: ComplianceStandard) -> Dict[str, str]:
        """
        Gibt detaillierte Informationen zu einem Standard zurück.
        
        Args:
            standard: ComplianceStandard Enum
            
        Returns:
            Dictionary mit Anforderung, Evidenz und Beschreibung
        """
        return self.REQUIREMENTS.get(standard, {
            "requirement": "Unbekannter Standard",
            "evidence": "N/A",
            "description": "Keine Details verfügbar"
        })
    
    def generate_audit_trail_compliance(
        self, 
        action_type: str, 
        input_hash: str, 
        output_hash: str
    ) -> Dict[ComplianceStandard, str]:
        """
        Generiert Compliance-Snippet für Audit-Trail-Eintrag.
        
        Zeigt welche Standards durch Logging erfüllt werden.
        
        Args:
            action_type: Typ der Aktion (sanitize, audit, hitl_override)
            input_hash: Hash des Inputs
            output_hash: Hash des Outputs
            
        Returns:
            Dictionary mapping Standards zu Implementierungsnotes
        """
        compliance = {}
        
        # ISO 19011: Nachvollziehbarkeit
        compliance[ComplianceStandard.ISO_19011_INTEGRITY] = \
            f"Unveränderlicher Log für {action_type} mit Hashes"
        
        # ISO 42001: Lifecycle-Dokumentation
        if action_type == "audit":
            compliance[ComplianceStandard.ISO_42001_LIFECYCLE] = \
                "AI-Entscheidung dokumentiert für Lifecycle-Tracking"
        
        # DSGVO: Datenminimalismus (nur Hashes)
        compliance[ComplianceStandard.EU_AI_ACT_DATA_GOVERNANCE] = \
            "Nur Hashes gespeichert, keine Rohdaten"
        
        return compliance


# Singleton-Instanz
compliance_mapper = ComplianceMapper()


def get_compliance_mapper() -> ComplianceMapper:
    """Dependency Injection für FastAPI"""
    return compliance_mapper
