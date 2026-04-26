"""
Care-Audit Framework - Prompt Engine & Router
ISO 42001: Human Oversight by Design
EU AI Act: Transparenzpflicht durch Quellenangaben

Dieses Modul lädt Prompt-Templates aus JSON, routet Anfragen an passende
Prüfmuster und implementiert explizite HITL-Override-Mechanismen.
"""

import json
import uuid
from pathlib import Path
from typing import Dict, List, Optional, Any
from datetime import datetime

from app.models.schemas import (
    AuditRequest, 
    AuditResponse, 
    AuditFinding, 
    ChainOfThought,
    RiskLevel,
    AuditPattern,
    ComplianceStandard
)


class PromptEngine:
    """
    Lädt und verwaltet Prompt-Templates für verschiedene Audit-Patterns.
    
    ISO 42001 Compliance:
    - Human Oversight: Jede Empfehlung hat hitl_required Flag
    - Lifecycle: Versionierte Prompt-Templates
    - Transparenz: Explizite Quellenangaben in jedem Output
    
    EU AI Act Art. 13:
    - Technische Dokumentation der Prompt-Logik
    - Nachvollziehbare Entscheidungsgrundlagen
    """
    
    def __init__(self, prompts_path: str = "app/data/prompts.json"):
        self.prompts_path = Path(prompts_path)
        self.prompts: Dict[str, Dict] = {}
        self.version: str = "1.0.0"
        self._load_prompts()
    
    def _load_prompts(self) -> None:
        """Lädt Prompt-Templates aus JSON-Datei."""
        if not self.prompts_path.exists():
            raise FileNotFoundError(f"Prompt-Datei nicht gefunden: {self.prompts_path}")
        
        with open(self.prompts_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        self.version = data.get("meta", {}).get("version", "1.0.0")
        
        # Indexiere Prompts nach ID
        for prompt in data.get("prompts", []):
            self.prompts[prompt["id"]] = prompt
    
    def get_prompt_template(self, pattern: AuditPattern) -> Optional[Dict]:
        """
        Ruft das passende Prompt-Template für ein Audit-Pattern ab.
        
        Mapping:
        - admission → admission_guidance
        - process → process_monitoring
        - pre_discharge → pre_discharge_audit
        
        Args:
            pattern: AuditPattern Enum
            
        Returns:
            Prompt-Template Dictionary oder None
        """
        mapping = {
            AuditPattern.ADMISSION: "admission_guidance",
            AuditPattern.PROCESS: "process_monitoring",
            AuditPattern.PRE_DISCHARGE: "pre_discharge_audit",
        }
        
        prompt_id = mapping.get(pattern)
        if prompt_id and prompt_id in self.prompts:
            return self.prompts[prompt_id]
        return None
    
    def build_prompt(self, request: AuditRequest) -> tuple[str, str]:
        """
        Baut vollständigen Prompt aus Template und Request-Daten.
        
        Args:
            request: AuditRequest mit sanitized_text und Codes
            
        Returns:
            Tuple (system_prompt, user_prompt)
        """
        template = self.get_prompt_template(request.pattern)
        if not template:
            raise ValueError(f"Kein Template für Pattern {request.pattern}")
        
        system_prompt = template["system_prompt"]
        
        # Ersetze Platzhalter im User-Prompt
        user_template = template["user_prompt_template"]
        user_prompt = user_template.format(
            sanitized_text=request.sanitized_text,
            icd10_codes=", ".join(request.icd10_codes or []),
            ops_codes=", ".join(request.ops_codes or []),
            pkms_level=request.pkms_level or "nicht angegeben",
            drg_code="nicht angegeben"  # Kann erweitert werden
        )
        
        return system_prompt, user_prompt
    
    def parse_ai_response(self, response_text: str, pattern: AuditPattern) -> List[AuditFinding]:
        """
        Parst die AI-Antwort in strukturierte Audit-Findings.
        
        Erwartet JSON-Format von der AI mit expliziten Feldern.
        
        Args:
            response_text: Raw Text-Antwort der AI
            pattern: AuditPattern zur Kontextualisierung
            
        Returns:
            Liste von AuditFinding Objekten
        """
        findings: List[AuditFinding] = []
        
        try:
            # Versuche JSON zu parsen (AI sollte JSON zurückgeben)
            import json
            data = json.loads(response_text)
            
            # Unterstütze sowohl einzelne Finding als auch Liste
            if isinstance(data, dict):
                data = [data]
            
            for item in data:
                finding = self._parse_finding(item, pattern)
                findings.append(finding)
                
        except json.JSONDecodeError:
            # Fallback: Erstelle synthetisches Finding bei Parse-Fehler
            findings.append(AuditFinding(
                finding_id=f"finding-{uuid.uuid4().hex[:8]}",
                category="documentation_gap",
                risk_level=RiskLevel.GELB,
                cot=ChainOfThought(
                    observation="AI-Antwort konnte nicht geparst werden",
                    rule_reference="System-Error",
                    reasoning="Technischer Fehler bei der Antwortverarbeitung",
                    source="app/core/prompt_engine.py"
                ),
                hitl_required=True,
                suggested_action="Manuelle Prüfung erforderlich",
                iso_mapping=[ComplianceStandard.ISO_42001_HUMAN_OVERSIGHT]
            ))
        
        return findings
    
    def _parse_finding(self, item: Dict[str, Any], pattern: AuditPattern) -> AuditFinding:
        """Parst einzelnes Finding aus AI-Antwort."""
        # Extrahiere CoT-Struktur
        cot_data = item.get("cot", {})
        cot = ChainOfThought(
            observation=cot_data.get("observation", "N/A"),
            rule_reference=cot_data.get("rule_reference", "N/A"),
            reasoning=cot_data.get("reasoning", "N/A"),
            source=cot_data.get("source", "N/A")
        )
        
        # Bestimme Risikostufe
        risk_str = item.get("risk_level", "gelb").lower()
        risk_level = RiskLevel(risk_str) if risk_str in ["gruen", "gelb", "rot"] else RiskLevel.GELB
        
        # ISO-Mapping aus Template übernehmen
        template = self.get_prompt_template(pattern)
        iso_mapping = []
        if template:
            for iso_str in template.get("iso_mapping", []):
                try:
                    iso_mapping.append(ComplianceStandard(iso_str))
                except ValueError:
                    pass  # Ungültiger ISO-Standard, überspringen
        
        return AuditFinding(
            finding_id=item.get("finding_id", f"finding-{uuid.uuid4().hex[:8]}"),
            category=item.get("category", "documentation_gap"),
            risk_level=risk_level,
            cot=cot,
            hitl_required=risk_level in [RiskLevel.GELB, RiskLevel.ROT],
            suggested_action=item.get("suggested_action", "Weitere Prüfung empfohlen"),
            iso_mapping=iso_mapping
        )
    
    def get_risk_thresholds(self, pattern: AuditPattern) -> Dict[str, str]:
        """
        Ruft Risikoschwellenwerte für ein Pattern ab.
        
        Args:
            pattern: AuditPattern
            
        Returns:
            Dictionary mit Schwellenwerten für grün/gelb/rot
        """
        template = self.get_prompt_template(pattern)
        if template:
            return template.get("risk_thresholds", {})
        return {}
    
    def get_iso_mapping_for_pattern(self, pattern: AuditPattern) -> List[ComplianceStandard]:
        """
        Gibt die ISO-Standards zurück, die für ein Pattern relevant sind.
        
        Args:
            pattern: AuditPattern
            
        Returns:
            Liste von ComplianceStandard Enums
        """
        template = self.get_prompt_template(pattern)
        if not template:
            return []
        
        standards = []
        for iso_str in template.get("iso_mapping", []):
            try:
                standards.append(ComplianceStandard(iso_str))
            except ValueError:
                continue
        return standards


class AuditRouter:
    """
    Routet Audit-Anfragen an passende Prüfmuster und koordiniert HITL.
    
    ISO 9001: Prozessansatz - definierte Workflows für jede Audit-Art
    ISO 42001: Human-in-the-Loop Eskalationsmechanismen
    """
    
    def __init__(self, prompt_engine: PromptEngine):
        self.prompt_engine = prompt_engine
        self.session_store: Dict[str, AuditResponse] = {}
    
    def route_audit(self, request: AuditRequest) -> AuditResponse:
        """
        Hauptmethode zum Routen einer Audit-Anfrage.
        
        Process:
        1. Prompt aus Template bauen
        2. An AI-Engine senden (hier simuliert)
        3. Response parsen und strukturieren
        4. Risikobewertung aggregieren
        5. HITL-Flag setzen bei Gelb/Rot
        
        Args:
            request: AuditRequest
            
        Returns:
            AuditResponse mit Findings und Empfehlungen
        """
        session_id = f"audit-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:8]}"
        
        # Prompt bauen
        system_prompt, user_prompt = self.prompt_engine.build_prompt(request)
        
        # HIER: Aufruf an externe AI-Engine (z.B. lokales LLM via Ollama)
        # Für Prototyp: Simulierte Antwort basierend auf Pattern
        ai_response_text = self._simulate_ai_response(request, system_prompt, user_prompt)
        
        # Response parsen
        findings = self.prompt_engine.parse_ai_response(ai_response_text, request.pattern)
        
        # Gesamtrisiko berechnen
        overall_risk, financial_risk = self._calculate_overall_risk(findings)
        
        # Blocking-Empfehlung nur bei Rot
        blocking = overall_risk == RiskLevel.ROT
        
        # Compliance-Report generieren
        compliance_report = self._generate_compliance_snippet(findings, request.pattern)
        
        response = AuditResponse(
            session_id=session_id,
            pattern=request.pattern,
            findings=findings,
            overall_risk=overall_risk,
            financial_risk_estimate=financial_risk,
            blocking_recommendation=blocking,
            compliance_report=compliance_report,
            timestamp=datetime.utcnow()
        )
        
        # Speichere Session für HITL-Overrides
        self.session_store[session_id] = response
        
        return response
    
    def _simulate_ai_response(self, request: AuditRequest, system: str, user: str) -> str:
        """
        Simuliert AI-Antwort für Prototyp-Zwecke.
        
        In Produktion: Hier Aufruf an lokales LLM (Ollama, LM Studio, etc.)
        """
        # Beispielhafte simulierte Antwort
        return json.dumps([
            {
                "finding_id": f"finding-{uuid.uuid4().hex[:8]}",
                "category": "3w_regel",
                "risk_level": "gelb",
                "cot": {
                    "observation": "Aufnahmegrund dokumentiert, aber Indikation unklar",
                    "rule_reference": "3-W-Regel: Warum-Frage nicht ausreichend beantwortet",
                    "reasoning": "Ohne klare Indikation ist DRG-Zuordnung gefährdet",
                    "source": "DKR 2024 Kapitel B, §39 SGB V"
                },
                "hitl_required": True,
                "suggested_action": "Nachdokumentation der Indikation empfehlen"
            }
        ])
    
    def _calculate_overall_risk(self, findings: List[AuditFinding]) -> tuple[RiskLevel, float]:
        """
        Berechnet Gesamtrisiko aus einzelnen Findings.
        
        Logik:
        - Rot wenn mindestens ein Finding rot ist
        - Gelb wenn mindestens ein Finding gelb ist
        - Grün sonst
        
        Finanzielles Risiko:
        - Rot: >2000€
        - Gelb: 500-2000€
        - Grün: <500€
        """
        if not findings:
            return RiskLevel.GRUEN, 0.0
        
        risk_levels = [f.risk_level for f in findings]
        
        if RiskLevel.ROT in risk_levels:
            return RiskLevel.ROT, 2500.0  # Durchschnittliches Rot-Risiko
        
        if RiskLevel.GELB in risk_levels:
            return RiskLevel.GELB, 1250.0  # Durchschnittliches Gelb-Risiko
        
        return RiskLevel.GRUEN, 250.0  # Minimales Risiko
    
    def _generate_compliance_snippet(
        self, 
        findings: List[AuditFinding], 
        pattern: AuditPattern
    ) -> Dict[ComplianceStandard, str]:
        """Generiert kurzes Compliance-Snippet für Response."""
        report = {}
        
        # ISO-Mapping aus allen Findings aggregieren
        all_standards = set()
        for finding in findings:
            all_standards.update(finding.iso_mapping)
        
        for standard in all_standards:
            report[standard] = f"Umgesetzt durch Finding mit Quellenangabe"
        
        # Pattern-spezifische Ergänzungen
        if pattern == AuditPattern.ADMISSION:
            report[ComplianceStandard.ISO_9001_PROCESS] = "Aufnahmeprozess dokumentiert"
        elif pattern == AuditPattern.PRE_DISCHARGE:
            report[ComplianceStandard.EU_AI_ACT_HITL] = "HITL-Override bei Rot aktiv"
        
        return report
    
    def get_session(self, session_id: str) -> Optional[AuditResponse]:
        """Ruft gespeicherte Session ab (für HITL-Overrides)."""
        return self.session_store.get(session_id)


# Singleton-Instanzen für Dependency Injection
prompt_engine = PromptEngine()
audit_router = AuditRouter(prompt_engine)


def get_prompt_engine() -> PromptEngine:
    """Dependency Injection für FastAPI"""
    return prompt_engine


def get_audit_router() -> AuditRouter:
    """Dependency Injection für FastAPI"""
    return audit_router
