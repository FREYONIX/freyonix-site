"""
Care-Audit Framework - Decision Tree & Risk Scaler
MD/DRG-Logik mit regelbasierter Prüfung

ISO 9001:2015 Kap. 6.1 - Risikobasierte Steuerung
Dieses Modul implementiert die regelbasierte Prüfung der 3-W-Regel,
DKR-Konformität und PKMS/SIS-Plausibilität.

Keine Blackbox: Jede Regel ist explizit im Code dokumentiert.
"""

from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

from app.models.schemas import RiskLevel, AuditPattern


class RuleCategory(str, Enum):
    """Kategorien von Prüfregeln"""
    THREE_W_RULE = "3w_regel"
    DKR_COMPLIANCE = "dkr_compliance"
    PKMS_PLAUSIBILITY = "pkms_plausibility"
    DOCUMENTATION_GAP = "documentation_gap"


@dataclass
class DecisionRule:
    """
    Struktur für eine Entscheidungsregel.
    
    ISO 9001: Dokumentierte Information - jede Regel ist nachvollziehbar.
    """
    rule_id: str
    category: RuleCategory
    description: str
    condition: str  # Menschlich lesbare Beschreibung der Bedingung
    risk_if_violated: RiskLevel
    financial_impact: float  # Geschätztes finanzielles Risiko bei Verletzung
    source: str  # Quellenangabe (DKR, SGB V, etc.)


class DecisionTreeEngine:
    """
    Regelbasierte Engine für MD/DRG-Prüfungen.
    
    Implementiert explizite Regeln statt ML-Blackbox.
    Jede Regel hat:
    - Klare Bedingung
    - Definierte Konsequenz
    - Quellenangabe
    - Finanzielle Auswirkung
    """
    
    # Basis-Regelwerk (erweiterbar)
    RULES: List[DecisionRule] = [
        # 3-W-Regel Prüfungen
        DecisionRule(
            rule_id="3W-001",
            category=RuleCategory.THREE_W_RULE,
            description="Was: Hauptdiagnose muss klar dokumentiert sein",
            condition="Hauptdiagnose im Arztbrief vorhanden und kodiert",
            risk_if_violated=RiskLevel.ROT,
            financial_impact=3500.0,
            source="DKR 2024 Kapitel B, §301 SGB V"
        ),
        DecisionRule(
            rule_id="3W-002",
            description="Wann: Aufnahmezeitpunkt muss dokumentiert sein",
            category=RuleCategory.THREE_W_RULE,
            condition="Aufnahme-Datum und -Uhrzeit im System erfasst",
            risk_if_violated=RiskLevel.GELB,
            financial_impact=750.0,
            source="KWG Dokumentationverordnung"
        ),
        DecisionRule(
            rule_id="3W-003",
            description="Warum: Indikation für Aufnahme muss ersichtlich sein",
            category=RuleCategory.THREE_W_RULE,
            condition="Aufnahmegrund/Indikation im Arztbrief dokumentiert",
            risk_if_violated=RiskLevel.GELB,
            financial_impact=1200.0,
            source="§39 SGB V Krankenhausbehandlung"
        ),
        
        # DKR-Compliance Prüfungen
        DecisionRule(
            rule_id="DKR-001",
            category=RuleCategory.DKR_COMPLIANCE,
            description="Hauptdiagnose nach DKR Kapitel B definiert",
            condition="Hauptdiagnose entspricht DKR-Definition (ursächliche Behandlung)",
            risk_if_violated=RiskLevel.ROT,
            financial_impact=2800.0,
            source="DKR 2024 Kapitel B Abschnitt B.1"
        ),
        DecisionRule(
            rule_id="DKR-002",
            category=RuleCategory.DKR_COMPLIANCE,
            description="Nebendiagnosen erfüllen Behandlungsbedarf-Kriterium",
            condition="Jede ND wurde im Verlauf behandelt oder überwacht",
            risk_if_violated=RiskLevel.GELB,
            financial_impact=950.0,
            source="DKR 2024 Kapitel B Abschnitt B.2"
        ),
        DecisionRule(
            rule_id="DKR-003",
            category=RuleCategory.DKR_COMPLIANCE,
            description="Keine Ausschlusskombinationen von Diagnosen",
            condition="ICD-Codes schließen sich nicht gegenseitig aus",
            risk_if_violated=RiskLevel.ROT,
            financial_impact=4200.0,
            source="DKR 2024 Kapitel H, ICD-Ausschlusslisten"
        ),
        
        # PKMS/SIS Plausibilität
        DecisionRule(
            rule_id="PKMS-001",
            category=RuleCategory.PKMS_PLAUSIBILITY,
            description="PKMS-Stufe konsistent mit dokumentiertem Aufwand",
            condition="Summe SIS-Kategorien erreicht deklarierte PKMS-Stufe",
            risk_if_violated=RiskLevel.GELB,
            financial_impact=1500.0,
            source="PKMS-Richtlinien 2024 Anlage 2"
        ),
        DecisionRule(
            rule_id="PKMS-002",
            category=RuleCategory.PKMS_PLAUSIBILITY,
            description="Basishygiene-Maßnahmen dokumentiert",
            condition="Hygiene-Maßnahmen im Pflegeverlauf ersichtlich",
            risk_if_violated=RiskLevel.GRUEN,
            financial_impact=200.0,
            source="RKI Hygienerichtlinie"
        ),
        
        # Dokumentationslücken
        DecisionRule(
            rule_id="DOC-001",
            category=RuleCategory.DOCUMENTATION_GAP,
            description="Keine Dokumentationslücke >48h",
            condition="Maximal 48 Stunden ohne Eintrag im Verlauf",
            risk_if_violated=RiskLevel.GELB,
            financial_impact=800.0,
            source="MDK Prüfroutine 2024"
        ),
        DecisionRule(
            rule_id="DOC-002",
            category=RuleCategory.DOCUMENTATION_GAP,
            description="Entlassungsbericht innerhalb 24h erstellt",
            condition="Entlassungsdatum + 1 Tag >= Berichtserstellung",
            risk_if_violated=RiskLevel.GELB,
            financial_impact=650.0,
            source="§112 SGB V Entlassmanagement"
        ),
    ]
    
    # DRG-spezifische Schwellenwerte
    DRG_THRESHOLDS = {
        "gruen_max": 500.0,      # <500€ unkritisch
        "gelb_min": 500.0,       # 500-2000€ prüfbedürftig
        "gelb_max": 2000.0,
        "rot_min": 2000.0,       # >2000€ kritisch
    }
    
    def evaluate_rules(
        self,
        icd10_codes: Optional[List[str]] = None,
        ops_codes: Optional[List[str]] = None,
        pkms_level: Optional[int] = None,
        documentation_gaps: int = 0
    ) -> List[Tuple[DecisionRule, bool, str]]:
        """
        Evaluiert alle relevanten Regeln gegen gegebene Daten.
        
        Args:
            icd10_codes: Liste von ICD-10 Codes
            ops_codes: Liste von OPS Codes
            pkms_level: PKMS-Stufe (0-5)
            documentation_gaps: Anzahl Dokumentationslücken
            
        Returns:
            Liste von Tuples (Regel, Verletzt?, Begründung)
        """
        results: List[Tuple[DecisionRule, bool, str]] = []
        
        # 3-W-Regel prüfen
        if not icd10_codes or len(icd10_codes) == 0:
            rule = self._get_rule("3W-001")
            results.append((rule, True, "Keine ICD-10 Codes dokumentiert"))
        
        # DKR-Compliance (simuliert - in Produktion: echte Logik)
        if icd10_codes and len(icd10_codes) > 5:
            # Warnung bei vielen Nebendiagnosen
            rule = self._get_rule("DKR-002")
            results.append((
                rule, 
                False, 
                f"{len(icd10_codes)} Diagnosen - ND-Behandlungsbedarf prüfen"
            ))
        
        # PKMS-Plausibilität
        if pkms_level is not None:
            if pkms_level > 3 and not ops_codes:
                rule = self._get_rule("PKMS-001")
                results.append((
                    rule,
                    True,
                    f"PKMS-Stufe {pkms_level} ohne dokumentierte Prozeduren unplausibel"
                ))
        
        # Dokumentationslücken
        if documentation_gaps > 0:
            rule = self._get_rule("DOC-001")
            results.append((
                rule,
                documentation_gaps > 1,  # Mehr als 1 Lücke = Verletzung
                f"{documentation_gaps} Dokumentationslücke(n) identifiziert"
            ))
        
        return results
    
    def _get_rule(self, rule_id: str) -> DecisionRule:
        """Ruft spezifische Regel nach ID ab."""
        for rule in self.RULES:
            if rule.rule_id == rule_id:
                return rule
        raise ValueError(f"Regel {rule_id} nicht gefunden")
    
    def calculate_risk_score(
        self,
        violations: List[Tuple[DecisionRule, bool, str]]
    ) -> Tuple[RiskLevel, float]:
        """
        Berechnet Gesamtrisiko aus Regelverletzungen.
        
        Algorithmus:
        1. Summiere finanzielle Auswirkungen aller Verletzungen
        2. Bestimme Risikostufe basierend auf Summe
        
        Args:
            violations: Liste von (Regel, Verletzt?, Begründung)
            
        Returns:
            Tuple (RiskLevel, Gesamtrisikosumme in €)
        """
        total_risk = 0.0
        max_single_risk = 0.0
        
        for rule, violated, _ in violations:
            if violated:
                total_risk += rule.financial_impact
                max_single_risk = max(max_single_risk, rule.financial_impact)
        
        # Bestimme Risikostufe
        if total_risk >= self.DRG_THRESHOLDS["rot_min"]:
            return RiskLevel.ROT, total_risk
        
        if total_risk >= self.DRG_THRESHOLDS["gelb_min"]:
            return RiskLevel.GELB, total_risk
        
        return RiskLevel.GRUEN, total_risk
    
    def get_drg_consistency_check(
        self,
        primary_icd: Optional[str],
        secondary_icds: List[str],
        ops_codes: List[str]
    ) -> Dict[str, any]:
        """
        Prüft DRG-Konsistenz (Hauptdiagnose → Prozeduren).
        
        In Produktion: Hier Integration mit GRP-Encoder oder 3M.
        
        Args:
            primary_icd: Hauptdiagnose ICD-10
            secondary_icds: Nebendiagnosen
            ops_codes: Durchgeführte Prozeduren
            
        Returns:
            Dictionary mit Konsistenz-Check Ergebnissen
        """
        result = {
            "consistent": True,
            "warnings": [],
            "critical_issues": []
        }
        
        # Basis-Checks (ohne echten Encoder)
        if not primary_icd:
            result["consistent"] = False
            result["critical_issues"].append("Keine Hauptdiagnose für DRG-Zuordnung")
        
        # OPS ohne korrespondierende Diagnose?
        if ops_codes and not primary_icd:
            result["warnings"].append("Prozeduren ohne Hauptdiagnose")
        
        # Viele Nebendiagnosen ohne CC-relevante?
        if len(secondary_icds) > 5:
            result["warnings"].append(
                f"{len(secondary_icds)} Nebendiagnosen - CC/PC-Level prüfen"
            )
        
        return result
    
    def get_pkms_time_calculation(
        self,
        documented_measures: List[str],
        declared_level: int
    ) -> Dict[str, any]:
        """
        Berechnet geschätzten Zeitaufwand aus dokumentierten Maßnahmen.
        
        PKMS-SIS Mapping (vereinfacht):
        - Kategorie A: Grundpflege (ca. 30-60 min/Tag)
        - Kategorie B: Behandlungspflege (ca. 20-40 min/Tag)
        - Kategorie C: Dokumentation/Koordination (ca. 15-30 min/Tag)
        
        Args:
            documented_measures: Liste dokumentierter Pflegemaßnahmen
            declared_level: Deklarierte PKMS-Stufe
            
        Returns:
            Dictionary mit Zeitberechnung und Plausibilitätscheck
        """
        # Vereinfachte Kategorien-Zuordnung
        category_times = {"A": 45, "B": 30, "C": 20}  # Minuten pro Tag
        
        # Simuliere Kategorienzählung (in Produktion: NLP-Extraktion)
        detected_categories = {"A": 0, "B": 0, "C": 0}
        
        for measure in documented_measures:
            measure_lower = measure.lower()
            if any(kw in measure_lower for kw in ["waschen", "anziehen", "essen"]):
                detected_categories["A"] += 1
            elif any(kw in measure_lower for kw in ["spritze", "verband", "infusion"]):
                detected_categories["B"] += 1
            elif any(kw in measure_lower for kw in ["dokumentation", "gespräch"]):
                detected_categories["C"] += 1
        
        # Berechne Gesamtzeit
        total_minutes = sum(
            count * category_times[cat] 
            for cat, count in detected_categories.items()
        )
        
        # PKMS-Stufen (vereinfachte Schwellenwerte)
        pkm_thresholds = {
            1: 60,   # Stufe 1: >60 min/Tag
            2: 90,   # Stufe 2: >90 min/Tag
            3: 120,  # Stufe 3: >120 min/Tag
            4: 180,  # Stufe 4: >180 min/Tag
            5: 240,  # Stufe 5: >240 min/Tag
        }
        
        calculated_level = 0
        for level, threshold in sorted(pkm_thresholds.items()):
            if total_minutes >= threshold:
                calculated_level = level
        
        plausible = abs(calculated_level - declared_level) <= 1
        
        return {
            "detected_categories": detected_categories,
            "total_minutes_per_day": total_minutes,
            "calculated_level": calculated_level,
            "declared_level": declared_level,
            "plausible": plausible,
            "deviation": abs(calculated_level - declared_level)
        }


# Singleton-Instanz
decision_tree_engine = DecisionTreeEngine()


def get_decision_tree_engine() -> DecisionTreeEngine:
    """Dependency Injection für FastAPI"""
    return decision_tree_engine
