"""
Care-Audit Framework - Sanitization Layer
DSGVO Art. 25: Data Protection by Design & by Default
ISO 19011: Vertraulichkeitsprinzip

Dieses Modul entfernt alle PII (Personally Identifiable Information) aus Dokumenten
und ersetzt sie durch strukturierte Platzhalter. Es werden NUR Metadaten geloggt,
niemals Rohdaten mit Personenbezug.
"""

import re
import hashlib
from typing import Dict, Tuple, List
from datetime import datetime

from app.models.schemas import SanitizationRequest, SanitizationResponse


class SanitizationEngine:
    """
    Anonymisierungsschicht für medizinische Dokumente.
    
    ISO 19011 Compliance:
    - Vertraulichkeit: Keine Speicherung von PII
    - Nachvollziehbarkeit: Hash-basierte Dokumentation
    
    DSGVO Art. 25:
    - Datenminimalismus: Nur notwendige Strukturinformationen
    - Privacy by Design: PII wird vor Verarbeitung entfernt
    """
    
    # Regex-Patterns für PII-Erkennung (erweiterbar)
    PII_PATTERNS = {
        # Name: Vorname Nachname oder Nachname, Vorname
        "name": r'\b([A-Z][a-zäöü]+\s+[A-Z][a-zäöü]+)\b',
        
        # Geburtsdatum: DD.MM.YYYY oder DD-MM-YYYY
        "birthdate": r'\b(\d{1,2}[.-]\d{1,2}[.-]\d{2,4})\b',
        
        # Fallnummer: Typische Krankenhaus-Formatierungen
        "case_number": r'\b(Fall(?:nr|nummer)?[\s:]*[-#]?\s*\d{4,}[-/]?\d*)\b',
        
        # Versichertennummer: Bspw. Krankenkassennummern
        "insurance_number": r'\b(Versicherten-Nr\.?|VK-Nummer|Krankenversichertennummer)[:\s]*[A-Z0-9]{8,15}\b',
        
        # Adresse: Straßennamen mit Hausnummer
        "address": r'\b([A-Z][a-zäöü]+(?:straße|str\.|gasse|weg|platz|allee)[\s]*\d+[a-zA-Z]?)\b',
        
        # Telefonnummer
        "phone": r'\b(\+?\d{1,4}[\s/-]?\d{3,}[\s/-]?\d{3,})\b',
        
        # E-Mail
        "email": r'\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b',
    }
    
    # Platzhalter-Mapping
    PLACEHOLDERS = {
        "name": "[PAT]",
        "birthdate": "[DAT]",
        "case_number": "[KAS]",
        "insurance_number": "[VER]",
        "address": "[ADR]",
        "phone": "[TEL]",
        "email": "[EMA]",
        "diagnosis": "[DIAG]",  # Wird separat behandelt
    }
    
    def __init__(self):
        self.compiled_patterns = {
            key: re.compile(pattern, re.IGNORECASE) 
            for key, pattern in self.PII_PATTERNS.items()
        }
    
    def sanitize(self, request: SanitizationRequest) -> SanitizationResponse:
        """
        Hauptmethode zur Anonymisierung eines Dokuments.
        
        Args:
            request: SanitizationRequest mit document_text
            
        Returns:
            SanitizationResponse mit anonymisiertem Text und Metadaten
            
        Process:
            1. Extrahiere alle PII mit RegEx
            2. Ersetze durch Platzhalter
            3. Generiere Hash der bereinigten Struktur
            4. Logge nur Metadaten (keine PII!)
        """
        text = request.document_text
        placeholder_map: Dict[str, str] = {}
        pii_count = 0
        
        # Schritt 1: Named Entity Recognition für spezifische PII-Typen
        for pii_type, pattern in self.compiled_patterns.items():
            matches = pattern.findall(text)
            if matches:
                pii_count += len(matches)
                # Ersetze jede Instanz mit dem entsprechenden Platzhalter
                placeholder = self.PLACEHOLDERS.get(pii_type, "[PII]")
                text = pattern.sub(placeholder, text)
                
                # Speichere Metadaten (NICHT die tatsächlichen Werte!)
                for i, match in enumerate(matches):
                    key = f"{pii_type}_{i}"
                    placeholder_map[key] = placeholder
        
        # Schritt 2: Diagnose-Codes erkennen und markieren (ICD-10 Pattern)
        icd_pattern = re.compile(r'\b([A-Z]\d{2}(?:\.\d)?(?:-[A-Z0-9]+)?)\b')
        icd_matches = icd_pattern.findall(text)
        if icd_matches:
            text = icd_pattern.sub("[DIAG]", text)
            for i, _ in enumerate(icd_matches):
                placeholder_map[f"icd10_{i}"] = "[DIAG]"
        
        # Schritt 3: Hash der bereinigten Struktur generieren
        # Dies ermöglicht Nachvollziehbarkeit ohne Speicherung von Rohdaten
        document_hash = self._generate_structural_hash(text)
        
        # Schritt 4: Response erstellen (keine PII enthalten!)
        return SanitizationResponse(
            sanitized_text=text,
            placeholder_map=placeholder_map,
            document_hash=document_hash,
            timestamp=datetime.utcnow(),
            module_version="1.0.0",
            pii_removed_count=pii_count + len(icd_matches)
        )
    
    def _generate_structural_hash(self, sanitized_text: str) -> str:
        """
        Generiert einen SHA-256 Hash der bereinigten Dokumentenstruktur.
        
        Dies dient der Nachvollziehbarkeit (ISO 19011) ohne Speicherung
        von personenbezogenen Daten (DSGVO).
        
        Args:
            sanitized_text: Bereits anonymisierter Text
            
        Returns:
            SHA-256 Hash als Hex-String
        """
        # Normalisiere Whitespace für konsistente Hashes
        normalized = " ".join(sanitized_text.split())
        return hashlib.sha256(normalized.encode('utf-8')).hexdigest()
    
    def validate_no_reidentification(self, sanitized_text: str) -> bool:
        """
        Validiert, dass keine Re-Identifizierung möglich ist.
        
        Security-Check: Stellt sicher, dass nach der Anonymisierung
        keine PII-Muster mehr im Text vorhanden sind.
        
        Args:
            sanitized_text: Anonymisierter Text
            
        Returns:
            True wenn sicher, False wenn potenzielle PII verbleiben
        """
        for pii_type, pattern in self.compiled_patterns.items():
            if pattern.search(sanitized_text):
                # Potenzielle PII verbleiben im Text
                return False
        return True
    
    def get_placeholder_statistics(self, placeholder_map: Dict[str, str]) -> Dict[str, int]:
        """
        Generiert Statistiken über die Anzahl der Platzhalter pro Typ.
        
        Nützlich für Audit-Zwecke und Qualitätskontrolle.
        
        Args:
            placeholder_map: Mapping aus sanitization response
            
        Returns:
            Dictionary mit Counts pro Platzhalter-Typ
        """
        stats: Dict[str, int] = {}
        for key, placeholder in placeholder_map.items():
            if placeholder not in stats:
                stats[placeholder] = 0
            stats[placeholder] += 1
        return stats


# Singleton-Instanz für Dependency Injection
sanitization_engine = SanitizationEngine()


def get_sanitization_engine() -> SanitizationEngine:
    """Dependency Injection für FastAPI"""
    return sanitization_engine
