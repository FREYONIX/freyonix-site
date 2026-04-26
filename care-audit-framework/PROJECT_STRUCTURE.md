care-audit-framework/
├── app/
│   ├── __init__.py
│   ├── main.py                 # FastAPI Router, Dependency Injection
│   ├── core/
│   │   ├── __init__.py
│   │   ├── sanitization.py     # PII-Entfernung, Hash-Logik (ISO 19011: Vertraulichkeit)
│   │   ├── prompt_engine.py    # CoT-Loader, Router, HITL-Logik (ISO 42001: Human Oversight)
│   │   ├── compliance_mapper.py # ISO 9001/19011/42001 & EU AI Act Mapping
│   │   └── decision_tree.py    # Regelbasierte MD/DRG/PKMS Prüfung (ISO 9001: risikobasierte Steuerung)
│   ├── models/
│   │   ├── __init__.py
│   │   └── schemas.py          # Pydantic v2 Models, ISO/EU-AI-Act Felder
│   ├── routes/
│   │   ├── __init__.py
│   │   ├── sanitize.py
│   │   ├── audit.py
│   │   ├── compliance.py
│   │   └── hitl.py
│   └── data/
│       └── prompts.json        # 5 Core-Prompts mit CoT-Struktur & Quellenangabe
├── data/
│   └── .gitkeep
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── README.md
└── .env.example
