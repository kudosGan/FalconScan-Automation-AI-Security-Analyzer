"""Which security controls each finding relates to.

Every rule belongs to one theme (the kind of weakness), and each theme lists related controls in four frameworks:
NIST SP 800-53 Rev. 5, ISO/IEC 27001:2022 Annex A, the SOC 2 Trust Services Criteria and CIS Controls v8 safeguards.

These are indicative mappings chosen to help triage and audit preparation. They have not been reviewed by an assessor,
a finding does not by itself mean a control has failed, and having no findings does not show that a control is met.
Have your assessor confirm them before relying on them. Only control numbers are given, not the frameworks' text.
"""

FRAMEWORKS = {"nist": "NIST 800-53 Rev. 5", "iso": "ISO 27001:2022 Annex A", "soc2": "SOC 2 (TSC)", "cis": "CIS Controls v8"}


def _c(nist: str, iso: str, soc2: str, cis: str) -> dict:
    return {"nist": nist.split(), "iso": iso.split(), "soc2": soc2.split(), "cis": cis.split()}


THEMES = {
    "secrets": _c("IA-5 IA-5(7) SC-28", "A.5.17 A.8.24", "CC6.1", "3.11"),
    "transport": _c("SC-8 SC-8(1) SC-23", "A.5.14 A.8.20 A.8.24", "CC6.7", "3.10"),
    "authentication": _c("AC-3 AC-14 IA-2 IA-9", "A.5.15 A.8.5", "CC6.1 CC6.6", "6.7"),
    "access": _c("AC-3 AC-6", "A.5.15 A.5.18 A.8.3", "CC6.1 CC6.3", "3.3 6.8"),
    "privileged": _c("AC-5 AC-6 AC-6(5)", "A.5.3 A.8.2", "CC6.1 CC6.3", "5.4 6.8"),
    "impersonation": _c("AC-6 AU-10 IA-2", "A.5.16 A.8.2", "CC6.1 CC6.3", "5.4 6.8"),
    "dataflow": _c("AC-4 SC-7", "A.5.14 A.8.12", "CC6.7 C1.1", "3.13"),
    "sensitive": _c("AC-3 AC-16 SC-28", "A.5.34 A.8.3 A.8.11", "CC6.1 C1.1", "3.3"),
    "injection": _c("SI-10 SA-11", "A.8.26 A.8.28", "CC7.1 CC8.1", "16.10 16.12"),
    "code": _c("CM-7 SA-11 SI-7", "A.8.19 A.8.28", "CC6.8 CC8.1", "2.7 16.12"),
    "components": _c("RA-5 SA-9 SR-3", "A.5.19 A.5.21 A.8.8", "CC7.1 CC9.2", "16.4 16.5"),
    "audit": _c("AU-2 AU-9 AU-12", "A.8.15 A.8.16", "CC7.2", "8.2 8.5"),
    "logexposure": _c("AU-3(3) AU-9", "A.8.11 A.8.15", "CC6.1 C1.1", "3.3"),
    "errors": _c("AU-5 SI-4 SI-11", "A.8.16", "CC7.2 CC7.3", "8.11"),
    "inventory": _c("CM-8 SA-22", "A.5.9", "CC6.1 CC7.1", "2.1 2.2"),
    "configuration": _c("CM-2 CM-6", "A.8.9", "CC7.1 CC8.1", "4.1"),
    "change": _c("CM-3 CM-5", "A.8.31 A.8.32", "CC8.1", "16.8"),
}

_RULES_BY_THEME = {
    "secrets": "PA-SEC-001 AG-SEC-001 RPA-SEC-001 WF-SEC-001 MD-SEC-001 MD-DATA-002 MD-WEB-003 WEB-SEC-001 WEB-ENV-001 WEB-JS-003 WEB-API-001 WEB-SITE-017",
    "transport": "PA-ACT-001 AG-MCP-001 AG-MCP-007 AG-LLM-002 RPA-NET-001 WF-NET-001 WF-NET-002 MD-NET-001 MD-WEB-005 WEB-NET-001 WEB-NET-002 WEB-JS-004 WEB-SITE-001 WEB-SITE-002 WEB-SITE-003 WEB-SITE-004 WEB-SITE-005 WEB-SITE-014 WEB-SITE-015",
    "authentication": "PA-TRG-001 PA-TRG-003 PA-ACT-003 AG-MCP-002 WF-TRG-001 WF-TRG-002 WEB-API-002 WEB-BD-001 PT-AC-001",
    "access": "PA-GOV-002 AG-MCP-005 AG-MCP-008 AG-AGT-002 MD-APP-001 MD-ROLE-003 WEB-NEXT-001 WEB-API-003 WEB-CI-005 PT-AC-002 WEB-CORS-001 WEB-SITE-013",
    "privileged": "AG-MCP-006 AG-AGT-006 AG-A2A-001 MD-ROLE-002 MD-ROLE-004 MD-PLG-001",
    "impersonation": "MD-ROLE-001 MD-PLG-002",
    "dataflow": "PA-ACT-002 PA-ACT-004 PA-CON-001 PA-CON-002 PA-AI-001 PA-DLP-001 PA-DLP-002 AG-AGT-005 AG-LLM-001 WF-AI-001 WF-CFG-002 MD-WEB-006",
    "sensitive": "MD-DATA-001",
    "injection": "AG-AGT-003 AG-AGT-004 UIP-DB-001 WF-INJ-001 MD-WEB-001 MD-WEB-002 WEB-JS-001 WEB-JS-002 WEB-REACT-001 WEB-REACT-002 WEB-SQL-001 WEB-SQL-002 WEB-SQL-003 WEB-API-004 PT-XSS-001 PT-SQL-001 PT-REDIR-001 WEB-CI-003",
    "code": "AG-MCP-004 AG-AGT-001 RPA-CODE-001 RPA-CODE-002 WF-CODE-001 WF-CODE-002 WEB-BD-002 WEB-BD-003 WEB-BD-004 WEB-CI-002",
    "components": "PA-CON-003 AG-MCP-003 UIP-PRJ-001 UIP-PRJ-003 MD-WEB-007 MD-PLG-003 WEB-HTML-001 WEB-LIB-001 WEB-LIB-002 WEB-DEP-001 WEB-DEP-002 WEB-DEP-003 WEB-DEP-004 WEB-CI-001 WEB-CI-004",
    "audit": "MD-AUD-001",
    "logexposure": "PA-CFG-001 UIP-LOG-001 UIP-PRJ-002",
    "errors": "PA-CFG-002 WF-CFG-001 WF-CFG-003",
    "inventory": "PA-TRG-002 PA-GOV-001 PA-GOV-003 WF-GOV-001 WEB-COV-001 PT-COV-001",
    "configuration": "MD-WEB-004 MD-CFG-001 WEB-NEXT-002 WEB-SITE-006 WEB-SITE-007 WEB-SITE-008 WEB-SITE-009 WEB-SITE-010 WEB-SITE-011 WEB-SITE-012 WEB-SITE-016 WEB-SITE-018 WEB-SITE-019",
    "change": "MD-ALM-001",
}
RULE_THEME = {rule: theme for theme, ids in _RULES_BY_THEME.items() for rule in ids.split()}


def for_rule(rule_id: str) -> dict:
    """{"nist": [...], "iso": [...], "soc2": [...], "cis": [...]}. A KeyError means a new rule was added without a theme."""
    return {k: list(v) for k, v in THEMES[RULE_THEME[rule_id]].items()}
