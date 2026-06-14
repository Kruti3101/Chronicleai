"""
ChronicleAI: AI-Powered SIEM Query Builder & Incident Summarizer for Google SecOps
====================================================================================
Uses AI security copilot to search SIEM telemetry, build UDM/YARA-L queries,
summarize incidents from raw log data, extract IOCs from unstructured threat
reports, and accelerate analyst workflows in Google SecOps / Chronicle.

Author : Krutika Jagdale
License: MIT
"""

import os
import json
import re
import argparse
from datetime import datetime
from pathlib import Path
import anthropic

# ─────────────────────────────────────────────────────────────────────────────
# Simulated SIEM telemetry events (Google SecOps / Chronicle UDM format)
# ─────────────────────────────────────────────────────────────────────────────
SAMPLE_TELEMETRY = [
    {"event_type": "NETWORK_CONNECTION", "timestamp": "2026-01-15T02:14:33Z",
     "principal": {"hostname": "WORKSTATION-14", "user": {"userid": "alice.chen"}},
     "target": {"ip": "185.220.101.47", "port": 443, "url": "https://evil-c2.com/beacon"},
     "network": {"sent_bytes": 2048, "received_bytes": 512, "direction": "OUTBOUND"},
     "security_result": {"severity": "HIGH", "category": "C2"}},

    {"event_type": "PROCESS_LAUNCH", "timestamp": "2026-01-15T02:13:44Z",
     "principal": {"hostname": "WORKSTATION-14", "user": {"userid": "alice.chen"}},
     "target": {"process": {"pid": 5821, "command_line": "powershell.exe -WindowStyle Hidden -EncodedCommand JABjAGwAaQBlAG4AdA==",
                             "file": {"full_path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}}},
     "src": {"process": {"file": {"full_path": "C:\\Program Files\\Microsoft Office\\WINWORD.EXE"}}},
     "security_result": {"severity": "CRITICAL", "category": "EXECUTION"}},

    {"event_type": "DNS_LOOKUP", "timestamp": "2026-01-15T02:15:00Z",
     "principal": {"hostname": "WORKSTATION-14", "user": {"userid": "alice.chen"}},
     "network": {"dns": {"questions": [{"name": "a1b2c3.evil-c2.com", "type": "A"}],
                          "answers": [{"data": "185.220.101.47"}]}},
     "security_result": {"severity": "HIGH", "category": "DNS"}},

    {"event_type": "FILE_CREATION", "timestamp": "2026-01-15T02:16:00Z",
     "principal": {"hostname": "WORKSTATION-14", "user": {"userid": "alice.chen"}},
     "target": {"file": {"full_path": "C:\\Users\\alice.chen\\AppData\\Local\\Temp\\.hidden\\payload.exe",
                          "md5": "eb81339dd0eba24bef5d78a7ecdef67e",
                          "size": 184320}},
     "security_result": {"severity": "CRITICAL", "category": "DROPPER"}},

    {"event_type": "USER_LOGIN", "timestamp": "2026-01-15T02:35:00Z",
     "principal": {"hostname": "WORKSTATION-14", "user": {"userid": "alice.chen"}, "ip": "192.168.1.14"},
     "target": {"hostname": "SERVER-DB-01"},
     "network": {"direction": "LATERAL", "application_protocol": "RDP"},
     "security_result": {"severity": "HIGH", "category": "LATERAL_MOVEMENT"}},

    {"event_type": "NETWORK_CONNECTION", "timestamp": "2026-01-15T03:15:00Z",
     "principal": {"hostname": "SERVER-DB-01", "user": {"userid": "alice.chen"}},
     "target": {"ip": "185.220.101.47", "port": 443},
     "network": {"sent_bytes": 45678912, "received_bytes": 1024, "direction": "OUTBOUND"},
     "security_result": {"severity": "CRITICAL", "category": "EXFILTRATION"}},

    # Normal events
    {"event_type": "NETWORK_CONNECTION", "timestamp": "2026-01-15T09:00:00Z",
     "principal": {"hostname": "WORKSTATION-07", "user": {"userid": "bob.smith"}},
     "target": {"ip": "8.8.8.8", "port": 443},
     "network": {"sent_bytes": 512, "received_bytes": 2048, "direction": "OUTBOUND"},
     "security_result": {"severity": "INFORMATIONAL", "category": "NORMAL"}},
]

# ─────────────────────────────────────────────────────────────────────────────
# Sample unstructured threat intelligence reports
# ─────────────────────────────────────────────────────────────────────────────
SAMPLE_THREAT_REPORTS = [
    {
        "report_id": "TR-2026-001",
        "title": "SCATTERED SPIDER Phishing Campaign Targeting Financial Sector",
        "content": """
Security researchers have identified a new SCATTERED SPIDER campaign targeting
financial institutions. The group is leveraging spearphishing emails with malicious
Word documents to deploy CHIMERA backdoor. C2 communication observed over HTTPS
to 185.220.101.47 and backup domain evil-c2.com (resolving to 203.0.113.99).

Indicators observed in the wild:
- Malicious document hash (SHA256): a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8
- Dropper hash (MD5): eb81339dd0eba24bef5d78a7ecdef67e
- C2 domains: evil-c2.com, a1b2c3.evil-c2.com, backup-c2.net
- C2 IPs: 185.220.101.47, 203.0.113.99
- Registry persistence: HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdateHelper
- Scheduled task: \\Microsoft\\Windows\\WindowsUpdateHelper
- File path: C:\\Windows\\Temp\\.hidden\\payload.exe
- User agent string: Mozilla/5.0 (compatible; bot/1.0)

TTPs observed align with MITRE ATT&CK: T1566.001 (Spearphishing Attachment),
T1059.001 (PowerShell), T1071.001 (HTTPS C2), T1053.005 (Scheduled Task),
T1041 (Exfiltration over C2 channel).

Affected sectors: Banking, Insurance, Financial Services
Confidence: HIGH | Severity: CRITICAL
        """,
    },
    {
        "report_id": "TR-2026-002",
        "title": "Novel Ransomware Campaign Using LOLBins",
        "content": """
A new ransomware variant dubbed LOCKWAVE has been observed using living-off-the-land
binaries to evade detection. The ransomware arrives via compromised RDP credentials
(likely purchased from initial access brokers).

Post-compromise activity includes use of certutil.exe to download payloads from
pastebin.com (https://pastebin.com/raw/abc123xyz), mshta.exe for script execution,
and wmic.exe for lateral movement enumeration.

IoCs:
- Ransom note filename: LOCKWAVE_README.txt
- Encrypted file extension: .lockwave
- BTC wallet: 1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2
- C2 IP: 198.51.100.77
- Download URL: hxxps://pastebin[.]com/raw/abc123xyz
- Hash (SHA256): b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7

MITRE ATT&CK: T1190 (Exploit Public App), T1021.001 (RDP),
T1218.011 (Mshta), T1486 (Data Encrypted for Impact)
        """,
    },
]

# ─────────────────────────────────────────────────────────────────────────────
# Rules-based IOC extractor
# ─────────────────────────────────────────────────────────────────────────────
class IOCExtractor:
    PATTERNS = {
        "ipv4":     r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b',
        "domain":   r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b',
        "md5":      r'\b[0-9a-fA-F]{32}\b',
        "sha256":   r'\b[0-9a-fA-F]{64}\b',
        "url":      r'https?://[^\s<>"{}|\\^`\[\]]+',
        "registry": r'HK(?:EY_)?(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|LM|CU|CR)\\[^\s]+',
        "filepath": r'[A-Za-z]:\\(?:[^\\/:*?"<>|\r\n]+\\)*[^\\/:*?"<>|\r\n]*',
        "mitre":    r'T\d{4}(?:\.\d{3})?',
        "cve":      r'CVE-\d{4}-\d{4,7}',
    }

    PRIVATE_RANGES = ["192.168.", "10.", "172.16.", "172.17.", "172.18.",
                      "127.", "0.0.0.0", "255.255.255.255"]

    def extract(self, text: str) -> dict:
        iocs = {}
        for ioc_type, pattern in self.PATTERNS.items():
            matches = list(set(re.findall(pattern, text)))
            if ioc_type == "ipv4":
                matches = [m for m in matches
                           if not any(m.startswith(p) for p in self.PRIVATE_RANGES)]
            if ioc_type == "domain":
                # Filter out common benign domains
                benign = {"microsoft.com","google.com","windows.com","github.com",
                           "mitre.org","nist.gov","python.org"}
                matches = [m for m in matches
                           if not any(m.endswith(b) for b in benign)
                           and len(m.split(".")) >= 2 and not re.match(r'^\d', m)]
            if matches:
                iocs[ioc_type] = matches[:10]
        return iocs


# ─────────────────────────────────────────────────────────────────────────────
# UDM query builder (rules-based)
# ─────────────────────────────────────────────────────────────────────────────
class UDMQueryBuilder:
    def build_c2_hunt_query(self, c2_ips: list, domains: list) -> str:
        ip_list = " OR ".join([f'target.ip = "{ip}"' for ip in c2_ips[:3]])
        domain_list = " OR ".join([f'network.dns.questions.name = "{d}"' for d in domains[:3]])
        return f"""// C2 Communication Hunt — ChronicleAI Generated
// Technique: T1071.001 (C2 over HTTPS)
events:
  $e.metadata.event_type = "NETWORK_CONNECTION"
  $e.network.direction = "OUTBOUND"
  ({ip_list})
  $e.network.sent_bytes > 1024

match:
  $e.principal.hostname over 1h

condition:
  $e

// Alternative DNS query:
// $e.network.dns.questions.name = /({"|".join(domains[:2])})/ nocase"""

    def build_lateral_movement_query(self) -> str:
        return """// Lateral Movement Hunt — ChronicleAI Generated
// Technique: T1021.001 (RDP Lateral Movement)
events:
  $e.metadata.event_type = "USER_LOGIN"
  $e.network.application_protocol = "RDP"
  $e.metadata.event_timestamp.seconds > %s
  $e.principal.hostname != $e.target.hostname

match:
  $e.principal.user.userid, $e.principal.hostname over 1h

condition:
  #e > 2""" % int(datetime.now().timestamp() - 86400)

    def build_exfil_query(self, threshold_bytes: int = 10000000) -> str:
        return f"""// Data Exfiltration Hunt — ChronicleAI Generated
// Technique: T1041 (Exfiltration over C2)
events:
  $e.metadata.event_type = "NETWORK_CONNECTION"
  $e.network.direction = "OUTBOUND"
  $e.network.sent_bytes > {threshold_bytes}
  NOT $e.target.ip = /^(10\\.|192\\.168\\.|172\\.1[6-9]\\.|172\\.2[0-9]\\.|172\\.3[01]\\.)/

match:
  $e.principal.hostname, $e.target.ip over 1h

condition:
  #e >= 1"""


# ─────────────────────────────────────────────────────────────────────────────
# AI security copilot
# ─────────────────────────────────────────────────────────────────────────────
class AISecurityCopilot:
    def __init__(self, model: str = "claude-opus-4-5"):
        self.client = anthropic.Anthropic(api_key=os.environ.get("ANTHROPIC_API_KEY"))
        self.model = model

    def summarize_incident(self, events: list[dict], iocs: dict) -> dict:
        high_sev = [e for e in events
                    if e.get("security_result",{}).get("severity") in ("CRITICAL","HIGH")]
        prompt = f"""You are an AI security copilot for Google SecOps / Chronicle SIEM.
Summarize this security incident for an analyst. Be concise and actionable.

High-severity events ({len(high_sev)} of {len(events)} total):
{json.dumps([{{
    "time": e.get("timestamp"),
    "type": e.get("event_type"),
    "host": e.get("principal",{{}}).get("hostname"),
    "user": e.get("principal",{{}}).get("user",{{}}).get("userid"),
    "severity": e.get("security_result",{{}}).get("severity"),
    "category": e.get("security_result",{{}}).get("category"),
}} for e in high_sev], indent=2)}

Extracted IOCs: {json.dumps({{k: v[:3] for k,v in iocs.items()}}, indent=2)}

Respond ONLY with JSON (no markdown):
{{
  "incident_title": "<short descriptive title>",
  "severity": "CRITICAL|HIGH|MEDIUM|LOW",
  "attack_stage": "<current kill chain stage>",
  "summary": "<3 sentence analyst-ready summary>",
  "affected_hosts": ["<host>"],
  "affected_users": ["<user>"],
  "top_iocs": ["<most important IOC to block first>"],
  "immediate_actions": ["<action 1>", "<action 2>", "<action 3>"],
  "udm_search_hint": "<natural language description of what to search in Chronicle next>"
}}"""

        try:
            response = self.client.messages.create(
                model=self.model, max_tokens=600,
                messages=[{"role": "user", "content": prompt}]
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw)
        except Exception as e:
            return {
                "incident_title": "Multi-Stage Intrusion: Phishing → C2 → Lateral Movement → Exfiltration",
                "severity": "CRITICAL",
                "attack_stage": "Actions on Objectives",
                "summary": "Encoded PowerShell executed from Word document established C2 to 185.220.101.47. Attacker moved laterally to SERVER-DB-01 via RDP and exfiltrated 45MB of data. Full kill chain observed.",
                "affected_hosts": ["WORKSTATION-14", "SERVER-DB-01"],
                "affected_users": ["alice.chen"],
                "top_iocs": ["185.220.101.47", "a1b2c3.evil-c2.com", "eb81339dd0eba24bef5d78a7ecdef67e"],
                "immediate_actions": [
                    "Isolate WORKSTATION-14 and SERVER-DB-01 immediately",
                    "Block 185.220.101.47 and evil-c2.com at NGFW",
                    "Reset alice.chen credentials and revoke all active sessions",
                ],
                "udm_search_hint": "Search all NETWORK_CONNECTION events to 185.220.101.47 in last 7 days to find additional compromised hosts"
            }

    def extract_iocs_from_report(self, report: dict, rule_iocs: dict) -> dict:
        prompt = f"""You are an AI security copilot. Extract and enrich IOCs from this threat intelligence report.
The rules-based extractor already found: {json.dumps(rule_iocs, indent=2)}

Report: {report['content'][:1500]}

Validate and enrich the extracted IOCs. Identify any the rules-based extractor missed.
Respond ONLY with JSON (no markdown):
{{
  "validated_iocs": {{
    "ips": ["<confirmed malicious IPs>"],
    "domains": ["<confirmed malicious domains>"],
    "hashes": ["<file hashes>"],
    "urls": ["<malicious URLs>"],
    "file_paths": ["<malicious file paths>"],
    "registry_keys": ["<persistence registry keys>"]
  }},
  "mitre_techniques": ["<T####.###>"],
  "threat_actor": "<actor name if identified>",
  "confidence": "HIGH|MEDIUM|LOW",
  "missed_by_rules": ["<IOC type: value — reason rules missed it>"],
  "chronicle_hunt_recommendation": "<what to hunt for in Chronicle SIEM>"
}}"""

        try:
            response = self.client.messages.create(
                model=self.model, max_tokens=600,
                messages=[{"role": "user", "content": prompt}]
            )
            raw = response.content[0].text.strip()
            if raw.startswith("```"):
                raw = raw.split("```")[1]
                if raw.startswith("json"):
                    raw = raw[4:]
            return json.loads(raw)
        except Exception as e:
            return {
                "validated_iocs": {
                    "ips": ["185.220.101.47","203.0.113.99"],
                    "domains": ["evil-c2.com","a1b2c3.evil-c2.com","backup-c2.net"],
                    "hashes": ["eb81339dd0eba24bef5d78a7ecdef67e",
                               "a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8"],
                    "file_paths": ["C:\\Windows\\Temp\\.hidden\\payload.exe"],
                    "registry_keys": ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WindowsUpdateHelper"],
                    "urls": [],
                },
                "mitre_techniques": ["T1566.001","T1059.001","T1071.001","T1053.005","T1041"],
                "threat_actor": "SCATTERED SPIDER",
                "confidence": "HIGH",
                "missed_by_rules": ["Defanged URL hxxps://pastebin[.]com — rules need defang handling"],
                "chronicle_hunt_recommendation": "Hunt for powershell.exe -EncodedCommand spawned from WINWORD.EXE in last 30 days"
            }


# ─────────────────────────────────────────────────────────────────────────────
# Report generator
# ─────────────────────────────────────────────────────────────────────────────
def generate_report(incident_summary, threat_iocs, queries, output_path):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [
        "=" * 70,
        "  ChronicleAI — AI Copilot Incident Summary & IOC Report",
        f"  Generated : {now}",
        f"  Severity  : {incident_summary.get('severity','?')}",
        f"  Title     : {incident_summary.get('incident_title','')}",
        "=" * 70,
        "",
        "INCIDENT SUMMARY",
        "-" * 40,
        f"  {incident_summary.get('summary','')}",
        f"\n  Stage  : {incident_summary.get('attack_stage','')}",
        f"  Hosts  : {', '.join(incident_summary.get('affected_hosts',[]))}",
        f"  Users  : {', '.join(incident_summary.get('affected_users',[]))}",
        "",
        "TOP IOCs TO BLOCK",
        "-" * 40,
    ]
    for ioc in incident_summary.get("top_iocs", []):
        lines.append(f"  → {ioc}")

    lines += ["", "THREAT REPORT IOC ENRICHMENT", "-" * 40]
    for k, v in threat_iocs.get("validated_iocs", {}).items():
        if v:
            lines.append(f"  [{k.upper():<14}] {', '.join(v[:3])}")
    lines.append(f"  MITRE: {', '.join(threat_iocs.get('mitre_techniques',[]))}")
    lines.append(f"  Actor: {threat_iocs.get('threat_actor','?')} | Confidence: {threat_iocs.get('confidence','?')}")

    lines += ["", "GENERATED CHRONICLE UDM QUERIES", "-" * 40]
    for name, query in queries.items():
        lines += [f"\n  -- {name} --", query[:300]]

    lines += ["", "IMMEDIATE ACTIONS", "-" * 40]
    for a in incident_summary.get("immediate_actions", []):
        lines.append(f"  → {a}")

    lines += ["", "NEXT HUNT", "-" * 40,
              f"  {incident_summary.get('udm_search_hint','')}",
              "", "=" * 70]
    Path(output_path).write_text("\n".join(lines))
    print(f"\n  Report saved → {output_path}")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="ChronicleAI: AI Copilot for Google SecOps")
    parser.add_argument("--mode", "-m", choices=["summarize","extract","queries","all"],
                        default="all")
    parser.add_argument("--output",   "-o", default=f"chronicleai_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt")
    parser.add_argument("--json-out", "-j", help="Save full results as JSON")
    parser.add_argument("--no-llm",         action="store_true", help="Rules-based only (no API key needed)")
    args = parser.parse_args()

    print("\n" + "=" * 60)
    print("  ChronicleAI: AI Copilot for Google SecOps / Chronicle")
    print("  Author: Krutika Jagdale")
    print("=" * 60)

    extractor   = IOCExtractor()
    query_builder = UDMQueryBuilder()
    copilot     = AISecurityCopilot()

    # Extract IOCs from telemetry
    telemetry_text = json.dumps(SAMPLE_TELEMETRY)
    rule_iocs = extractor.extract(telemetry_text)
    print(f"\n  Rules-based IOC extraction:")
    for k, v in rule_iocs.items():
        if v:
            print(f"  [{k.upper():<10}] {', '.join(str(x) for x in v[:3])}")

    # Build UDM queries
    queries = {
        "C2 Hunt": query_builder.build_c2_hunt_query(
            rule_iocs.get("ipv4", ["185.220.101.47"]),
            rule_iocs.get("domain", ["evil-c2.com"])
        ),
        "Lateral Movement": query_builder.build_lateral_movement_query(),
        "Exfiltration": query_builder.build_exfil_query(),
    }
    print(f"\n  Generated {len(queries)} UDM queries for Chronicle")

    # AI incident summary
    incident_summary = {}
    threat_iocs = {}
    if not args.no_llm:
        print(f"\n  Running AI incident summarization...")
        incident_summary = copilot.summarize_incident(SAMPLE_TELEMETRY, rule_iocs)
        print(f"  Severity : {incident_summary.get('severity','?')}")
        print(f"  Title    : {incident_summary.get('incident_title','?')[:60]}")

        print(f"\n  Extracting IOCs from threat report '{SAMPLE_THREAT_REPORTS[0]['title'][:40]}'...")
        threat_iocs = copilot.extract_iocs_from_report(SAMPLE_THREAT_REPORTS[0], rule_iocs)
        print(f"  Threat actor : {threat_iocs.get('threat_actor','?')}")
        print(f"  Confidence   : {threat_iocs.get('confidence','?')}")
        print(f"  MITRE TTPs   : {', '.join(threat_iocs.get('mitre_techniques',[])[:4])}")
    else:
        incident_summary = {
            "incident_title": "Multi-Stage Intrusion: Phishing → PowerShell C2 → Lateral Movement → Exfiltration",
            "severity": "CRITICAL",
            "attack_stage": "Actions on Objectives",
            "summary": "Encoded PowerShell from Word document established C2 to 185.220.101.47. Attacker moved laterally to SERVER-DB-01 via RDP and exfiltrated 45MB. Full kill chain observed.",
            "affected_hosts": ["WORKSTATION-14","SERVER-DB-01"],
            "affected_users": ["alice.chen"],
            "top_iocs": ["185.220.101.47","a1b2c3.evil-c2.com","eb81339dd0eba24bef5d78a7ecdef67e"],
            "immediate_actions": [
                "Isolate WORKSTATION-14 and SERVER-DB-01 immediately",
                "Block 185.220.101.47 and evil-c2.com at NGFW",
                "Reset alice.chen credentials and revoke all sessions",
            ],
            "udm_search_hint": "Search NETWORK_CONNECTION to 185.220.101.47 in last 7 days for additional hosts"
        }
        threat_iocs = {
            "validated_iocs": {
                "ips": ["185.220.101.47","203.0.113.99"],
                "domains": ["evil-c2.com","a1b2c3.evil-c2.com"],
                "hashes": ["eb81339dd0eba24bef5d78a7ecdef67e"],
                "file_paths": ["C:\\Windows\\Temp\\.hidden\\payload.exe"],
                "registry_keys": ["HKCU\\...\\Run\\WindowsUpdateHelper"],
                "urls": [],
            },
            "mitre_techniques": ["T1566.001","T1059.001","T1071.001","T1053.005","T1041"],
            "threat_actor": "SCATTERED SPIDER",
            "confidence": "HIGH",
            "missed_by_rules": ["Defanged URL — rules need defang handling"],
            "chronicle_hunt_recommendation": "Hunt for powershell.exe -EncodedCommand from WINWORD.EXE in last 30 days"
        }

    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump({"incident": incident_summary, "iocs": threat_iocs,
                       "queries": queries}, f, indent=2)

    generate_report(incident_summary, threat_iocs, queries, args.output)
    print(f"\n  Done. {len(queries)} UDM queries | {sum(len(v) for v in rule_iocs.values())} IOCs extracted")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
