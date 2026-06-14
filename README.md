# ChronicleAI: AI Copilot for Google SecOps — SIEM Query Builder & Incident Summarizer

> AI security copilot for Google SecOps / Chronicle SIEM. Extracts IOCs from raw telemetry and unstructured threat reports, generates Chronicle UDM/YARA-L hunt queries, and summarizes incidents for analyst review.

## What It Does
| Feature | Description |
|---|---|
| IOC extraction | Pulls IPs, domains, hashes, file paths, registry keys from any text |
| UDM query builder | Auto-generates C2 hunt, lateral movement, and exfil queries |
| Incident summarizer | AI copilot reads SIEM events and writes analyst-ready summary |
| Threat report enrichment | Validates and enriches IOCs from unstructured CTI reports |

## Requirements
```bash
pip install anthropic
export ANTHROPIC_API_KEY="your-key"  # optional
```

## Usage
```bash
python chronicleai.py --no-llm      # IOC extraction + UDM queries, no key needed
python chronicleai.py               # + AI incident summary and IOC enrichment
python chronicleai.py --mode summarize
python chronicleai.py --mode extract
```

## Author
**Krutika Jagdale** | M.S. Cybersecurity, University of Colorado Denver
[GitHub](https://github.com/Kruti3101) | License: MIT
