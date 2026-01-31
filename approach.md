# approach.md (Template)
Explain your pipeline (rules → LLM), constraints, and how to reproduce end‑to‑end.

This is a deterministic-first data cleaning and validation pipeline, with the goal being to transform inventory_raw.csv into a normalized, traceable and operator-friendly format, while flagging anomalies without silently dropping or overwriting data. The pipeline prioritizes explicit rules and reproducibility. AI/LLM usage was applied during development to iterate on eterminstic validation code (IP parsing, MAC normalization.) 


Explaining Pipeline: 
All data processing is handled using deterministic rules implemented in run.py. Each record is processed independently and undergoes validation and normalization across the following fields:
- IP Address
IPv4 and IPv6 addresses are validated using standard parsing. IPv4 addresses with leading zeros are normalized, IPv6 zone indices are stripped and flagged, and derived fields such as ip_version, subnet_cidr (heuristic /24 for RFC1918 addresses), and reverse_ptr are generated where applicable. Potential broadcast and network IDs are flagged but retained.

- MAC Address
MAC addresses are normalized by removing delimiters, lowercasing, and reformatting into canonical colon-separated form. Invalid or missing values are flagged without inference.

- Hostname and FQDN
Hostnames are validated as DNS-safe single labels. FQDNs are structurally validated and checked for consistency with hostnames. When a hostname is missing but an FQDN is present, the hostname is deterministically derived from the left-most FQDN label.

- Owner
Owner fields are parsed deterministically. Explicit email addresses are extracted when present, and team names are captured from parenthetical notation. No ownership information is inferred or guessed.

- Device Type
Device types are classified using a rule-based mapping to a controlled vocabulary. Confidence scores reflect the strength of keyword matches. Ambiguous or missing values are mapped to unknown with low confidence.

- Site
Site values are normalized through trimming, lowercasing, slugification, and alias mapping to produce canonical site identifiers.

All transformations applied to a record are logged in a normalization_steps field to ensure transparency and auditability.

Anomaly Reporting
The pipeline puts structured anomalities to anomalies.json. Each anomaly includes the source row identifier, affected field, issue type, original value, and a recommended operator action. 


AI/LLM Usage 

ChatGPT was used during development as a coding assistant to help scaffold and iterate on deterministic validation logic (e.g., IP parsing edge cases and normalization patterns). All data validation rules, thresholds, and anomaly definitions were explicitly reviewed and implemented deterministically, and no LLM was used to infer, correct, or modify data values in the final outputs.

Reproducibility 
The entire pipeline is reproducible via a single entry point being: python run.py 
This will regenerate inventory_clean.csv and anomalies.json from inventory_raw.csv. 










