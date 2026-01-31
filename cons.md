# cons.md (Template)
List at least 3 concrete limitations and tradeoffs of your approach.

Limitations and Tradeoffs 
1. No external source of truth
This pipeline only uses the data provided in inventory_raw.csv. It does not connect to external systems like a CMDB, directory service, or DNS platform. Because of that, fields such as owner, device type, and site can only be normalized based on what’s already in the file, not verified against an authoritative source.

2. Heuristic network assumptions
Subnet information for IPv4 addresses is inferred using a simple /24 heuristic for private address space. This works well for normalization and demonstration purposes but may not reflect how networks are actually designed in environments with mixed or non-standard subnetting.

3. Limited IPv6 enrichment
IPv6 addresses are validated and normalized, but the pipeline does not attempt to derive IPv6 reverse PTR records or subnet information. This avoids making incorrect assumptions, but it means IPv6 records are less enriched than IPv4 ones.

4. Missing and ambiguous data is not auto-resolved
When values like MAC address, device type, or owner information are missing or unclear, the pipeline flags them instead of guessing. This keeps the output trustworthy, but it does mean some records will require manual review or enrichment downstream.

5. Rule-based classification can miss edge cases
Device type classification is based on keyword rules and a controlled vocabulary. While this approach is transparent and easy to reason about, it may misclassify uncommon devices or fail to recognize new categories without updating the rules.

