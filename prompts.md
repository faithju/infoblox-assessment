# prompts.md (Template)

Document each LLM interaction: prompt, constraint, expected output format, and 1–2 lines of rationale.

ChatGPT was used during development as a coding assistant to support implementation of deterministic validation logic. No LLM was used at runtime, and no LLM was used to infer, correct, or modify data values in the final outputs. 

All the following prompts will be prompts I entered into ChatGPT. 


Prompt 1- Pipeline Scaffolding 
(Uploaded inventory_raw.csv, run.py) 
Build me a pipeline in Python for cleaning and validating network inventory data for IPAM/DNS workflows, with the script that: reads inventory_raw.csv using csv.DictReader, iterates row by row applying validation and normalization functions, writes a normalized inventory_clean.csv with a fixed output schema, writes anomalies.json capturing row-level issues and recommended actions, and uses a single entry point (run.py) and relative file paths for reproducibility. Do not infer or modify data values, focus only on code structure and file I/O patterns


Prompt 2- IP parsing edge cases 
(inventory_raw.csv has already been uploaded) 
This csv file contains network inventory records with an 'ip' column, using Python, design deterministic logic to validate and normalize IP addresses for IPAM workflows. Make sure to handle IPv4 and IPv6 addresses, normalize IPv4 addresses with leading zeros (e.g., 192.168.010.005), detect invalid IP formats (wrong octet counts, out-of-range values, non-numeric input), handle IPv6 zone indices by stripping and flagging, and return canonical IP strings and validity flags. Do not infer IP usage or correct invalid values automatically.


Prompt 3- MAC address normalization based on uploaded inventory schema
(inventory_raw.csv has already been uploaded) 
Given this csv with a 'mac' column containing network inventory data, give me a deterministic python approach to normalize MAC addresses. Make sure you accept common MAC address formats (ex. AA-BB-CC-DD-EE-FF, aa:bb:cc: etc. , aabb.ccdd.eeff etc.), normalize to lowercase, colon-separated canonical form, validate hexadecimal length and characters, return explicit validity flags, do not infer missing MAC addresses or fabricate values. 

