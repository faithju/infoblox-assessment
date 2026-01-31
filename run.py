#!/usr/bin/env python3
# entry point for the script when run directly
import csv
import json
import re
import ipaddress
from pathlib import Path
from typing import Any, Dict, List, Tuple

# set up file paths relative to this script
HERE = Path(__file__).parent
INPUT_CSV = HERE / "inventory_raw.csv"
OUTPUT_CSV = HERE / "inventory_clean.csv"
ANOMALIES_JSON = HERE / "anomalies.json"

# basic regex patterns reused across normalization steps
EMAIL_RE = re.compile(r"[\w\.\+\-]+@[\w\-]+\.[\w\.\-]+")
LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def add_issue(issues: List[Dict[str, Any]], field: str, issue_type: str, value: Any, recommended_action: str) -> None:
    # helper to standardize how issues are recorded
    issues.append(
        {
            "field": field,
            "type": issue_type,
            "value": value,
            "recommended_action": recommended_action,
        }
    )


def normalize_ip(raw_ip: Any, steps: List[str], issues: List[Dict[str, Any]]) -> Tuple[str, str, str, str, str]:
    # normalize ipv4/ipv6 values and capture any anomalies
    if raw_ip is None:
        add_issue(issues, "ip", "missing", raw_ip, "Provide a valid IP address")
        return "", "false", "", "", ""
    s = str(raw_ip).strip()
    steps.append("ip_trim")
    if s == "" or s.lower() in {"n/a", "na", "none", "null"}:
        add_issue(issues, "ip", "missing", raw_ip, "Provide a valid IP address")
        return "", "false", "", "", ""

    # strip ipv6 zone index if present
    zone_stripped = s.split("%", 1)[0] if "%" in s else s
    if "%" in s:
        steps.append("ip_strip_zone_index")
        add_issue(issues, "ip", "ipv6_zone_index_stripped", s, "Verify IPv6 zone index handling if relevant")

    # clean up ipv4 leading zeros if possible
    parts = zone_stripped.split(".")
    if len(parts) == 4:
        try:
            octets = [str(int(p)) for p in parts]
            if all(0 <= int(o) <= 255 for o in octets):
                zone_stripped = ".".join(octets)
                steps.append("ipv4_leading_zero_normalized")
        except ValueError:
            pass

    try:
        ip_obj = ipaddress.ip_address(zone_stripped)
    except ValueError:
        add_issue(issues, "ip", "invalid_ip_format", s, "Correct IP format (IPv4/IPv6) or mark for review")
        return s, "false", "", "", ""

    if isinstance(ip_obj, ipaddress.IPv4Address):
        # ipv4-specific handling
        steps.append("ipv4_parse")
        ip_out = str(ip_obj)
        reverse_ptr = ip_obj.reverse_pointer
        steps.append("reverse_ptr_derived")
        o = list(map(int, ip_out.split(".")))
        is_rfc1918 = o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168)
        subnet = f"{o[0]}.{o[1]}.{o[2]}.0/24" if is_rfc1918 else ""
        if subnet:
            steps.append("subnet_derived_rfc1918_/24")
        if is_rfc1918 and o[3] == 0:
            add_issue(issues, "ip", "potential_network_id", ip_out, "Verify if this IP is intended to be a host address")
        if is_rfc1918 and o[3] == 255:
            add_issue(issues, "ip", "potential_broadcast", ip_out, "Verify if this IP is intended to be a host address")
        return ip_out, "true", "4", subnet, reverse_ptr

    # fallback for ipv6
    steps.append("ipv6_parse")
    ip_out = ip_obj.compressed
    return ip_out, "true", "6", "", ""


def normalize_mac(raw_mac: Any, steps: List[str], issues: List[Dict[str, Any]]) -> Tuple[str, str]:
    # canonicalize mac addresses into colon-separated hex
    if raw_mac is None:
        add_issue(issues, "mac", "missing", raw_mac, "Provide MAC address if available")
        return "", "false"
    s = str(raw_mac).strip()
    steps.append("mac_trim")
    if s == "":
        add_issue(issues, "mac", "missing", raw_mac, "Provide MAC address if available")
        return "", "false"
    s = s.lower()
    steps.append("mac_lower")
    stripped = re.sub(r"[^0-9a-f]", "", s)
    steps.append("mac_delims_removed")
    if len(stripped) != 12:
        add_issue(issues, "mac", "wrong_length", raw_mac, "MAC should have 12 hex digits (6 bytes)")
        return s, "false"
    if not re.fullmatch(r"[0-9a-f]{12}", stripped):
        add_issue(issues, "mac", "non_hex_chars", raw_mac, "MAC must be hexadecimal")
        return s, "false"
    mac_out = ":".join(stripped[i : i + 2] for i in range(0, 12, 2))
    steps.append("mac_canonicalize")
    return mac_out, "true"


def normalize_hostname(raw_hostname: Any, steps: List[str], issues: List[Dict[str, Any]]) -> Tuple[str, str]:
    # validate a single dns hostname label
    if raw_hostname is None:
        add_issue(issues, "hostname", "missing", raw_hostname, "Provide hostname if available")
        return "", "false"
    h = str(raw_hostname).strip()
    steps.append("hostname_trim")
    if h == "":
        add_issue(issues, "hostname", "missing", raw_hostname, "Provide hostname if available")
        return "", "false"
    h = h.lower()
    steps.append("hostname_lower")
    if h.endswith("."):
        h = h.rstrip(".")
        steps.append("hostname_strip_trailing_dot")
    if len(h) > 63:
        add_issue(issues, "hostname", "too_long", h, "Hostname label must be <= 63 chars")
        return h, "false"
    if not LABEL_RE.fullmatch(h):
        add_issue(issues, "hostname", "invalid_format", h, "Use DNS-safe label: a-z0-9 and hyphens; no leading/trailing hyphen")
        return h, "false"
    return h, "true"


def fqdn_is_valid(fqdn: str) -> bool:
    # lightweight fqdn validation helper
    if fqdn == "" or len(fqdn) > 253:
        return False
    if "." not in fqdn:
        return False
    labels = fqdn.split(".")
    return all(LABEL_RE.fullmatch(lbl) for lbl in labels)


def normalize_fqdn_and_consistency(
    raw_fqdn: Any,
    hostname: str,
    hostname_valid: str,
    steps: List[str],
    issues: List[Dict[str, Any]],
) -> Tuple[str, str, str, str]:
    # normalize fqdn and check consistency with hostname
    if raw_fqdn is None:
        return "", "", hostname, hostname_valid
    f = str(raw_fqdn).strip()
    steps.append("fqdn_trim")
    if f == "":
        return "", "", hostname, hostname_valid
    f = f.lower()
    steps.append("fqdn_lower")
    if f.endswith("."):
        f = f.rstrip(".")
        steps.append("fqdn_strip_trailing_dot")
    if not fqdn_is_valid(f):
        add_issue(issues, "fqdn", "invalid_format", f, "Provide valid FQDN (labels separated by dots)")
        return f, "false", hostname, hostname_valid
    left_label = f.split(".", 1)[0]
    if hostname == "":
        steps.append("hostname_derived_from_fqdn")
        hostname = left_label
        hostname_valid = "true" if LABEL_RE.fullmatch(hostname) else "false"
    if hostname != "" and LABEL_RE.fullmatch(hostname):
        consistent = "true" if hostname == left_label else "false"
        if consistent == "false":
            add_issue(issues, "fqdn", "hostname_fqdn_mismatch", {"hostname": hostname, "fqdn": f}, "Make hostname match left-most FQDN label or correct FQDN")
        return f, consistent, hostname, hostname_valid
    add_issue(issues, "hostname", "invalid_format", hostname, "Fix hostname format or derive from FQDN")
    return f, "false", hostname, hostname_valid


def normalize_owner(raw_owner: Any, steps: List[str], issues: List[Dict[str, Any]]) -> Tuple[str, str, str]:
    # extract owner display name, email, and team if present
    if raw_owner is None:
        return "", "", ""
    s = str(raw_owner).strip()
    steps.append("owner_trim")
    if s == "":
        return "", "", ""
    s = re.sub(r"\s+", " ", s)
    steps.append("owner_ws_collapse")
    email_match = EMAIL_RE.search(s)
    owner_email = email_match.group(0).lower() if email_match else ""
    if owner_email:
        steps.append("owner_email_extracted")
    team_match = re.search(r"\(([^)]+)\)", s)
    owner_team = team_match.group(1).strip().lower() if team_match else ""
    if owner_team:
        steps.append("owner_team_from_parentheses")
    owner_display = s
    if owner_email:
        owner_display = owner_display.replace(email_match.group(0), "").strip()
    if team_match:
        owner_display = re.sub(r"\([^)]+\)", "", owner_display).strip()
    owner_display = re.sub(r"\s+", " ", owner_display).strip()
    if owner_display == "" and owner_team:
        owner_display = owner_team
        steps.append("owner_set_from_team")
    return owner_display, owner_email, owner_team


def normalize_device_type(raw_device_type: Any, steps: List[str], issues: List[Dict[str, Any]]) -> Tuple[str, str]:
    # map free-text device types to a controlled vocabulary
    allowed = {
        "server",
        "workstation",
        "router",
        "switch",
        "firewall",
        "load_balancer",
        "access_point",
        "printer",
        "iot",
        "vm_host",
        "storage",
        "unknown",
    }
    if raw_device_type is None:
        add_issue(issues, "device_type", "missing", raw_device_type, "Provide device type if available")
        return "unknown", "0.0"
    s = str(raw_device_type).strip().lower()
    steps.append("device_type_trim")
    steps.append("device_type_lower")
    if s == "" or s in {"n/a", "na", "none", "null"}:
        add_issue(issues, "device_type", "missing", raw_device_type, "Provide device type if available")
        return "unknown", "0.0"
    rules = [
        ({"load balancer", "load_balancer", "lb", "f5"}, "load_balancer", 0.80),
        ({"firewall", "fw"}, "firewall", 0.90),
        ({"switch", "l2"}, "switch", 0.90),
        ({"router", "gw", "gateway"}, "router", 0.80),
        ({"access point", "access_point", "ap"}, "access_point", 0.85),
        ({"printer"}, "printer", 0.95),
        ({"iot", "camera", "cam"}, "iot", 0.70),
        ({"vm_host", "vmhost", "hypervisor", "esxi"}, "vm_host", 0.80),
        ({"storage", "nas", "san"}, "storage", 0.80),
        ({"workstation", "laptop", "desktop"}, "workstation", 0.80),
        ({"server"}, "server", 0.95),
    ]
    matches = []
    for keys, dtype, conf in rules:
        if s == dtype or s in keys:
            matches.append((dtype, conf))
            continue
        for k in keys:
            if re.search(rf"\b{re.escape(k)}\b", s):
                matches.append((dtype, conf))
                break
    if not matches and s in allowed:
        return s, "0.90"
    if len(matches) == 1:
        dtype, conf = matches[0]
        return dtype, f"{conf:.2f}"
    if len(matches) > 1:
        add_issue(issues, "device_type", "ambiguous_multi_match", s, "Clarify device type; multiple categories matched")
        return "unknown", "0.30"
    add_issue(issues, "device_type", "unrecognized", s, "Map device type to controlled vocabulary or mark unknown")
    return "unknown", "0.20"


def normalize_site(raw_site: Any, steps: List[str], issues: List[Dict[str, Any]]) -> Tuple[str, str]:
    # normalize site/location strings into a stable slug
    if raw_site is None:
        return "", ""
    s = str(raw_site).strip()
    steps.append("site_trim")
    if s == "" or s.lower() in {"n/a", "na", "none", "null"}:
        return "", ""
    s_lower = s.lower()
    steps.append("site_lower")
    slug = re.sub(r"[^a-z0-9]+", "_", s_lower).strip("_")
    slug = re.sub(r"_+", "_", slug)
    steps.append("site_slugify")
    alias_map = {
        "hq": "hq",
        "hq_bldg_1": "hq_building_1",
        "hq_building_1": "hq_building_1",
        "hq_building": "hq_building_1",
        "blr": "blr_campus",
        "blr_campus": "blr_campus",
        "dc_1": "dc_1",
        "lab_1": "lab_1",
    }
    canonical = alias_map.get(slug, slug)
    if canonical != slug:
        steps.append("site_alias_mapped")
    return slug, canonical


def main() -> None:
    # main csv processing loop
    anomalies: List[Dict[str, Any]] = []
    with open(INPUT_CSV, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        out_fieldnames = [
            "ip", "ip_valid", "ip_version", "subnet_cidr",
            "hostname", "hostname_valid", "fqdn", "fqdn_consistent", "reverse_ptr",
            "mac", "mac_valid",
            "owner", "owner_email", "owner_team",
            "device_type", "device_type_confidence",
            "site", "site_normalized",
            "source_row_id", "normalization_steps",
        ]
        with open(OUTPUT_CSV, "w", newline="", encoding="utf-8") as g:
            writer = csv.DictWriter(g, fieldnames=out_fieldnames)
            writer.writeheader()
            for row in reader:
                # per-row normalization state
                steps: List[str] = []
                issues: List[Dict[str, Any]] = []
                source_row_id = (row.get("source_row_id") or "").strip()

                ip_out, ip_valid, ip_version, subnet_cidr, reverse_ptr = normalize_ip(row.get("ip"), steps, issues)
                mac_out, mac_valid = normalize_mac(row.get("mac"), steps, issues)
                hostname_out, hostname_valid = normalize_hostname(row.get("hostname"), steps, issues)
                fqdn_out, fqdn_consistent, hostname_out, hostname_valid = normalize_fqdn_and_consistency(
                    row.get("fqdn"),
                    hostname_out,
                    hostname_valid,
                    steps,
                    issues,
                )
                owner_out, owner_email, owner_team = normalize_owner(row.get("owner"), steps, issues)
                device_type_out, device_type_conf = normalize_device_type(row.get("device_type"), steps, issues)
                site_out, site_norm = normalize_site(row.get("site"), steps, issues)

                out_row = {
                    "ip": ip_out,
                    "ip_valid": ip_valid,
                    "ip_version": ip_version,
                    "subnet_cidr": subnet_cidr,
                    "hostname": hostname_out,
                    "hostname_valid": hostname_valid,
                    "fqdn": fqdn_out,
                    "fqdn_consistent": fqdn_consistent,
                    "reverse_ptr": reverse_ptr,
                    "mac": mac_out,
                    "mac_valid": mac_valid,
                    "owner": owner_out,
                    "owner_email": owner_email,
                    "owner_team": owner_team,
                    "device_type": device_type_out,
                    "device_type_confidence": device_type_conf,
                    "site": site_out,
                    "site_normalized": site_norm,
                    "source_row_id": source_row_id,
                    "normalization_steps": "|".join(steps),
                }
                writer.writerow(out_row)

                # collect anomalies separately for review
                if issues:
                    anomalies.append(
                        {
                            "source_row_id": source_row_id,
                            "issues": issues,
                            "recommended_actions": sorted({iss["recommended_action"] for iss in issues}),
                        }
                    )
    with open(ANOMALIES_JSON, "w", encoding="utf-8") as h:
        json.dump(anomalies, h, indent=2)
    print(f"Wrote {OUTPUT_CSV} and {ANOMALIES_JSON}")


if __name__ == "__main__":
    # standard python entry guard
    main()
