"""Deterministic synthetic cybersecurity dataset generator for AgentAI-031.

Generates realistic 90-day enterprise telemetry across 5 sources (100K+ events),
assets, users, threat intel IOCs, labeled alerts, CVEs, and phishing campaigns.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import numpy as np
import pandas as pd

from src.config import DATA_DIR

SEED = 42

DEPARTMENTS = ["Engineering", "Finance", "HR", "Sales", "IT Ops", "Executive", "Legal", "Marketing"]
LOCATIONS = ["US-East", "US-West", "EU-Central", "AP-South"]
COUNTRIES = ["US", "GB", "DE", "IN", "SG", "CA", "NL", "AU"]
SUSPICIOUS_COUNTRIES = ["RU", "KP", "IR", "CN", "BR", "NG"]

ASSET_TYPES = ["server", "workstation", "cloud", "db", "network"]
OS_BY_TYPE = {
    "server": ["Ubuntu 22.04 LTS", "RHEL 9", "Windows Server 2022"],
    "workstation": ["Windows 11 Pro", "macOS 14.5", "Ubuntu 24.04"],
    "cloud": ["Amazon Linux 2023", "Alpine Linux 3.19", "ContainerOS"],
    "db": ["RHEL 9 (PostgreSQL)", "Ubuntu 22.04 (MySQL)", "Windows Server 2022 (MSSQL)"],
    "network": ["Cisco IOS-XE", "Palo Alto PAN-OS 11", "FortiOS 7.4"],
}

CRITICALITIES = ["Low", "Medium", "High", "Critical"]
PRIVILEGE_LEVELS = ["Standard", "Power", "Admin", "Service"]

BENIGN_DOMAINS = [
    "github.com", "microsoft.com", "googleapis.com", "amazonaws.com",
    "slack.com", "okta.com", "zoom.us", "cloudflare.com", "office365.com",
]
MALICIOUS_DOMAINS = [
    "evil-c2-sync.com", "update-auth-portal.net", "cdn-payloads.org",
    "secure-login-verify.co", "exfil-dropzone.ru", "invoice-doc-share.xyz",
    "cloud-backup-mirror.top", "darkrelay-node.info",
]

CVE_TEMPLATES = [
    ("Remote Code Execution in OpenSSH", 9.8, True, True),
    ("Privilege Escalation in Linux Kernel Netfilter", 7.8, True, True),
    ("SQL Injection in Enterprise Web Portal", 8.6, True, True),
    ("Authentication Bypass in VPN Gateway", 9.4, True, False),
    ("Cross-Site Scripting in Admin Console", 6.1, False, True),
    ("Buffer Overflow in TLS Library", 7.5, False, True),
    ("Deserialization Flaw in Java Microservice", 8.8, True, True),
    ("Information Disclosure in Cloud Metadata API", 5.9, False, True),
    ("Command Injection in Network Management Agent", 9.1, True, False),
    ("Path Traversal in Document Viewer", 6.5, False, True),
]


def _generate_assets(rng: np.random.Generator, n_assets: int = 200) -> pd.DataFrame:
    rows = []
    for i in range(1, n_assets + 1):
        atype = rng.choice(ASSET_TYPES, p=[0.25, 0.40, 0.15, 0.10, 0.10])
        dept = rng.choice(DEPARTMENTS)
        if atype in ("db", "network"):
            crit = rng.choice(["High", "Critical"], p=[0.45, 0.55])
        elif atype == "server":
            crit = rng.choice(CRITICALITIES, p=[0.10, 0.25, 0.40, 0.25])
        elif atype == "cloud":
            crit = rng.choice(CRITICALITIES, p=[0.15, 0.35, 0.35, 0.15])
        else:
            crit = rng.choice(CRITICALITIES, p=[0.35, 0.45, 0.15, 0.05])

        prefix = {"server": "srv", "workstation": "wks", "cloud": "cld", "db": "db", "network": "net"}[atype]
        subnet = {"server": 10, "workstation": 20, "cloud": 30, "db": 40, "network": 50}[atype]
        rows.append({
            "asset_id": f"AST-{i:04d}",
            "hostname": f"{prefix}-{dept[:3].lower()}-{i:03d}.corp.local",
            "type": atype,
            "owner": f"owner_{rng.integers(1, 80):03d}",
            "department": dept,
            "criticality": crit,
            "os": rng.choice(OS_BY_TYPE[atype]),
            "ip": f"10.{subnet}.{(i // 250) + 1}.{(i % 250) + 1}",
            "location": rng.choice(LOCATIONS),
        })
    return pd.DataFrame(rows)


def _generate_users(rng: np.random.Generator, base_end: datetime, n_users: int = 300) -> pd.DataFrame:
    first_names = ["Alice", "Bob", "Carol", "David", "Elena", "Frank", "Grace", "Henry", "Iris", "Jack", "Kate", "Liam", "Maya", "Noah", "Olivia", "Paul"]
    last_names = ["Smith", "Patel", "Kim", "Garcia", "Chen", "Johnson", "Miller", "Davis", "Wilson", "Brown", "Taylor", "Anderson"]
    rows = []
    for i in range(1, n_users + 1):
        dept = rng.choice(DEPARTMENTS)
        if dept == "IT Ops":
            priv = rng.choice(PRIVILEGE_LEVELS, p=[0.20, 0.25, 0.40, 0.15])
        elif dept == "Executive":
            priv = rng.choice(PRIVILEGE_LEVELS, p=[0.30, 0.50, 0.20, 0.00])
        else:
            priv = rng.choice(PRIVILEGE_LEVELS, p=[0.70, 0.18, 0.07, 0.05])
        mfa = bool(rng.random() < (0.92 if priv in ("Admin", "Power") else 0.78))
        last_login = base_end - timedelta(hours=int(rng.integers(1, 240)))
        rows.append({
            "user_id": f"USR-{i:04d}",
            "name": f"{rng.choice(first_names)} {rng.choice(last_names)}",
            "dept": dept,
            "role": f"{dept} {'Administrator' if priv == 'Admin' else 'Specialist'}",
            "privilege_level": priv,
            "mfa_enabled": mfa,
            "last_login": last_login.strftime("%Y-%m-%dT%H:%M:%SZ"),
        })
    return pd.DataFrame(rows)


def _generate_threat_intel(rng: np.random.Generator, base_start: datetime, n_iocs: int = 500) -> pd.DataFrame:
    sources = ["AlienVault OTX", "Abuse.ch", "MISP Community", "CrowdStrike Intel", "Recorded Future"]
    actors = ["APT29", "Lazarus", "FIN7", "LockBit", "WizardSpider", "TA505", "Unknown"]
    rows = []
    for i in range(1, n_iocs + 1):
        if i <= 200:
            itype = "IP"
            # Reserve 185.220.x.x and 45.155.x.x as deterministic bad external IP pools
            if i <= 100:
                val = f"185.220.{rng.integers(1, 254)}.{rng.integers(1, 254)}"
            elif i <= 190:
                val = f"45.155.{rng.integers(1, 254)}.{rng.integers(1, 254)}"
            else:
                val = f"198.51.100.{i - 189}"
        elif i <= 320:
            itype = "domain"
            if i <= 208:
                val = MALICIOUS_DOMAINS[i - 201]
            else:
                val = f"bad-node-{i}.malicious-infra.net"
        elif i <= 470:
            itype = "hash"
            val = "".join(rng.choice(list("0123456789abcdef"), size=64))
        else:
            itype = "cidr"
            val = f"192.0.2.{((i - 471) % 8) * 32}/27"

        seen = base_start + timedelta(days=int(rng.integers(0, 85)))
        rows.append({
            "ioc_id": f"IOC-{i:04d}",
            "type": itype,
            "value": val,
            "source": rng.choice(sources),
            "confidence": int(rng.integers(65, 100)),
            "threat_actor": rng.choice(actors),
            "first_seen": seen.strftime("%Y-%m-%d"),
        })
    return pd.DataFrame(rows)


def _generate_vulnerabilities(rng: np.random.Generator, assets_df: pd.DataFrame, base_end: datetime, n_cves: int = 300) -> pd.DataFrame:
    rows = []
    asset_ids = assets_df["asset_id"].tolist()
    for i in range(1, n_cves + 1):
        desc, base_cvss, exp_avail, patch_avail = CVE_TEMPLATES[i % len(CVE_TEMPLATES)]
        cvss = float(np.clip(round(base_cvss + rng.normal(0, 0.5), 1), 2.5, 10.0))
        n_aff = int(rng.integers(1, 8))
        aff = rng.choice(asset_ids, size=n_aff, replace=False).tolist()
        pub_days_ago = int(rng.integers(2, 365))
        pub_date = (base_end - timedelta(days=pub_days_ago)).strftime("%Y-%m-%d")
        patched = bool(patch_avail and (rng.random() < 0.32))
        rows.append({
            "cve_id": f"CVE-2026-{10000 + i}",
            "description": f"{desc} (Component v{rng.integers(1, 9)}.{rng.integers(0, 15)})",
            "cvss_score": cvss,
            "affected_assets": "|".join(aff),
            "exploit_available": bool(exp_avail or (cvss >= 8.5 and rng.random() < 0.6)),
            "patch_available": patch_avail,
            "published_date": pub_date,
            "patched": patched,
        })
    return pd.DataFrame(rows)


def _generate_phishing(rng: np.random.Generator, users_df: pd.DataFrame, base_start: datetime) -> pd.DataFrame:
    campaign_names = [
        "Q1 Payroll Update", "Urgent MFA Reset", "CEO Gift Card Request",
        "Cloud Storage Quota Alert", "HR Policy Acknowledgement",
        "Vendor Invoice #8842", "IT Helpdesk Password Expiry",
        "Tax Document Verification", "VPN Client Mandatory Upgrade",
        "Board Meeting Agenda Link",
    ]
    dept_click_probs = {
        "Finance": 0.24, "HR": 0.22, "Sales": 0.19, "Marketing": 0.16,
        "Executive": 0.14, "Legal": 0.11, "Engineering": 0.08, "IT Ops": 0.06,
    }
    rows = []
    # Designate 18 repeat-clicker users across high-risk depts
    repeat_clickers = set(rng.choice(users_df["user_id"].tolist(), size=18, replace=False))
    for c_idx, cname in enumerate(campaign_names, start=1):
        c_date = (base_start + timedelta(days=c_idx * 8)).strftime("%Y-%m-%d")
        for _, u in users_df.iterrows():
            dept = u["dept"]
            opened_p = 0.58 if dept in ("Finance", "HR", "Sales") else 0.45
            opened = bool(rng.random() < opened_p)
            base_click_p = dept_click_probs.get(dept, 0.12)
            if u["user_id"] in repeat_clickers:
                base_click_p = max(base_click_p, 0.55)
            clicked = bool(opened and (rng.random() < (base_click_p / opened_p)))
            rep_p = 0.35 if dept in ("IT Ops", "Engineering") else 0.16
            reported = bool(opened and not clicked and (rng.random() < rep_p))
            rows.append({
                "campaign_id": f"PHISH-{c_idx:03d}",
                "campaign_name": cname,
                "sent_date": c_date,
                "user_id": u["user_id"],
                "user_name": u["name"],
                "dept": dept,
                "sent": 1,
                "opened": int(opened),
                "clicked": int(clicked),
                "reported": int(reported),
            })
    return pd.DataFrame(rows)


def _generate_events_and_alerts(
    rng: np.random.Generator,
    assets_df: pd.DataFrame,
    users_df: pd.DataFrame,
    intel_df: pd.DataFrame,
    base_start: datetime,
    n_benign: int = 100_000,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Generate 100K+ benign events + injected multi-stage attack campaigns and 500+ labeled alerts."""
    hostnames = assets_df["hostname"].tolist()
    asset_ips = assets_df["ip"].tolist()
    host_to_ip = dict(zip(assets_df["hostname"], assets_df["ip"]))
    host_to_crit = dict(zip(assets_df["hostname"], assets_df["criticality"]))
    user_ids = users_df["user_id"].tolist()
    user_to_priv = dict(zip(users_df["user_id"], users_df["privilege_level"]))

    bad_ips = intel_df[intel_df["type"] == "IP"]["value"].tolist()
    bad_domains = intel_df[intel_df["type"] == "domain"]["value"].tolist()
    bad_hashes = intel_df[intel_df["type"] == "hash"]["value"].tolist()

    sources = ["Firewall", "Endpoint", "Identity", "Cloud", "Email"]
    source_probs = [0.30, 0.25, 0.20, 0.15, 0.10]

    src_actions = {
        "Firewall": ("network_traffic", ["ALLOW", "DENY", "DROP"]),
        "Endpoint": ("process_activity", ["PROCESS_START", "FILE_READ", "FILE_WRITE"]),
        "Identity": ("authentication", ["LOGIN_SUCCESS", "LOGIN_FAILED", "MFA_CHALLENGE", "LOGOUT"]),
        "Cloud": ("cloud_api", ["API_CALL", "S3_GET", "IAM_ASSUME_ROLE"]),
        "Email": ("email_gateway", ["EMAIL_DELIVERED", "EMAIL_BLOCKED", "LINK_CLICKED"]),
    }

    # Pre-sample benign timestamps across 90 days (business hours weighted)
    day_offsets = rng.integers(0, 90, size=n_benign)
    hour_weights = np.array([
        0.01, 0.01, 0.01, 0.01, 0.01, 0.02, 0.03, 0.05,
        0.08, 0.09, 0.09, 0.08, 0.07, 0.08, 0.08, 0.08,
        0.07, 0.05, 0.03, 0.02, 0.01, 0.01, 0.01, 0.01,
    ])
    hour_weights /= hour_weights.sum()
    hours = rng.choice(24, size=n_benign, p=hour_weights)
    minutes = rng.integers(0, 60, size=n_benign)
    seconds = rng.integers(0, 60, size=n_benign)

    chosen_sources = rng.choice(sources, size=n_benign, p=source_probs)
    chosen_users = rng.choice(user_ids, size=n_benign)
    chosen_hosts = rng.choice(hostnames, size=n_benign)
    chosen_dst_idx = rng.integers(0, len(asset_ips), size=n_benign)
    ext_octets_a = rng.integers(20, 170, size=n_benign)
    ext_octets_b = rng.integers(1, 250, size=n_benign)
    use_external = rng.random(size=n_benign) < 0.45

    benign_bytes = rng.lognormal(mean=7.2, sigma=1.1, size=n_benign).astype(int)
    benign_sev = rng.choice(["Low", "Medium", "High"], size=n_benign, p=[0.78, 0.19, 0.03])

    records = []
    gt_records = []

    for idx in range(n_benign):
        ts = base_start + timedelta(
            days=int(day_offsets[idx]),
            hours=int(hours[idx]),
            minutes=int(minutes[idx]),
            seconds=int(seconds[idx]),
        )
        src = chosen_sources[idx]
        uid = chosen_users[idx]
        host = chosen_hosts[idx]
        src_ip = host_to_ip[host]
        dst_ip = f"52.{ext_octets_a[idx]}.{ext_octets_b[idx]}.14" if use_external[idx] else asset_ips[chosen_dst_idx[idx]]
        etype, acts = src_actions[src]
        act = acts[idx % len(acts)] if src != "Identity" else ("LOGIN_FAILED" if (idx % 25 == 0) else "LOGIN_SUCCESS")
        sev = benign_sev[idx]
        b = int(benign_bytes[idx])
        domain = BENIGN_DOMAINS[idx % len(BENIGN_DOMAINS)] if src in ("Firewall", "Email", "Cloud") else ""
        proc = "chrome.exe" if src == "Endpoint" else ""
        geo = COUNTRIES[idx % len(COUNTRIES)]
        raw_obj = {"domain": domain, "process": proc, "geo": geo, "port": 443 if src != "Identity" else 22}

        records.append({
            "event_id": f"EVT-{idx + 1:06d}",
            "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source": src,
            "event_type": etype,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "user": uid,
            "host": host,
            "action": act,
            "bytes": b,
            "severity": sev,
            "raw": json.dumps(raw_obj),
        })
        gt_records.append({
            "event_id": f"EVT-{idx + 1:06d}",
            "is_malicious": 0,
            "campaign_id": "",
            "attack_type": "benign",
        })

    # Inject 90 realistic multi-stage attack campaigns (~1,800 malicious events)
    evt_counter = n_benign
    campaign_defs = ["account_takeover", "lateral_movement", "data_exfiltration", "phishing", "ransomware", "ddos"]
    alert_rows = []
    alert_counter = 0

    # Add 250 false-positive alerts from benign high-byte or failed-login events
    fp_candidates = [i for i in range(0, n_benign, 200)][:250]
    for i in fp_candidates:
        alert_counter += 1
        r = records[i]
        crit_map = {"Low": 25, "Medium": 42, "High": 58, "Critical": 68}
        exp_score = int(np.clip(crit_map.get(host_to_crit[r["host"]], 35) + rng.integers(-10, 12), 15, 68))
        exp_band = "High" if exp_score >= 70 else ("Medium" if exp_score >= 50 else "Low")
        alert_rows.append({
            "alert_id": f"ALT-{alert_counter:04d}",
            "event_id": r["event_id"],
            "timestamp": r["timestamp"],
            "source": r["source"],
            "rule_name": "Static Threshold Anomaly Rule",
            "severity": r["severity"],
            "user": r["user"],
            "host": r["host"],
            "src_ip": r["src_ip"],
            "true_positive": 0,
            "attack_type": "benign",
            "campaign_id": "",
            "expert_severity_score": exp_score,
            "expert_severity_band": exp_band,
        })

    for c_num in range(1, 91):
        camp_id = f"CAMP-{c_num:03d}"
        atype = campaign_defs[(c_num - 1) % len(campaign_defs)]
        # Put final 12 campaigns in the most recent 7 days for rich Dashboard / CISO briefing
        day_off = int(rng.integers(83, 90)) if c_num > 78 else int(rng.integers(1, 83))
        hour_off = int(rng.choice([1, 2, 3, 22, 23, 14]))
        t0 = base_start + timedelta(days=day_off, hours=hour_off, minutes=int(rng.integers(0, 40)))

        target_user = user_ids[(c_num * 3) % len(user_ids)]
        target_host = hostnames[(c_num * 2) % len(hostnames)]
        target_ip = host_to_ip[target_host]
        db_hosts = assets_df[assets_df["type"] == "db"]["hostname"].tolist()
        pivot_host = db_hosts[c_num % len(db_hosts)]
        pivot_ip = host_to_ip[pivot_host]
        ioc_ip = bad_ips[c_num % len(bad_ips)]
        ioc_dom = bad_domains[c_num % len(bad_domains)]
        ioc_hash = bad_hashes[c_num % len(bad_hashes)]
        bad_geo = SUSPICIOUS_COUNTRIES[c_num % len(SUSPICIOUS_COUNTRIES)]

        stage_specs = []
        if atype == "account_takeover":
            # 3+ failed logins + successful login from suspicious geo + cloud IAM access
            for k in range(4):
                stage_specs.append(("Identity", "authentication", ioc_ip, target_ip, "LOGIN_FAILED", 512, "High",
                                    {"geo": bad_geo, "new_device": True, "geo_velocity_kmh": 4200}))
            stage_specs.append(("Identity", "authentication", ioc_ip, target_ip, "LOGIN_SUCCESS", 1024, "Critical",
                                {"geo": bad_geo, "new_device": True, "geo_velocity_kmh": 4500}))
            stage_specs.append(("Cloud", "cloud_api", ioc_ip, pivot_ip, "IAM_ASSUME_ROLE", 4096, "Critical",
                                {"geo": bad_geo, "domain": ioc_dom, "new_device": True}))
        elif atype == "lateral_movement":
            # Compromised workstation scanning & executing powershell/psexec to DB servers
            stage_specs.append(("Endpoint", "process_activity", target_ip, target_ip, "PROCESS_START", 2048, "High",
                                {"process": "powershell.exe -enc", "file_hash": ioc_hash, "unusual_process": True}))
            for k in range(3):
                dst_h_ip = host_to_ip[hostnames[(c_num * 2 + k + 1) % len(hostnames)]]
                stage_specs.append(("Firewall", "network_traffic", target_ip, dst_h_ip, "ALLOW", 15000, "High",
                                    {"port": 445, "process": "psexec.exe", "geo": "US"}))
            stage_specs.append(("Endpoint", "process_activity", target_ip, pivot_ip, "PROCESS_START", 8192, "Critical",
                                {"process": "wmic.exe", "file_hash": ioc_hash, "unusual_process": True}))
        elif atype == "data_exfiltration":
            stage_specs.append(("Cloud", "cloud_api", target_ip, pivot_ip, "S3_GET", 25_000_000, "High",
                                {"domain": "amazonaws.com", "geo": "US"}))
            for k in range(3):
                stage_specs.append(("Firewall", "network_traffic", target_ip, ioc_ip, "ALLOW", int(rng.integers(45_000_000, 120_000_000)), "Critical",
                                    {"domain": ioc_dom, "port": 443, "geo": bad_geo}))
            stage_specs.append(("Endpoint", "process_activity", target_ip, ioc_ip, "FILE_READ", 30_000_000, "High",
                                {"process": "rclone.exe", "unusual_process": True}))
        elif atype == "phishing":
            stage_specs.append(("Email", "email_gateway", ioc_ip, target_ip, "EMAIL_DELIVERED", 45000, "Medium",
                                {"domain": ioc_dom, "file_hash": ioc_hash}))
            stage_specs.append(("Email", "email_gateway", target_ip, ioc_ip, "LINK_CLICKED", 2048, "High",
                                {"domain": ioc_dom}))
            stage_specs.append(("Endpoint", "process_activity", target_ip, ioc_ip, "PROCESS_START", 95000, "Critical",
                                {"process": "winword_macro.exe", "file_hash": ioc_hash, "unusual_process": True}))
        elif atype == "ransomware":
            stage_specs.append(("Endpoint", "process_activity", target_ip, target_ip, "PROCESS_START", 4096, "Critical",
                                {"process": "vssadmin_del.exe", "file_hash": ioc_hash, "unusual_process": True}))
            for k in range(4):
                stage_specs.append(("Endpoint", "process_activity", target_ip, pivot_ip, "FILE_WRITE", 12_000_000, "Critical",
                                    {"process": "lockbit_crypt.exe", "file_hash": ioc_hash, "unusual_process": True}))
            stage_specs.append(("Firewall", "network_traffic", target_ip, ioc_ip, "ALLOW", 65000, "High",
                                {"domain": ioc_dom, "port": 8443, "geo": bad_geo}))
        else:  # ddos
            for k in range(6):
                stage_specs.append(("Firewall", "network_traffic", ioc_ip, pivot_ip, "DROP", 8_500_000, "High",
                                    {"port": 443, "geo": bad_geo, "domain": ioc_dom}))

        for step_i, (src, etype, s_ip, d_ip, act, b, sev, raw_meta) in enumerate(stage_specs):
            evt_counter += 1
            eid = f"EVT-{evt_counter:06d}"
            ets = t0 + timedelta(minutes=step_i * 2, seconds=int(rng.integers(5, 50)))
            records.append({
                "event_id": eid,
                "timestamp": ets.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "source": src,
                "event_type": etype,
                "src_ip": s_ip,
                "dst_ip": d_ip,
                "user": target_user,
                "host": target_host if step_i < len(stage_specs) - 1 else pivot_host,
                "action": act,
                "bytes": b,
                "severity": sev,
                "raw": json.dumps(raw_meta),
            })
            gt_records.append({
                "event_id": eid,
                "is_malicious": 1,
                "campaign_id": camp_id,
                "attack_type": atype,
            })

            # Add first 3 events per campaign (270 total TP alerts) to labeled alerts.csv
            if step_i < 3 and alert_counter < 520:
                alert_counter += 1
                crit_base = {"Low": 65, "Medium": 74, "High": 84, "Critical": 94}[host_to_crit[target_host]]
                priv_bonus = {"Standard": 0, "Power": 3, "Admin": 6, "Service": 4}[user_to_priv[target_user]]
                exp_score = int(np.clip(crit_base + priv_bonus + rng.integers(-4, 5), 62, 99))
                exp_band = "Critical" if exp_score >= 85 else ("High" if exp_score >= 70 else "Medium")
                alert_rows.append({
                    "alert_id": f"ALT-{alert_counter:04d}",
                    "event_id": eid,
                    "timestamp": ets.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "source": src,
                    "rule_name": f"Hybrid ML + IOC ({atype.replace('_', ' ').title()})",
                    "severity": sev,
                    "user": target_user,
                    "host": target_host,
                    "src_ip": s_ip,
                    "true_positive": 1,
                    "attack_type": atype,
                    "campaign_id": camp_id,
                    "expert_severity_score": exp_score,
                    "expert_severity_band": exp_band,
                })

    events_df = pd.DataFrame(records).sort_values("timestamp").reset_index(drop=True)
    gt_df = pd.DataFrame(gt_records)
    alerts_df = pd.DataFrame(alert_rows).sample(frac=1.0, random_state=SEED).reset_index(drop=True)
    return events_df, gt_df, alerts_df


def generate_all_datasets(force: bool = False) -> dict[str, Path]:
    """Generate all required CSV datasets in data/ if not already present (or if force=True)."""
    paths = {
        "assets": DATA_DIR / "assets.csv",
        "users": DATA_DIR / "users.csv",
        "threat_intel": DATA_DIR / "threat_intel.csv",
        "vulnerabilities": DATA_DIR / "vulnerabilities.csv",
        "phishing_campaigns": DATA_DIR / "phishing_campaigns.csv",
        "events": DATA_DIR / "events.csv",
        "events_ground_truth": DATA_DIR / "events_ground_truth.csv",
        "alerts": DATA_DIR / "alerts.csv",
    }
    if not force and all(p.exists() for p in paths.values()):
        return paths

    rng = np.random.default_rng(SEED)
    base_end = datetime(2026, 12, 8, 23, 0, 0, tzinfo=timezone.utc)
    base_start = base_end - timedelta(days=90)

    assets_df = _generate_assets(rng, n_assets=200)
    users_df = _generate_users(rng, base_end=base_end, n_users=300)
    intel_df = _generate_threat_intel(rng, base_start=base_start, n_iocs=500)
    vuln_df = _generate_vulnerabilities(rng, assets_df=assets_df, base_end=base_end, n_cves=300)
    phish_df = _generate_phishing(rng, users_df=users_df, base_start=base_start)
    events_df, gt_df, alerts_df = _generate_events_and_alerts(
        rng, assets_df=assets_df, users_df=users_df, intel_df=intel_df, base_start=base_start, n_benign=100_000
    )

    assets_df.to_csv(paths["assets"], index=False)
    users_df.to_csv(paths["users"], index=False)
    intel_df.to_csv(paths["threat_intel"], index=False)
    vuln_df.to_csv(paths["vulnerabilities"], index=False)
    phish_df.to_csv(paths["phishing_campaigns"], index=False)
    events_df.to_csv(paths["events"], index=False)
    gt_df.to_csv(paths["events_ground_truth"], index=False)
    alerts_df.to_csv(paths["alerts"], index=False)
    return paths


if __name__ == "__main__":
    out = generate_all_datasets(force=True)
    for k, v in out.items():
        print(f"Generated {k}: {v}")
