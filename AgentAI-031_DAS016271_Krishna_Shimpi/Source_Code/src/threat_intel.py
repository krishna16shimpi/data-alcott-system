"""Threat Intelligence IOC Matcher (exact IP/hash, domain suffix, and CIDR)."""

from __future__ import annotations

import ipaddress
import pandas as pd

from src.config import DATA_DIR, OUTPUT_DIR


class ThreatIntelMatcher:
    """Matches security events against IOCs (IP, domain suffix, file hash, CIDR)."""

    def __init__(self, intel_df: pd.DataFrame | None = None):
        self.ip_map: dict[str, dict] = {}
        self.hash_map: dict[str, dict] = {}
        self.domains: list[tuple[str, dict]] = []
        self.cidrs: list[tuple[ipaddress._BaseNetwork, dict]] = []

        if intel_df is not None and not intel_df.empty:
            for row in intel_df.to_dict(orient="records"):
                itype = str(row.get("type", "")).strip().lower()
                val = str(row.get("value", "")).strip().lower()
                if not val:
                    continue
                meta = {
                    "ioc_source": str(row.get("source", "Unknown")),
                    "ioc_confidence": int(row.get("confidence", 70) or 70),
                    "ioc_type": itype,
                    "ioc_value": val,
                }
                if itype == "ip":
                    self.ip_map[val] = meta
                elif itype == "hash":
                    self.hash_map[val] = meta
                elif itype == "domain":
                    self.domains.append((val, meta))
                elif itype == "cidr":
                    try:
                        net = ipaddress.ip_network(val, strict=False)
                        self.cidrs.append((net, meta))
                    except ValueError:
                        continue

    @staticmethod
    def _is_internal_ip(ip_str: str) -> bool:
        try:
            return ipaddress.ip_address(ip_str).is_private
        except ValueError:
            return False

    def _match_ip(self, ip_str: str) -> dict | None:
        ip_clean = str(ip_str or "").strip().lower()
        if not ip_clean or ip_clean == "0.0.0.0":
            return None
        if ip_clean in self.ip_map:
            return self.ip_map[ip_clean]
        if self.cidrs:
            try:
                ip_obj = ipaddress.ip_address(ip_clean)
                for net, meta in self.cidrs:
                    if ip_obj in net:
                        return meta
            except ValueError:
                pass
        return None

    def _match_domain(self, domain_str: str) -> dict | None:
        dom = str(domain_str or "").strip().lower().rstrip(".")
        if not dom:
            return None
        for bad_dom, meta in self.domains:
            if dom == bad_dom or dom.endswith("." + bad_dom):
                return meta
        return None

    def _match_hash(self, hash_str: str) -> dict | None:
        h = str(hash_str or "").strip().lower()
        if not h:
            return None
        return self.hash_map.get(h)

    def enrich_events(self, events_df: pd.DataFrame) -> pd.DataFrame:
        """Enrich events DataFrame with IOC match columns."""
        if events_df is None or events_df.empty:
            out = events_df.copy() if events_df is not None else pd.DataFrame()
            for col, default in [
                ("ioc_match", False),
                ("ioc_source", ""),
                ("ioc_confidence", 0),
                ("ioc_type", ""),
                ("ioc_value", ""),
                ("internal_ioc_flag", False),
            ]:
                out[col] = default
            return out

        df = events_df.copy()
        n = len(df)
        ioc_match = [False] * n
        ioc_source = [""] * n
        ioc_conf = [0] * n
        ioc_type = [""] * n
        ioc_value = [""] * n
        internal_flag = [False] * n

        src_ips = df["src_ip"].astype(str).tolist()
        dst_ips = df["dst_ip"].astype(str).tolist()
        domains = df["domain"].astype(str).tolist() if "domain" in df.columns else [""] * n
        hashes = df["file_hash"].astype(str).tolist() if "file_hash" in df.columns else [""] * n

        # Cache IP lookups for speed on 100K+ rows
        ip_cache: dict[str, dict | None] = {}
        dom_cache: dict[str, dict | None] = {}

        for i in range(n):
            hit = None
            matched_ip = ""

            s_ip = src_ips[i]
            if s_ip not in ip_cache:
                ip_cache[s_ip] = self._match_ip(s_ip)
            if ip_cache[s_ip] is not None:
                hit = ip_cache[s_ip]
                matched_ip = s_ip

            if hit is None:
                d_ip = dst_ips[i]
                if d_ip not in ip_cache:
                    ip_cache[d_ip] = self._match_ip(d_ip)
                if ip_cache[d_ip] is not None:
                    hit = ip_cache[d_ip]
                    matched_ip = d_ip

            if hit is None and domains[i]:
                dom = domains[i]
                if dom not in dom_cache:
                    dom_cache[dom] = self._match_domain(dom)
                hit = dom_cache[dom]

            if hit is None and hashes[i]:
                hit = self._match_hash(hashes[i])

            if hit is not None:
                ioc_match[i] = True
                ioc_source[i] = hit["ioc_source"]
                ioc_conf[i] = hit["ioc_confidence"]
                ioc_type[i] = hit["ioc_type"]
                ioc_value[i] = hit["ioc_value"]
                if matched_ip and self._is_internal_ip(matched_ip):
                    internal_flag[i] = True

        df["ioc_match"] = ioc_match
        df["ioc_source"] = ioc_source
        df["ioc_confidence"] = ioc_conf
        df["ioc_type"] = ioc_type
        df["ioc_value"] = ioc_value
        df["internal_ioc_flag"] = internal_flag
        return df


def enrich_and_save(events_df: pd.DataFrame | None = None, intel_path=None) -> pd.DataFrame:
    """Load normalized events and threat_intel.csv, enrich, and save to output/enriched_events.parquet."""
    if events_df is None:
        events_df = pd.read_parquet(DATA_DIR / "events_normalized.parquet")
    intel_path = intel_path or (DATA_DIR / "threat_intel.csv")
    intel_df = pd.read_csv(intel_path) if intel_path.exists() else pd.DataFrame()
    matcher = ThreatIntelMatcher(intel_df)
    enriched = matcher.enrich_events(events_df)
    out_path = OUTPUT_DIR / "enriched_events.parquet"
    enriched.to_parquet(out_path, index=False)
    print(f"Enriched {len(enriched)} events ({int(enriched['ioc_match'].sum())} IOC hits) -> {out_path}")
    return enriched
