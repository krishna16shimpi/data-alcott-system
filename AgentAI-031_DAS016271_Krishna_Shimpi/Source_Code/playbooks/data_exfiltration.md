# Incident Response Playbook: Data Exfiltration

## 1. Detection
- Triggered by Hybrid ML detector (IsolationForest + XGBoost >= calibrated threshold), Graph Correlation Engine (15-min entity window), or Threat Intelligence IOC match.
- Verify SHAP feature drivers and confirm whether `ioc_match` or `unusual_process` contributed to severity escalation.

## 2. Triage Steps
1. Validate affected `user`, `host`, `asset_id` criticality, and user `privilege_level` in the Incident Detail view.
2. Check if the event occurred off-hours or involved a new device / high geo-velocity jump.
3. Cross-reference recent phishing click history and open critical CVEs on the impacted asset.

## 3. Containment Actions *(Analyst Confirmation Required)*
- Block destination IOC IP/domain on egress firewall (`fw-cli block dst <DST_IP>`) and suspend IAM/cloud API keys.
- Preserve volatile memory/process snapshots before terminating active malicious sessions.

## 4. Investigation Queries
```splunk
index=cloud OR index=firewall bytes > 10000000 | stats sum(bytes) as total_bytes by user, dst_ip, domain
```
- Audit correlated timeline +/- 60 minutes around `start_time` in `output/enriched_events.parquet`.

## 5. Remediation
- Enable DLP egress policies on S3/cloud buckets, rotate exposed secrets, conduct legal/privacy breach assessment.
- Verify asset patch compliance in `output/vuln_priorities.csv` before returning host to production.

## 6. Post-Incident
- Update incident status to `Closed`, record final MTTR vs SLA target, and tag true/false positive outcome for XGBoost retraining.
- Conduct blameless root-cause review and add newly discovered IOCs to `data/threat_intel.csv`.

## 7. Communication (Who + What)
- **SOC Lead & IR Team**: Immediate escalation on Critical/High SLA timer (<15 min / <60 min) with incident ID and containment status.
- **IT Ops & Asset Owner**: Maintenance window coordination for host re-imaging or credential rotation.
- **CISO / Legal**: Summary briefing if privileged accounts or sensitive data exfiltration is confirmed.
