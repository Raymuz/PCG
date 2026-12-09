#!/usr/bin/env python3
"""Personal Guard defensive response modules 5F-5M.

Standard-library only. Runs as a safe, offline, read-only demonstration by default.
No attack-back, automatic host shutdown, or automatic firewall modification.

CLI:
    python personal_guard_response_5f_5m.py self-test
    python personal_guard_response_5f_5m.py demo
    python personal_guard_response_5f_5m.py assess --events events.json
    python personal_guard_response_5f_5m.py monitor --events events.jsonl --once
    python personal_guard_response_5f_5m.py feedback --incident-id ID --label confirmed_attack
    python personal_guard_response_5f_5m.py feedback-report

Data inputs are user-supplied, authorized observations. This file does not
capture network traffic or query live CVE databases. It can load a Stage 5E
trusted joblib bundle if explicitly configured, but model predictions require
measured features with an exactly matching schema.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import platform
import re
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from email.message import EmailMessage
from typing import Any

VERSION = "1.0.0"
LOG = logging.getLogger("personal_guard")
UTC = dt.timezone.utc
SEVERITY_ORDER = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
ALLOWED_LABELS = {"confirmed_attack", "benign", "inconclusive"}


def utcnow() -> str:
    return dt.datetime.now(UTC).isoformat()


def safe_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, default=str)


def write_json_atomic(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     prefix=".guard_", suffix=".tmp", delete=False) as f:
        temp = Path(f.name)
        f.write(safe_json(obj))
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, path)


def load_json(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))


@dataclass
class Config:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("GUARD_DATA_DIR", "personal_guard_runtime")))
    model_path: str = ""
    min_severity_for_email: str = "high"
    min_severity_for_sms: str = "critical"
    notifications_enabled: bool = False
    sms_enabled: bool = False
    # Firewall changes are never performed by this module. Suggestions require review.
    allow_firewall_changes: bool = False
    auto_containment: bool = False
    monitor_interval_seconds: int = 15
    retention_days: int = 30
    # Users can add trusted IPs; no auto-blocking of local, private or shared addresses.
    trusted_ips: list[str] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path | None) -> "Config":
        if path is None or not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        valid = set(cls.__dataclass_fields__)
        if unknown := (set(raw) - valid):
            raise ValueError(f"Unknown config fields: {sorted(unknown)}")
        if "data_dir" in raw:
            raw["data_dir"] = Path(raw["data_dir"])
        cfg = cls(**raw)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        if self.monitor_interval_seconds < 2:
            raise ValueError("monitor_interval_seconds must be >= 2")
        if self.retention_days not in (7, 30, 90, 365):
            raise ValueError("retention_days must be 7, 30, 90 or 365")
        if self.min_severity_for_email not in SEVERITY_ORDER:
            raise ValueError("Invalid email severity")
        if self.min_severity_for_sms not in SEVERITY_ORDER:
            raise ValueError("Invalid SMS severity")
        if self.allow_firewall_changes or self.auto_containment:
            raise ValueError("Firewall mutation is intentionally unavailable in this module")
        for value in self.trusted_ips:
            ipaddress.ip_address(value)


# 5F - Vulnerability intelligence and assessment.
# This is an evidence-based local inventory matcher, not a CVE scanner.
# A record requires a product/version and an explicitly supplied advisory.
def assess_vulnerabilities(inventory: list[dict[str, Any]],
                           advisories: list[dict[str, Any]]) -> list[dict[str, Any]]:
    findings = []
    for item in inventory:
        product = str(item.get("product", "")).strip().lower()
        version = str(item.get("version", "")).strip()
        if not product or not version:
            continue
        for adv in advisories:
            if product != str(adv.get("product", "")).strip().lower():
                continue
            affected = [str(v) for v in adv.get("affected_versions", [])]
            if version not in affected:
                continue
            source = str(adv.get("source_url", ""))
            if not source.startswith("https://"):
                continue
            findings.append({
                "product": product, "installed_version": version,
                "advisory_id": str(adv.get("id", "unidentified")),
                "severity": str(adv.get("severity", "medium")).lower(),
                "evidence": "Exact product/version matched a supplied advisory list",
                "source_url": source,
                "status": "potentially_affected_verify_configuration_and_patch_status",
            })
    return findings


# 5G - Severity and response decision core.
def severity_decision(event: dict[str, Any], findings: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Deterministic, conservative decision. Predictions alone never authorize blocking."""
    findings = findings or []
    indicators = event.get("indicators", {}) or {}
    if not isinstance(indicators, dict):
        raise ValueError("indicators must be a dictionary")
    failed = max(0, int(indicators.get("failed_auth_count", 0)))
    signature = bool(indicators.get("verified_security_signature", False))
    confirmed = bool(indicators.get("independent_confirmation", False))
    model_label = str(event.get("model_label", "unavailable"))
    anomaly = bool(event.get("anomaly_flag", False))
    severity = "informational"
    reasons = []
    if model_label.lower() not in ("benign", "unavailable", "unknown") or anomaly:
        severity = "medium"
        reasons.append("Model or anomaly signal requires review; not proof of compromise")
    if failed >= 10:
        severity = "high"
        reasons.append("Repeated authentication failures observed")
    if signature:
        severity = "high"
        reasons.append("Verified security signature observed")
    if confirmed and (signature or failed >= 10):
        severity = "critical"
        reasons.append("Independent corroboration with observed high-risk indicators")
    if findings:
        reasons.append("Potential vulnerability matches require verification")
        if severity == "informational":
            severity = "medium"
    return {"severity": severity, "reasons": reasons or ["No verified threat indicators"],
            "recommendation": "review_and_alert" if SEVERITY_ORDER[severity] >= 2 else "record_only",
            "containment_authorized": False}


# 5H - Defensive containment. Dry-run recommendations ONLY.
def containment_plan(event: dict[str, Any], decision: dict[str, Any],
                     trusted_ips: list[str] | None = None) -> dict[str, Any]:
    ip = str(event.get("remote_ip", "")).strip()
    if not ip:
        return {"action": "none", "status": "no_source_ip", "executed": False}
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"action": "none", "status": "invalid_source_ip", "executed": False}
    if not addr.is_global or ip in (trusted_ips or []):
        return {"action": "none", "status": "private_reserved_or_trusted_ip", "executed": False}
    if SEVERITY_ORDER[decision["severity"]] < 3:
        return {"action": "none", "status": "insufficient_evidence", "executed": False}
    return {"action": "propose_temporary_inbound_firewall_block",
            "remote_ip": ip, "status": "requires_explicit_local_approval_and_os_enforcement",
            "executed": False, "rollback_required": True,
            "note": "No firewall commands are run by this module."}


# 5I - Incident reporting, evidence, and append-only-style audit.
def create_incident(event: dict[str, Any], decision: dict[str, Any],
                    containment: dict[str, Any], findings: list[dict[str, Any]],
                    data_dir: Path) -> dict[str, Any]:
    incident_id = "PG-" + dt.datetime.now(UTC).strftime("%Y%m%d") + "-" + uuid.uuid4().hex[:10]
    incident = {
        "id": incident_id, "created_utc": utcnow(),
        "device_id": str(event.get("device_id", "unidentified")),
        "remote_ip": str(event.get("remote_ip", "")),
        "observations": event.get("indicators", {}),
        "model_prediction": event.get("model_label", "unavailable"),
        "anomaly_flag": bool(event.get("anomaly_flag", False)),
        "severity": decision["severity"], "decision_reasons": decision["reasons"],
        "vulnerability_findings": findings, "containment": containment,
        "status": "needs_review", "verified_attack": False,
        "notice": "Predictions and vulnerability matches are not confirmed compromise",
    }
    path = data_dir / "incidents" / (incident_id + ".json")
    write_json_atomic(path, incident)
    return incident


# 5J - Email/SMS/dashboard notifications. All outbound channels opt-in.
def dashboard_notification(incident: dict[str, Any], data_dir: Path) -> Path:
    record = {"time_utc": utcnow(), "incident_id": incident["id"],
              "severity": incident["severity"], "status": incident["status"],
              "message": "Security incident requires review"}
    path = data_dir / "dashboard_notifications.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return path


def send_email_alert(incident: dict[str, Any], cfg: Config) -> dict[str, Any]:
    if not cfg.notifications_enabled:
        return {"channel": "email", "status": "disabled"}
    if SEVERITY_ORDER[incident["severity"]] < SEVERITY_ORDER[cfg.min_severity_for_email]:
        return {"channel": "email", "status": "below_threshold"}
    # Environment-only secrets. No credentials are persisted in the incident.
    host = os.environ.get("GUARD_SMTP_HOST", "")
    port = int(os.environ.get("GUARD_SMTP_PORT", "465"))
    sender = os.environ.get("GUARD_SMTP_FROM", "")
    recipients = [x.strip() for x in os.environ.get("GUARD_ALERT_EMAILS", "").split(",") if x.strip()]
    user = os.environ.get("GUARD_SMTP_USER", "")
    password = os.environ.get("GUARD_SMTP_PASSWORD", "")
    if not (host and sender and recipients and user and password):
        return {"channel": "email", "status": "not_configured"}
    if port != 465:
        return {"channel": "email", "status": "unsupported_port_use_465_tls"}
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = f"Personal Guard {incident['severity'].upper()} alert {incident['id']}"
    msg.set_content("Incident: " + incident["id"] + "\nSeverity: " + incident["severity"] +
                    "\nDevice: " + incident["device_id"] +
                    "\nReview your local incident dashboard. No automatic firewall action was taken.")
    try:
        with smtplib.SMTP_SSL(host, port, context=ssl.create_default_context(), timeout=15) as smtp:
            smtp.login(user, password)
            smtp.send_message(msg)
        return {"channel": "email", "status": "submitted_to_smtp_server", "recipient_count": len(recipients)}
    except (OSError, smtplib.SMTPException) as exc:
        LOG.warning("SMTP alert failed: %s", type(exc).__name__)
        return {"channel": "email", "status": "delivery_failed", "error_type": type(exc).__name__}


def send_sms_alert(incident: dict[str, Any], cfg: Config) -> dict[str, Any]:
    if not cfg.sms_enabled:
        return {"channel": "sms", "status": "disabled"}
    if SEVERITY_ORDER[incident["severity"]] < SEVERITY_ORDER[cfg.min_severity_for_sms]:
        return {"channel": "sms", "status": "below_threshold"}
    # Provider-neutral placeholder. Do not silently claim SMS was delivered.
    return {"channel": "sms", "status": "not_configured_provider_integration_required"}


# Optional trusted Stage 5E model inference. Requires exact measured features.
def predict_with_model(event: dict[str, Any], model_path: str) -> dict[str, Any]:
    if not model_path:
        return event
    try:
        import joblib
        import pandas as pd
        import numpy as np
    except ImportError as exc:
        raise RuntimeError("Optional inference requires joblib, pandas and numpy") from exc
    # Never load untrusted pickle/joblib artifacts.
    bundle = joblib.load(model_path)
    features = bundle.get("feature_columns", bundle.get("features"))
    if not features or not isinstance(features, list):
        raise ValueError("Model bundle missing feature schema")
    measurements = event.get("features", {})
    if not isinstance(measurements, dict) or any(k not in measurements for k in features):
        raise ValueError("Missing measured features; model inference not performed")
    row = pd.DataFrame([[measurements[k] for k in features]], columns=features)
    if not np.isfinite(row.to_numpy(dtype=float)).all():
        raise ValueError("Nonfinite model feature values")
    classifier = bundle["classifier"]
    event = dict(event)
    event["model_label"] = str(classifier.predict(row)[0])
    anomaly = bundle.get("anomaly_detector", bundle.get("anomaly"))
    if anomaly is not None:
        event["anomaly_flag"] = bool(anomaly.predict(row)[0] == -1)
    return event


def process_event(event: dict[str, Any], cfg: Config,
                  inventory: list[dict[str, Any]] | None = None,
                  advisories: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")
    event = predict_with_model(event, cfg.model_path)
    findings = assess_vulnerabilities(inventory or [], advisories or [])
    decision = severity_decision(event, findings)
    containment = containment_plan(event, decision, cfg.trusted_ips)
    incident = create_incident(event, decision, containment, findings, cfg.data_dir)
    dashboard_notification(incident, cfg.data_dir)
    notifications = [send_email_alert(incident, cfg), send_sms_alert(incident, cfg)]
    incident["notifications"] = notifications
    write_json_atomic(cfg.data_dir / "incidents" / (incident["id"] + ".json"), incident)
    return incident


# 5K - Monitoring orchestration. Reads authorized event files only.
def monitor_file(path: Path, cfg: Config, once: bool = False) -> int:
    if not path.is_file():
        raise FileNotFoundError(f"Event stream not found: {path}")
    seen = set()
    total = 0
    while True:
        with path.open(encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                key = hashlib.sha256(line.encode()).hexdigest()
                if key in seen:
                    continue
                seen.add(key)
                try:
                    incident = process_event(json.loads(line), cfg)
                    print(f"Incident {incident['id']} severity={incident['severity']} action={incident['containment']['status']}")
                    total += 1
                except (ValueError, TypeError, KeyError) as exc:
                    LOG.warning("Skipped invalid event: %s", str(exc)[:180])
        if once:
            return total
        time.sleep(cfg.monitor_interval_seconds)


# 5L - Non-destructive security response validation.
def self_test() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Config(data_dir=Path(tmp))
        cfg.validate()
        demo = {"device_id": "TEST-LAPTOP", "remote_ip": "203.0.113.5",
                "model_label": "SSH-Patator", "indicators": {"failed_auth_count": 12}}
        result = process_event(demo, cfg)
        assert result["severity"] == "high"
        assert result["containment"]["executed"] is False
        assert result["containment"]["status"] == "private_reserved_or_trusted_ip"
        assert result["notifications"][0]["status"] == "disabled"
        assert (cfg.data_dir / "incidents" / (result["id"] + ".json")).exists()
        assert (cfg.data_dir / "dashboard_notifications.jsonl").exists()
        assert severity_decision({"indicators": {}})["severity"] == "informational"
        assert containment_plan({"remote_ip": "8.8.8.8"}, {"severity": "high"})["executed"] is False
        assert assess_vulnerabilities([{"product": "example", "version": "1.0"}],
                [{"product": "example", "affected_versions": ["1.0"], "id": "DEMO-1",
                  "source_url": "https://example.org/advisory", "severity": "high"}])
        assert not assess_vulnerabilities([{"product": "example", "version": "2.0"}],
                [{"product": "example", "affected_versions": ["1.0"],
                  "source_url": "https://example.org/advisory"}])
        try:
            Config(allow_firewall_changes=True).validate()
            raise AssertionError("Firewall guard failed")
        except ValueError:
            pass
        record_feedback(result["id"], "inconclusive", "test-reviewer", cfg.data_dir)
        assert feedback_summary(cfg.data_dir)["total_feedback"] == 1
    print("[PASS] 5F-5M self-tests: severity, vulnerability match, containment guard, incident,")
    print("       dashboard notification, disabled outbound delivery, feedback and persistence")


# 5M - Verified feedback and governed retraining queue.
# This does not auto-train on unverified predictions.
def record_feedback(incident_id: str, label: str, reviewer: str, data_dir: Path) -> dict[str, Any]:
    if label not in ALLOWED_LABELS:
        raise ValueError(f"Feedback label must be one of {sorted(ALLOWED_LABELS)}")
    if not re.fullmatch(r"PG-[0-9]{8}-[a-f0-9]{10}", incident_id):
        raise ValueError("Invalid incident identifier")
    if not reviewer or len(reviewer) > 100:
        raise ValueError("Reviewer identifier required (<=100 characters)")
    incident_file = data_dir / "incidents" / (incident_id + ".json")
    if not incident_file.exists():
        raise FileNotFoundError("Incident does not exist")
    record = {"incident_id": incident_id, "label": label, "reviewer": reviewer,
              "reviewed_utc": utcnow(), "training_approved": False,
              "note": "Manual review only. A separate governed retraining job must validate labels and schema."}
    feedback_file = data_dir / "feedback.jsonl"
    with feedback_file.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return record


def feedback_summary(data_dir: Path) -> dict[str, Any]:
    path = data_dir / "feedback.jsonl"
    records = []
    if path.exists():
        with path.open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(json.loads(line))
    return {"total_feedback": len(records),
            "confirmed_attacks": sum(x["label"] == "confirmed_attack" for x in records),
            "approved_for_training": sum(bool(x.get("training_approved")) for x in records),
            "next_step": "Review, label, schema-validate, split by source/time, retrain, compare, approve, rollback-capable deploy"}


def cli() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--config", type=Path, default=None, help="Optional local JSON config")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("self-test")
    sub.add_parser("demo")
    assess = sub.add_parser("assess")
    assess.add_argument("--events", type=Path, required=True, help="JSON event or list of events")
    monitor = sub.add_parser("monitor")
    monitor.add_argument("--events", type=Path, required=True, help="JSONL event file")
    monitor.add_argument("--once", action="store_true")
    fb = sub.add_parser("feedback")
    fb.add_argument("--incident-id", required=True)
    fb.add_argument("--label", required=True, choices=sorted(ALLOWED_LABELS))
    fb.add_argument("--reviewer", default="local_user")
    sub.add_parser("feedback-report")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    cfg = Config.from_file(args.config)
    cfg.validate()
    if args.command == "self-test":
        self_test()
    elif args.command == "demo":
        event = {"device_id": "DEMO-DEVICE", "remote_ip": "198.51.100.23",
                 "model_label": "SSH-Patator", "indicators": {"failed_auth_count": 12}}
        result = process_event(event, cfg)
        print(safe_json(result))
    elif args.command == "assess":
        raw = load_json(args.events)
        events = raw if isinstance(raw, list) else [raw]
        if not events or not all(isinstance(e, dict) for e in events):
            raise ValueError("Input must be a JSON event or nonempty list of JSON events")
        for event in events:
            print(safe_json(process_event(event, cfg)))
    elif args.command == "monitor":
        print(f"Processed {monitor_file(args.events, cfg, args.once)} events")
    elif args.command == "feedback":
        print(safe_json(record_feedback(args.incident_id, args.label, args.reviewer, cfg.data_dir)))
    elif args.command == "feedback-report":
        print(safe_json(feedback_summary(cfg.data_dir)))


if __name__ == "__main__":
    cli()
