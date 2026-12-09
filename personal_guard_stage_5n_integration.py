#!/usr/bin/env python3
"""Stage 5N: Integrate saved Personal Guard model and response engine.

This is a non-destructive integration smoke test using previously prepared
CIC-IDS2017 records. It does not collect live traffic, change firewall rules,
send email/SMS, or measure independent generalization performance.

Run:
 python personal_guard_stage_5n_integration.py --project-root /content/drive/MyDrive/Personal_Computer_Guard
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def main(project_root: Path, max_events: int = 6) -> int:
    try:
        import joblib
        import numpy as np
        import pandas as pd
    except ImportError as exc:
        raise RuntimeError("Requires pandas, numpy and joblib from Stage 5A") from exc

    model_path = project_root / "models" / "personal_guard_best_model.joblib"
    data_path = project_root / "datasets" / "stage_5c_prepared_training.csv"
    engine_path = project_root / "personal_guard_response_5f_5m.py"
    report_dir = project_root / "reports"
    for path in (model_path, data_path, engine_path):
        if not path.is_file():
            raise FileNotFoundError(f"Required checkpoint missing: {path}")
    report_dir.mkdir(parents=True, exist_ok=True)

    # Load only the model and Python module saved by your own trusted pipeline.
    bundle = joblib.load(model_path)
    features = bundle.get("feature_columns", bundle.get("features"))
    if not isinstance(features, list) or not features:
        raise ValueError("Stage 5E checkpoint missing feature_columns")
    classifier = bundle.get("classifier")
    anomaly = bundle.get("anomaly_detector", bundle.get("anomaly"))
    if classifier is None or anomaly is None:
        raise ValueError("Stage 5E checkpoint must contain classifier and anomaly_detector")

    spec = importlib.util.spec_from_file_location("personal_guard_response_5f_5m", engine_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Could not import response engine")
    engine = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = engine
    spec.loader.exec_module(engine)

    data = pd.read_csv(data_path, low_memory=False)
    if "target_label" not in data.columns:
        raise ValueError("Stage 5C checkpoint missing target_label")
    missing = [name for name in features if name not in data.columns]
    if missing:
        raise ValueError(f"Model feature mismatch: {missing}")
    if not np.isfinite(data[features].to_numpy(dtype=float)).all():
        raise ValueError("Prepared data contains non-finite model features")

    # A representative set, NOT a held-out test. Avoid sampling unobserved
    # auth failures, source IP addresses or other fabricated evidence.
    preferred = ["BENIGN", "DDoS", "PortScan", "SSH-Patator", "Bot", "Web Attack \ufffd XSS"]
    labels = [label for label in preferred if label in set(data["target_label"])]
    labels += [x for x in sorted(data["target_label"].unique()) if x not in labels]
    selected = []
    for label in labels:
        subset = data.loc[data["target_label"] == label]
        if not subset.empty:
            selected.append(subset.iloc[0])
        if len(selected) >= max_events:
            break
    if not selected:
        raise ValueError("No rows available for smoke testing")

    # Runtime output is isolated under the existing project root.
    cfg = engine.Config(data_dir=project_root / "stage_5n_runtime")
    cfg.validate()
    rows = []
    for index, row in enumerate(selected, start=1):
        values = {key: float(row[key]) for key in features}
        # First, verify model inference directly, with the exact saved schema.
        event = {"device_id": f"DATASET-SMOKE-{index}",
                 "features": values, "indicators": {}}
        enriched = engine.predict_with_model(event, str(model_path))
        expected = str(classifier.predict(pd.DataFrame([values], columns=features))[0])
        expected_anomaly = bool(anomaly.predict(pd.DataFrame([values], columns=features))[0] == -1)
        assert enriched["model_label"] == expected
        assert enriched["anomaly_flag"] == expected_anomaly
        # Then pass the *actual* prediction through the response pipeline.
        # No source IP is supplied because CIC-IDS2017 flow schema here lacks it.
        cfg.model_path = str(model_path)
        incident = engine.process_event(event, cfg)
        if incident["containment"]["executed"] is not False:
            raise AssertionError("Unsafe: containment was executed")
        if incident["notifications"][0]["status"] != "disabled":
            raise AssertionError("Unexpected outbound email")
        if incident["notifications"][1]["status"] != "disabled":
            raise AssertionError("Unexpected outbound SMS")
        rows.append({"source_label": str(row["target_label"]),
                     "predicted_label": incident["model_prediction"],
                     "anomaly_flag": incident["anomaly_flag"],
                     "severity": incident["severity"],
                     "incident_id": incident["id"],
                     "containment": incident["containment"]["status"],
                     "email": incident["notifications"][0]["status"],
                     "sms": incident["notifications"][1]["status"]})

    report = {"stage": "5N", "status": "PASS", "created_utc": datetime.now(timezone.utc).isoformat(),
              "checkpoint": str(model_path), "source": str(data_path),
              "features_verified": features, "tested_events": len(rows),
              "records_are_independent_test_set": False,
              "live_monitoring": False, "firewall_enforcement": False,
              "external_notifications": False, "results": rows}
    report_path = report_dir / "stage_5n_integration_report.json"
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("=" * 68)
    print("STAGE 5N - TRAINED MODEL + SECURITY RESPONSE INTEGRATION")
    print("=" * 68)
    print(f"Model: {model_path}")
    print(f"Verified feature count: {len(features)}")
    print(f"Smoke-test events: {len(rows)}")
    for row in rows:
        print(f"{row['source_label']} -> {row['predicted_label']} | anomaly={row['anomaly_flag']} | severity={row['severity']} | incident={row['incident_id']}")
    print("[PASS] Exact-schema model inference and response processing verified")
    print("[PASS] No firewall mutation, email, or SMS attempted")
    print(f"Report: {report_path}")
    print("NOTE: These records may overlap training data; this is NOT independent accuracy validation.")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--max-events", type=int, default=6)
    args = parser.parse_args()
    if not 1 <= args.max_events <= 30:
        parser.error("--max-events must be 1 to 30")
    sys.exit(main(args.project_root, args.max_events))
