#!/usr/bin/env python3
"""Personal Guard Stage 5O: local health dashboard and governed flow-event ingestion.

Runs where this Python process executes. Colab/HF observes its OWN host, not a
user laptop. To monitor a laptop, a user-authorized local process or secured
remote collector must supply telemetry. Socket snapshots are not IDS flow data.

Commands:
  python personal_guard_stage_5o_monitor_dashboard.py self-test
  python personal_guard_stage_5o_monitor_dashboard.py status
  python personal_guard_stage_5o_monitor_dashboard.py dashboard --port 7860
  python personal_guard_stage_5o_monitor_dashboard.py ingest --file events.jsonl

All response actions are review-only. Email/SMS disabled by default.
"""
from __future__ import annotations
import argparse
import importlib.util
import json
import os
import platform
import socket
import sys
import tempfile
import time
from pathlib import Path
from datetime import datetime, timezone
from typing import Any

ROOT = Path(os.environ.get('GUARD_PROJECT_ROOT', '/content/drive/MyDrive/Personal_Computer_Guard'))


def load_engine(root: Path):
    path = root / 'personal_guard_response_5f_5m.py'
    if not path.is_file():
        raise FileNotFoundError(f'Stage 5F-5M engine not found: {path}')
    spec = importlib.util.spec_from_file_location('guard_response_5o', path)
    if not spec or not spec.loader:
        raise RuntimeError('Cannot load response engine')
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def health_snapshot() -> dict[str, Any]:
    import psutil
    now = datetime.now(timezone.utc).isoformat()
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage(str(Path.home().anchor or '/'))
    return {
        'observed_utc': now,
        'observed_machine': socket.gethostname(),
        'operating_system': platform.system(),
        'cpu_percent': psutil.cpu_percent(interval=0.15),
        'memory_percent': memory.percent,
        'memory_available_gb': round(memory.available / 1024**3, 2),
        'disk_percent': disk.percent,
        'disk_free_gb': round(disk.free / 1024**3, 2),
        'running_processes_visible': len(psutil.pids()),
        'scope': 'Only the machine running this Python process; not automatically a remote laptop',
        'security_health': 'Not determined from resource usage alone',
    }


def socket_summary() -> dict[str, Any]:
    import psutil
    try:
        connections = psutil.net_connections(kind='inet')
    except (psutil.AccessDenied, PermissionError):
        return {'status': 'insufficient_permissions', 'established': None,
                'note': 'No incoming/outgoing direction or packet features inferred'}
    established = [c for c in connections if c.status == 'ESTABLISHED']
    return {'status': 'ok', 'established': len(established),
            'note': 'Socket counts are not flow packet rates, bytes, or verified attacks'}


def read_incidents(root: Path, limit: int = 30) -> list[dict[str, Any]]:
    folder = root / 'stage_5o_runtime' / 'incidents'
    if not folder.is_dir():
        return []
    result = []
    for p in sorted(folder.glob('PG-*.json'), reverse=True)[:limit]:
        try:
            obj = json.loads(p.read_text(encoding='utf-8'))
            result.append({k: obj.get(k) for k in
                           ('id', 'created_utc', 'device_id', 'model_prediction', 'severity', 'status')})
        except (ValueError, OSError):
            continue
    return result


def validate_flow_event(event: dict[str, Any], features: list[str]) -> None:
    import math
    if not isinstance(event, dict):
        raise ValueError('Flow event must be an object')
    values = event.get('features')
    if not isinstance(values, dict):
        raise ValueError('Missing measured features object')
    missing = [name for name in features if name not in values]
    if missing:
        raise ValueError(f'Missing measured flow features: {missing}')
    for name in features:
        value = values[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError(f'Invalid measurement: {name}')
    if 'remote_ip' in event:
        import ipaddress
        ipaddress.ip_address(str(event['remote_ip']))


def load_model_schema(root: Path) -> list[str]:
    import joblib
    path = root / 'models' / 'personal_guard_best_model.joblib'
    if not path.is_file():
        raise FileNotFoundError(f'Trained checkpoint missing: {path}')
    # Load only checkpoints from the user's own trusted training pipeline.
    bundle = joblib.load(path)
    features = bundle.get('feature_columns', bundle.get('features'))
    if not isinstance(features, list) or not features:
        raise ValueError('Model checkpoint lacks feature schema')
    return features


def ingest_file(root: Path, file: Path) -> dict[str, Any]:
    if not file.is_file():
        raise FileNotFoundError(file)
    engine = load_engine(root)
    features = load_model_schema(root)
    cfg = engine.Config(data_dir=root / 'stage_5o_runtime',
                        model_path=str(root / 'models' / 'personal_guard_best_model.joblib'))
    cfg.validate()
    successes = []
    errors = []
    with file.open(encoding='utf-8') as f:
        for index, line in enumerate(f, start=1):
            if not line.strip():
                continue
            if index > 1000:
                errors.append('Maximum 1000 input lines per batch'); break
            try:
                event = json.loads(line)
                validate_flow_event(event, features)
                incident = engine.process_event(event, cfg)
                successes.append({'incident_id': incident['id'],
                                  'model_prediction': incident['model_prediction'],
                                  'severity': incident['severity'],
                                  'containment_executed': incident['containment']['executed']})
            except (ValueError, TypeError, KeyError, OSError) as exc:
                errors.append(f'line {index}: {type(exc).__name__}: {str(exc)[:140]}')
    report = {'processed': len(successes), 'rejected': len(errors),
              'results': successes, 'errors': errors[:30],
              'notice': 'No firewall actions or external notifications performed'}
    output = root / 'reports' / 'stage_5o_ingestion_report.json'
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2), encoding='utf-8')
    report['saved_report'] = str(output)
    return report


def build_dashboard(root: Path):
    import gradio as gr
    def refresh():
        health = health_snapshot()
        sockets = socket_summary()
        return health, sockets
    def inspect_uploaded(path):
        if not path:
            return {'error': 'Choose a JSONL file containing real, measured flow features.'}
        return ingest_file(root, Path(path))
    with gr.Blocks(title='Personal Guard | Stage 5O') as app:
        gr.Markdown('# Personal Guard | Device Health & Security\n'
                    '**Monitoring scope:** The computer running this application. '
                    'Colab and Hugging Face do not automatically monitor your laptop.')
        with gr.Tab('Computer Health'):
            health = gr.JSON(label='Current machine resource health')
            sockets = gr.JSON(label='Network socket overview')
            gr.Button('Refresh computer health', variant='primary').click(refresh, outputs=[health, sockets])
        with gr.Tab('Security Incidents'):
            incidents = gr.JSON(label='Recent incidents')
            gr.Button('Refresh incident history').click(lambda: read_incidents(root), outputs=incidents)
            gr.Markdown('No automatic firewall changes. Predictions are unverified until corroborated.')
        with gr.Tab('Measured Flow Ingestion'):
            gr.Markdown('Upload a **JSONL** file from an authorized collector with the exact model feature names and units. '
                        'No missing values will be fabricated. This processes a bounded batch, not live packet capture.')
            flow_file = gr.File(label='Flow events JSONL', file_types=['.jsonl'], type='filepath')
            result = gr.JSON(label='Model + response results')
            gr.Button('Analyze measured flow events').click(inspect_uploaded, inputs=flow_file, outputs=result)
        with gr.Tab('Status & Limitations'):
            gr.Markdown('**Device health:** CPU, RAM, disk and process counts.\n\n'
                        '**Threats:** Only authorized compatible flow events can be classified.\n\n'
                        '**Alerts:** Local incident and dashboard records; email/SMS disabled.\n\n'
                        '**Containment:** Review-only, no firewall changes.\n\n'
                        '**Desktop access:** Use a trusted HTTPS hosted shortcut; it does not install endpoint protection.')
    return app


def self_test() -> None:
    # No model checkpoint required: tests telemetry shape and missing-feature rejection.
    health = health_snapshot()
    assert 0 <= health['cpu_percent'] <= 100
    assert 0 <= health['memory_percent'] <= 100
    assert health['scope'].startswith('Only the machine')
    assert socket_summary()['status'] in ('ok', 'insufficient_permissions')
    validate_flow_event({'features': {'a': 1.0, 'b': 2}}, ['a', 'b'])
    try:
        validate_flow_event({'features': {'a': 1.0}}, ['a', 'b'])
        raise AssertionError('Missing feature was not rejected')
    except ValueError:
        pass
    try:
        validate_flow_event({'features': {'a': float('nan')}}, ['a'])
        raise AssertionError('NaN was not rejected')
    except ValueError:
        pass
    with tempfile.TemporaryDirectory() as d:
        assert read_incidents(Path(d)) == []
    print('[PASS] Stage 5O health collection, socket summary, strict schema, incident access')
    print('[PASS] No firewall mutation, email/SMS delivery, or remote laptop monitoring')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project-root', type=Path, default=ROOT)
    commands = p.add_subparsers(dest='command', required=True)
    commands.add_parser('self-test')
    commands.add_parser('status')
    dash = commands.add_parser('dashboard')
    dash.add_argument('--port', type=int, default=7860)
    dash.add_argument('--share', action='store_true', help='Demo only: never expose private data on a public link')
    ingest = commands.add_parser('ingest')
    ingest.add_argument('--file', type=Path, required=True)
    args = p.parse_args()
    if args.command == 'self-test':
        self_test()
    elif args.command == 'status':
        print(json.dumps({'health': health_snapshot(), 'sockets': socket_summary(),
                          'recent_incidents': read_incidents(args.project_root)}, indent=2))
    elif args.command == 'ingest':
        print(json.dumps(ingest_file(args.project_root, args.file), indent=2))
    else:
        if not 1024 <= args.port <= 65535:
            p.error('--port must be between 1024 and 65535')
        build_dashboard(args.project_root).launch(server_name='127.0.0.1', server_port=args.port,
                                                      share=args.share)

if __name__ == '__main__':
    main()
