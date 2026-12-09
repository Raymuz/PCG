#!/usr/bin/env python3
"""Personal Guard Stage 5Q: genuine multi-label email model + tamper lockdown.

One standalone module; add one Colab runner cell. This is a prototype.
- Trains on documented, SYNTHETIC 10-category multi-label email data from HF.
- Does not overwrite Stage 5P spam/ham models.
- A signed integrity manifest detects changes to critical model/code files.
- Suspicious integrity changes freeze sensitive dashboard actions server-side.
- Read-only status and incident review remain accessible.
- No remote mailbox mutation, firewall change, SMS, or email is sent.

Commands:
  python personal_guard_stage_5q_multiclass_lockdown.py self-test
  python personal_guard_stage_5q_multiclass_lockdown.py train --project-root PATH
  python personal_guard_stage_5q_multiclass_lockdown.py seal --project-root PATH
  python personal_guard_stage_5q_multiclass_lockdown.py verify --project-root PATH
  python personal_guard_stage_5q_multiclass_lockdown.py predict --project-root PATH --subject '...' --body '...'
  python personal_guard_stage_5q_multiclass_lockdown.py dashboard --project-root PATH

Production requirements: store GUARD_INTEGRITY_KEY in a trusted secret manager,
separate from editable model files; authenticated administrators must repair and
re-seal offline. Never put the key into notebooks, logs, or a public HF Space.
"""
from __future__ import annotations
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from datetime import datetime, timezone

SOURCE = 'imnim/multiclass-email-classification'
CATEGORIES = ['Business', 'Personal', 'Promotions', 'Customer Support',
              'Job Application', 'Finance & Bills', 'Events & Invitations',
              'Travel & Bookings', 'Reminders', 'Newsletters']
DEFAULT_ROOT = Path('/content/drive/MyDrive/Personal_Computer_Guard')
MODEL_NAME = 'personal_guard_email_categories_multilabel.joblib'
MANIFEST_NAME = 'integrity_manifest_5q.json'


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def paths(root: Path) -> list[Path]:
    return [root / 'models' / 'personal_guard_best_model.joblib',
            root / 'personal_guard_response_5f_5m.py',
            root / 'personal_guard_stage_5n_integration.py',
            root / 'personal_guard_stage_5o_monitor_dashboard.py',
            root / 'personal_guard_email_intelligence_5p.py',
            root / 'personal_guard_stage_5q_multiclass_lockdown.py',
            root / 'models' / MODEL_NAME]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')


def key_bytes() -> bytes | None:
    secret = os.environ.get('GUARD_INTEGRITY_KEY', '')
    if len(secret) < 32:
        return None
    return secret.encode('utf-8')


def seal(root: Path):
    """Initial trusted provisioning only; never auto-reseal after a failure."""
    key = key_bytes()
    if key is None:
        raise RuntimeError('Set GUARD_INTEGRITY_KEY to a private random secret of >=32 characters')
    missing = [str(p) for p in paths(root) if not p.is_file()]
    if missing:
        raise FileNotFoundError('Cannot seal missing critical files: ' + str(missing))
    digest = {str(p.relative_to(root)): sha256(p) for p in paths(root)}
    payload = {'version': 1, 'created_utc': timestamp(), 'files': digest}
    manifest = {'payload': payload, 'signature': hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()}
    file = root / 'security' / MANIFEST_NAME
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    return {'status': 'SEALED', 'files': len(digest), 'manifest': str(file)}


def verify(root: Path):
    """Fail closed: absent key/manifest or changed files => LOCKDOWN."""
    key = key_bytes()
    if key is None:
        return {'status': 'LOCKDOWN', 'reason': 'integrity_key_not_configured'}
    file = root / 'security' / MANIFEST_NAME
    if not file.is_file():
        return {'status': 'LOCKDOWN', 'reason': 'integrity_manifest_missing'}
    try:
        manifest = json.loads(file.read_text(encoding='utf-8'))
        payload = manifest['payload']
        expected = hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, manifest['signature']):
            return {'status': 'LOCKDOWN', 'reason': 'manifest_signature_invalid'}
        known = payload['files']
        required = {str(p.relative_to(root)) for p in paths(root)}
        if set(known) != required:
            return {'status': 'LOCKDOWN', 'reason': 'protected_file_inventory_changed'}
        for relative, digest in known.items():
            p = root / relative
            if not p.is_file() or not hmac.compare_digest(sha256(p), digest):
                return {'status': 'LOCKDOWN', 'reason': 'protected_file_changed', 'file': relative}
        return {'status': 'NORMAL', 'files_verified': len(known)}
    except (ValueError, KeyError, TypeError, OSError):
        return {'status': 'LOCKDOWN', 'reason': 'integrity_verification_error'}


def require_normal(root: Path):
    result = verify(root)
    if result['status'] != 'NORMAL':
        raise PermissionError('Sensitive controls frozen: ' + result['reason'])


def prepare_data(root: Path):
    from datasets import load_dataset
    import pandas as pd
    dest = root / 'datasets' / 'email' / 'multilabel_5q.csv'
    if dest.exists():
        df = pd.read_csv(dest)
    else:
        raw = load_dataset(SOURCE, split='train')
        if not {'subject', 'body', 'labels'}.issubset(raw.column_names):
            raise ValueError('Hugging Face dataset schema changed')
        records = []
        for r in raw:
            labels = r['labels']
            if not isinstance(labels, list) or not labels or any(x not in CATEGORIES for x in labels):
                continue
            text = re.sub(r'\s+', ' ', str(r['subject']) + ' ' + str(r['body'])).strip()[:8000]
            if len(text) >= 15:
                records.append({'text': text, 'labels_json': json.dumps(sorted(set(labels)))})
        df = pd.DataFrame(records).drop_duplicates(subset='text')
        dest.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(dest, index=False)
    if len(df) < 100:
        raise ValueError('Insufficient category data')
    return df, dest


def train(root: Path):
    """Stage 5P-12/13: actual 10-category multi-label training with honest provenance."""
    import joblib
    import numpy as np
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.multiclass import OneVsRestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.svm import LinearSVC
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import MultiLabelBinarizer
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import f1_score, classification_report

    df, dataset_path = prepare_data(root)
    parsed = [json.loads(x) for x in df.labels_json]
    mlb = MultiLabelBinarizer(classes=CATEGORIES)
    Y = mlb.fit_transform(parsed)
    counts = Y.sum(axis=0)
    if np.any(counts < 5):
        raise ValueError('Too few samples in at least one category')
    # Deduplicate before splitting. Synthetic labels are not real-world validation.
    x_train, x_test, y_train, y_test = train_test_split(
        df.text.to_numpy(), Y, test_size=.2, random_state=42)
    x_fit, x_val, y_fit, y_val = train_test_split(
        x_train, y_train, test_size=.2, random_state=42)
    candidates = {
        'LogisticRegression': LogisticRegression(max_iter=1200, class_weight='balanced'),
        'LinearSVM': LinearSVC(class_weight='balanced'),
    }
    results = []
    for name, estimator in candidates.items():
        pipe = Pipeline([('tfidf', TfidfVectorizer(ngram_range=(1, 2), min_df=2,
                        max_features=40000, sublinear_tf=True)),
                        ('classifier', OneVsRestClassifier(estimator))])
        pipe.fit(x_fit, y_fit)
        pred = pipe.predict(x_val)
        results.append((name, float(f1_score(y_val, pred, average='macro', zero_division=0))))
    chosen = max(results, key=lambda x: x[1])[0]
    model = Pipeline([('tfidf', TfidfVectorizer(ngram_range=(1, 2), min_df=2,
                      max_features=40000, sublinear_tf=True)),
                      ('classifier', OneVsRestClassifier(candidates[chosen]))])
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    report = classification_report(y_test, pred, target_names=CATEGORIES, output_dict=True, zero_division=0)
    bundle = {'pipeline': model, 'categories': CATEGORIES, 'selected': chosen,
              'source': SOURCE, 'label_provenance': 'synthetic AI-generated multi-label',
              'trained_utc': timestamp(), 'thresholds_calibrated': False}
    out = root / 'models' / MODEL_NAME
    out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, out)
    reloaded = joblib.load(out)
    assert (reloaded['pipeline'].predict(x_test[:5]) == model.predict(x_test[:5])).all()
    summary = {'status': 'TRAINED', 'dataset': SOURCE, 'rows': len(df), 'categories': CATEGORIES,
               'validation_macro_f1': dict(results), 'selected': chosen,
               'test_macro_f1': report['macro avg']['f1-score'],
               'report': report, 'model': str(out), 'dataset_checkpoint': str(dataset_path),
               'warning': 'Synthetic training examples; not independently validated on user mailboxes'}
    report_path = root / 'reports' / 'stage_5q_multilabel_report.json'
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(summary, indent=2), encoding='utf-8')
    return {k: v for k, v in summary.items() if k != 'report'}


def predict(root: Path, subject: str, body: str):
    import joblib
    model_file = root / 'models' / MODEL_NAME
    if not model_file.is_file():
        return {'status': 'untrained', 'categories': []}
    # Read-only inference remains available in LOCKDOWN; no mailbox action.
    bundle = joblib.load(model_file)  # trusted checkpoint only
    text = re.sub(r'\s+', ' ', subject + ' ' + body).strip()[:8000]
    bits = bundle['pipeline'].predict([text])[0]
    labels = [label for label, flag in zip(bundle['categories'], bits) if flag]
    return {'status': 'preview_only', 'categories': labels,
            'calibrated_confidence': False, 'source': bundle['source']}


def security_event(root: Path, reason: str):
    folder = root / 'security'
    folder.mkdir(parents=True, exist_ok=True)
    record = {'timestamp': timestamp(), 'type': 'model_integrity_alert',
              'reason': reason, 'mode': 'LOCKDOWN',
              'action': 'Sensitive controls frozen; no automatic deletion or shutdown'}
    with (folder / 'lockdown_events.jsonl').open('a', encoding='utf-8') as f:
        f.write(json.dumps(record) + '\n')
    return record


def guarded_action(root: Path, operation: str):
    # Every sensitive server-side action must call this; disabling UI alone is insufficient.
    require_normal(root)
    return {'status': 'authorized_by_integrity_gate', 'operation': operation,
            'notice': 'This demo does not actually modify mailbox or firewall state'}


def dashboard(root: Path):
    import gradio as gr
    def status():
        v = verify(root)
        if v['status'] != 'NORMAL':
            security_event(root, v['reason'])
        return v, gr.update(interactive=v['status'] == 'NORMAL')
    def action(name):
        try:
            return guarded_action(root, name)
        except PermissionError as e:
            return {'status': 'FROZEN', 'reason': str(e)}
    def classifier(subject, body):
        try:
            return predict(root, subject, body)
        except Exception as e:
            return {'status': 'unavailable', 'error_type': type(e).__name__}
    with gr.Blocks(title='Personal Guard | Email Categories & Integrity') as app:
        gr.Markdown('# Personal Guard | Email Categories & Security Lockdown\n'
                    '**Tamper response:** Sensitive buttons freeze; read-only incident review remains available.')
        with gr.Tab('Integrity & Emergency Lockdown'):
            state = gr.JSON(label='Security mode')
            gr.Button('Verify integrity now', variant='primary').click(lambda: verify(root), outputs=state)
            gr.Markdown('If LOCKDOWN occurs, repair trusted files and re-seal offline using an authorized administrator. '
                        'Do not auto-reseal or automatically shut down the computer.')
        with gr.Tab('Email Category Preview'):
            subject = gr.Textbox(label='Subject')
            body = gr.Textbox(label='Body / preview', lines=4)
            result = gr.JSON(label='Proposed categories')
            gr.Button('Classify locally').click(classifier, [subject, body], result)
        with gr.Tab('Sensitive Controls'):
            gr.Markdown('The buttons below demonstrate the server-side integrity gate. '
                        'They do not perform real mailbox or firewall mutations.')
            guarded = gr.Button('Apply reviewed email labels (demo)', interactive=False)
            action_result = gr.JSON()
            guarded.click(lambda: action('apply_labels'), outputs=action_result)
            refresh = gr.Button('Refresh security gate')
            gate_state = gr.JSON()
            refresh.click(status, outputs=[gate_state, guarded])
            app.load(status, outputs=[gate_state, guarded])
        with gr.Tab('Incident History'):
            def events():
                file = root / 'security' / 'lockdown_events.jsonl'
                if not file.is_file():
                    return []
                return [json.loads(line) for line in file.read_text(encoding='utf-8').splitlines()[-30:] if line]
            history = gr.JSON()
            gr.Button('Review security events').click(events, outputs=history)
    return app


def self_test():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for p in paths(root):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text('trusted test file', encoding='utf-8')
        old = os.environ.get('GUARD_INTEGRITY_KEY')
        os.environ['GUARD_INTEGRITY_KEY'] = 'test-key-only-not-for-production-1234567890'
        try:
            assert verify(root)['status'] == 'LOCKDOWN'
            assert seal(root)['status'] == 'SEALED'
            assert verify(root)['status'] == 'NORMAL'
            assert guarded_action(root, 'test')['status'] == 'authorized_by_integrity_gate'
            paths(root)[0].write_text('modified', encoding='utf-8')
            assert verify(root)['status'] == 'LOCKDOWN'
            try:
                guarded_action(root, 'test')
                raise AssertionError('Tamper gate failed')
            except PermissionError:
                pass
            assert security_event(root, 'protected_file_changed')['mode'] == 'LOCKDOWN'
        finally:
            if old is None:
                os.environ.pop('GUARD_INTEGRITY_KEY', None)
            else:
                os.environ['GUARD_INTEGRITY_KEY'] = old
    print('[PASS] 5Q integrity seal, tamper detection, server-side button freeze, event logging')
    print('[PASS] No real mailbox modification, firewall action, or remote shutdown')


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--project-root', type=Path, default=DEFAULT_ROOT)
    sub = p.add_subparsers(dest='command', required=True)
    for command in ('self-test', 'train', 'seal', 'verify', 'dashboard'):
        sub.add_parser(command)
    pred = sub.add_parser('predict')
    pred.add_argument('--subject', required=True)
    pred.add_argument('--body', default='')
    args = p.parse_args()
    root = args.project_root
    if args.command == 'self-test':
        self_test()
    elif args.command == 'train':
        print(json.dumps(train(root), indent=2))
    elif args.command == 'seal':
        print(json.dumps(seal(root), indent=2))
    elif args.command == 'verify':
        result = verify(root)
        print(json.dumps(result, indent=2))
        if result['status'] != 'NORMAL':
            security_event(root, result['reason'])
    elif args.command == 'predict':
        print(json.dumps(predict(root, args.subject, args.body), indent=2))
    elif args.command == 'dashboard':
        dashboard(root).launch(share=False)


if __name__ == '__main__':
    main()
