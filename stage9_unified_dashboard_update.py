"""Personal Guard Stage 9 extension for the already-created Stage 8 Gradio app.
Run in the SAME notebook Python namespace after Stage 8. Does not launch app.
Only registered account data is user-scoped; live laptop/mailbox feeds are not connected.
"""
import json
import re
import tempfile
from pathlib import Path
from html import escape
from urllib.parse import urlparse
import pandas as pd
import gradio as gr

# Required from stages 2-4 and the updated stage 8
for _name in ('app', 'session', 'db', 'require', 'audit', 'integrity_state', 'protected_gate'):
    if _name not in globals():
        raise RuntimeError(f'Stage 9 requires {_name}; run account services and updated Stage 8 first.')

with db() as _conn:
    _conn.executescript('''
    CREATE TABLE IF NOT EXISTS mailbox_settings(
        account_id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        classify INTEGER NOT NULL DEFAULT 0,
        subscriptions INTEGER NOT NULL DEFAULT 0,
        old_mail_review INTEGER NOT NULL DEFAULT 0,
        alert_security INTEGER NOT NULL DEFAULT 1,
        FOREIGN KEY(account_id) REFERENCES gmail_accounts(id) ON DELETE CASCADE,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    ''')


def stage9_mailbox_table(token):
    try:
        u = require(token)
        with db() as c:
            rows = c.execute('''
                SELECT g.id AS account_id, g.email, g.status,
                       COALESCE(s.classify,0) AS classify,
                       COALESCE(s.subscriptions,0) AS subscriptions,
                       COALESCE(s.old_mail_review,0) AS old_mail_review,
                       COALESCE(s.alert_security,1) AS alert_security
                FROM gmail_accounts g LEFT JOIN mailbox_settings s
                ON s.account_id=g.id AND s.user_id=g.user_id
                WHERE g.user_id=? ORDER BY g.id
            ''', (u['id'],)).fetchall()
        return pd.DataFrame([dict(row) for row in rows], columns=[
            'account_id','email','status','classify','subscriptions',
            'old_mail_review','alert_security'])
    except Exception as exc:
        return pd.DataFrame([{'error': str(exc)[:160]}])


def stage9_save_mailbox(token, account_id, classify, subscriptions, old_review, security_alert):
    # Integrity checks are enforced on the server, not merely by disabling UI buttons.
    denied = protected_gate(token)
    if denied:
        return denied
    try:
        u = require(token)
        if account_id is None or int(account_id) < 1:
            return 'Enter a valid mailbox record ID.'
        with db() as c:
            found = c.execute('SELECT id FROM gmail_accounts WHERE id=? AND user_id=?',
                              (int(account_id), u['id'])).fetchone()
            if not found:
                return 'Mailbox record not found in your account.'
            c.execute('''INSERT INTO mailbox_settings
                (account_id,user_id,classify,subscriptions,old_mail_review,alert_security)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(account_id) DO UPDATE SET
                  classify=excluded.classify,
                  subscriptions=excluded.subscriptions,
                  old_mail_review=excluded.old_mail_review,
                  alert_security=excluded.alert_security''',
                (int(account_id),u['id'],int(bool(classify)),int(bool(subscriptions)),
                 int(bool(old_review)),int(bool(security_alert))))
            audit(c,u['id'],'mailbox_settings_updated',str(account_id))
        return 'Preferences saved. No live mailbox automation or OAuth connection has started.'
    except (ValueError, TypeError):
        return 'Invalid mailbox record ID.'
    except Exception as exc:
        return 'Unable to save mailbox preferences: ' + type(exc).__name__


def stage9_dashboard_data(token):
    try:
        u = require(token)
        with db() as c:
            devices = c.execute('SELECT COUNT(*) FROM devices WHERE user_id=?',(u['id'],)).fetchone()[0]
            mailboxes = c.execute('SELECT COUNT(*) FROM gmail_accounts WHERE user_id=?',(u['id'],)).fetchone()[0]
            audits = c.execute('SELECT COUNT(*) FROM audit WHERE user_id=?',(u['id'],)).fetchone()[0]
            prefs = c.execute('SELECT monitor,email_scan,alerts,retention_days FROM preferences WHERE user_id=?',
                              (u['id'],)).fetchone()
        return {
            'user': u['display_name'], 'registered_devices': devices,
            'registered_mailboxes': mailboxes, 'account_audit_events': audits,
            'laptop_health': 'Unavailable: no authorized laptop collector',
            'active_threats': 'Unknown: no live IDS/IPS feed',
            'unread_emails': 'Unavailable: no per-user mailbox OAuth connector',
            'security_model': 'Checkpoint saved; live inference not connected',
            'email_model': 'Checkpoints saved; live mailbox classification not connected',
            'integrity': integrity_state(),
            'monitoring_consent': bool(prefs['monitor']),
            'email_consent': bool(prefs['email_scan']),
            'alerts_preference': bool(prefs['alerts']),
            'retention_days': int(prefs['retention_days']),
        }
    except Exception:
        return {'error': 'Sign in to view your dashboard.'}


def stage9_dashboard_html(token):
    data = stage9_dashboard_data(token)
    if 'error' in data:
        return '<p role="alert">Sign in to view your personal dashboard.</p>'
    def tile(title, value, detail):
        return ('<div style="background:#fff;border:1px solid #cbd5e1;border-radius:12px;padding:15px">'
                '<div style="color:#475569;font-size:13px">' + escape(title) + '</div>'
                '<div style="font-size:19px;font-weight:700;color:#0f172a;overflow-wrap:anywhere">' + escape(str(value)) + '</div>'
                '<div style="color:#64748b;font-size:12px">' + escape(detail) + '</div></div>')
    cards = [
        ('Devices',data['registered_devices'],'Registered, not remotely connected'),
        ('Email accounts',data['registered_mailboxes'],'Registered, not OAuth-authorized'),
        ('Laptop health',data['laptop_health'],'Not Colab host statistics'),
        ('Security threats',data['active_threats'],'No live endpoint feed'),
        ('Inbox',data['unread_emails'],'Per-user authorization required'),
        ('Audit history',data['account_audit_events'],'Account events only'),
        ('Integrity',data['integrity'].get('status','Unavailable'),'Sensitive controls require NORMAL status'),
    ]
    return ('<section style="padding:18px;background:#f1f5f9;border-radius:15px">'
            '<h2 style="font-size:23px;font-weight:700;color:#0f172a">Welcome, ' + escape(str(data['user'])) + '</h2>'
            '<p style="color:#475569">Account-scoped overview. Missing live metrics are never fabricated.</p>'
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px">'
            + ''.join(tile(*x) for x in cards) + '</div>'
            '<p style="color:#1e3a8a;background:#dbeafe;padding:12px;border-radius:8px;margin-top:14px">'
            'Monitoring consent: ' + ('On' if data['monitoring_consent'] else 'Off') +
            ' | Email consent: ' + ('On' if data['email_consent'] else 'Off') +
            ' | Retention: ' + str(data['retention_days']) + ' days.</p></section>')


def stage9_shortcut(token, url):
    denied = protected_gate(token)
    if denied:
        return denied, None
    try:
        require(token)
        raw = (url or '').strip()
        parsed = urlparse(raw)
        if (parsed.scheme != 'https' or not parsed.hostname or parsed.username or
                parsed.password or parsed.fragment or any(x in raw for x in '\r\n')):
            return 'Enter a trusted HTTPS URL without credentials, fragments, or newlines.', None
        if parsed.hostname.lower() in ('localhost','127.0.0.1','0.0.0.0'):
            return 'Use your deployed HTTPS address, not localhost.', None
        folder = Path(tempfile.mkdtemp(prefix='pcg_shortcut_'))
        path = folder / 'Personal_Guard_Dashboard.url'
        path.write_text('[InternetShortcut]\nURL=' + raw + '\n', encoding='utf-8')
        return 'Shortcut created. This opens the hosted dashboard; it does not install protection.', str(path)
    except Exception:
        return 'Sign in to create a desktop shortcut.', None


with app:
    with gr.Tab('My Dashboard | Health & Email'):
        gr.Markdown('### Personal Computer Guard overview\nUser-owned account records and honest connection status.')
        stage9_html = gr.HTML('<p>Sign in and select Refresh dashboard.</p>')
        gr.Button('Refresh dashboard', variant='primary').click(stage9_dashboard_html, session, stage9_html)
        stage9_raw = gr.JSON(label='Detailed status')
        gr.Button('View details').click(stage9_dashboard_data, session, stage9_raw)
    with gr.Tab('Multi-Email Automation Settings'):
        gr.Markdown('### Mailbox-specific preferences\nRegister each mailbox in Email Accounts first. '
                    'These preferences do not activate live OAuth or email automation.')
        stage9_table = gr.Dataframe(label='My mailbox settings')
        gr.Button('Refresh mailboxes').click(stage9_mailbox_table, session, stage9_table)
        stage9_id = gr.Number(label='Mailbox record ID', precision=0)
        stage9_classify = gr.Checkbox(label='Future classification after authorization', value=False)
        stage9_sub = gr.Checkbox(label='Future subscription audit', value=False)
        stage9_old = gr.Checkbox(label='Future old-mail review (no automatic deletion)', value=False)
        stage9_alert = gr.Checkbox(label='Security alert preference', value=True)
        stage9_result = gr.Textbox(label='Settings result')
        gr.Button('Save mailbox preferences').click(stage9_save_mailbox,
            [session, stage9_id, stage9_classify, stage9_sub, stage9_old, stage9_alert], stage9_result)
    with gr.Tab('Desktop Access | Shortcut'):
        gr.Markdown('### Open the hosted dashboard from your laptop\n'
                    'A shortcut provides one-click browser access. It does not install an endpoint agent, '
                    'work offline, or grant access to your laptop.')
        stage9_url = gr.Textbox(label='Trusted deployed HTTPS dashboard URL',
                                placeholder='https://your-space.hf.space')
        stage9_shortcut_status = gr.Textbox(label='Shortcut result')
        stage9_download = gr.File(label='Windows desktop shortcut (.url)', interactive=False)
        gr.Button('Generate desktop shortcut').click(stage9_shortcut,
            [session, stage9_url], [stage9_shortcut_status, stage9_download])
        gr.Markdown('On macOS or other systems, use your browser’s Add to Dock / Create shortcut feature.')

print('[PASS] Stage 9: account-scoped dashboard, mailbox preferences and desktop shortcut added.')
