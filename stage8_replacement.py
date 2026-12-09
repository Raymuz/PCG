# STAGE 8: Unified Personal Guard interface (replace the entire old Stage 8 cell)
# Requires the existing Stage 2-4 account functions to be loaded.
import json
import os
import importlib.util
from pathlib import Path
import gradio as gr

PROJECT_ROOT = Path('/content/drive/MyDrive/Personal_Computer_Guard')

def load_guard_module(name, filename):
    path = PROJECT_ROOT / filename
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        return None
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
        return module
    except Exception as exc:
        print(f'[WARNING] {name} unavailable: {type(exc).__name__}: {exc}')
        return None

response_engine = load_guard_module('guard_response_ui', 'personal_guard_response_5f_5m.py')
health_engine = load_guard_module('guard_health_ui', 'personal_guard_stage_5o_monitor_dashboard.py')
email_engine = load_guard_module('guard_email_ui', 'personal_guard_email_intelligence_5p.py')
category_engine = load_guard_module('guard_category_ui', 'personal_guard_stage_5q_multiclass_lockdown.py')

def user_gate(token):
    try:
        return require(token), None
    except Exception:
        return None, 'Sign in to access your account.'

def integrity_state():
    if category_engine is None:
        return {'status': 'LOCKDOWN', 'reason': 'integrity_module_unavailable'}
    try:
        return category_engine.verify(PROJECT_ROOT)
    except Exception as exc:
        return {'status': 'LOCKDOWN', 'reason': type(exc).__name__}

def protected_gate(token):
    user, error = user_gate(token)
    if error:
        return error
    integrity = integrity_state()
    if integrity.get('status') != 'NORMAL':
        return 'LOCKDOWN: sensitive controls are frozen (' + integrity.get('reason', 'unknown') + ').'
    return None

def account_overview(token):
    user, error = user_gate(token)
    if error:
        return {'error': error}
    return profile(token)

def health_view(token):
    user, error = user_gate(token)
    if error:
        return {'error': error}
    if health_engine is None:
        return {'status': 'unavailable', 'reason': 'health module not loaded'}
    try:
        return health_engine.health_snapshot()
    except Exception as exc:
        return {'status': 'unavailable', 'error_type': type(exc).__name__}

def incidents_view(token):
    user, error = user_gate(token)
    if error:
        return {'error': error}
    # Stage 5O incident storage is not per-user. Do not expose its shared records.
    return {'status': 'not_connected', 'reason': 'Per-user incident ownership integration pending'}

def email_model_preview(token, subject, body):
    user, error = user_gate(token)
    if error:
        return {'error': error}
    result = {}
    if email_engine is not None:
        try:
            result['spam'] = email_engine.predict(PROJECT_ROOT, subject, body, 'spam')
        except Exception as exc:
            result['spam'] = {'status': 'unavailable', 'error_type': type(exc).__name__}
    if category_engine is not None:
        try:
            result['categories'] = category_engine.predict(PROJECT_ROOT, subject, body)
        except Exception as exc:
            result['categories'] = {'status': 'unavailable', 'error_type': type(exc).__name__}
    return result or {'status': 'unavailable', 'reason': 'No email models loaded'}

def safe_update_profile(token, name):
    return protected_gate(token) or change_profile(token, name)

def safe_add_device(token, name, host, os_name):
    return protected_gate(token) or add_device(token, name, host, os_name)

def safe_remove_device(token, device_id):
    return protected_gate(token) or remove_device(token, device_id)

def safe_add_mail(token, address):
    return protected_gate(token) or add_gmail(token, address)

def safe_remove_mail(token, account_id):
    return protected_gate(token) or remove_gmail(token, account_id)

def safe_privacy(token, monitor, email_scan, alerts, retention, auto_trash):
    return protected_gate(token) or save_preferences(token, monitor, email_scan, alerts, retention, auto_trash)

def safe_password(token, old, new):
    return protected_gate(token) or change_password(token, old, new)

def safe_mfa(token):
    error = protected_gate(token)
    return (error, '') if error else enable_mfa(token)

def safe_recovery(token):
    return protected_gate(token) or make_recovery(token)

def safe_delete(token, confirmation):
    return protected_gate(token) or delete_account(token, confirmation)

def safe_purge(token):
    return protected_gate(token) or purge_old_audit(token)

def safe_revoke(token):
    return protected_gate(token) or revoke_other_sessions(token)

def safe_registration(email, password, name):
    # Registration is blocked during integrity lockdown.
    integrity = integrity_state()
    if integrity.get('status') != 'NORMAL':
        return 'Registration disabled during security lockdown.', None
    return register(email, password, name)

def safe_recover(email, code, password):
    if integrity_state().get('status') != 'NORMAL':
        return 'Recovery unavailable during integrity lockdown.'
    return recover_account(email, code, password)

def read_devices(token):
    _, error = user_gate(token)
    return {'error': error} if error else device_list(token)

def read_mailboxes(token):
    _, error = user_gate(token)
    return {'error': error} if error else gmail_list(token)

def read_preferences(token):
    _, error = user_gate(token)
    return (False, False, True, 30, False) if error else get_preferences(token)

def read_activity(token):
    _, error = user_gate(token)
    return {'error': error} if error else activity(token)

def read_export(token):
    _, error = user_gate(token)
    return json.dumps({'error': error}) if error else export_my_data(token)

with gr.Blocks(title='Personal Guard | Unified Security & Email Dashboard') as app:
    session = gr.State(value=None)
    gr.Markdown('# Personal Computer Guard\n**Security • Computer Health • Email Intelligence • Accounts • Privacy**\n'
                'Research prototype. Laptop monitoring and mailbox connections are not yet live.')
    with gr.Tab('Sign in / Register'):
        with gr.Row():
            with gr.Column():
                gr.Markdown('### Register')
                reg_name = gr.Textbox(label='Display name')
                reg_email = gr.Textbox(label='Email')
                reg_pwd = gr.Textbox(label='Password (12+ characters)', type='password')
                reg_status = gr.Textbox(label='Registration')
                gr.Button('Create account').click(safe_registration, [reg_email, reg_pwd, reg_name], [reg_status, session])
            with gr.Column():
                gr.Markdown('### Sign in')
                in_email = gr.Textbox(label='Email')
                in_pwd = gr.Textbox(label='Password', type='password')
                otp = gr.Textbox(label='Authenticator code')
                in_status = gr.Textbox(label='Sign-in status')
                gr.Button('Sign in', variant='primary').click(login, [in_email, in_pwd, otp], [in_status, session])
                gr.Button('Sign out').click(logout, session, [in_status, session])
        gr.Markdown('### Account recovery')
        re_email = gr.Textbox(label='Account email')
        re_code = gr.Textbox(label='Recovery code', type='password')
        re_pwd = gr.Textbox(label='New password', type='password')
        re_out = gr.Textbox(label='Recovery status')
        gr.Button('Recover account').click(safe_recover, [re_email, re_code, re_pwd], re_out)
    with gr.Tab('Overview'):
        overview = gr.JSON(label='Account status')
        gr.Button('Refresh account overview').click(account_overview, session, overview)
        gr.Markdown('No live threat count or inbox statistics are claimed without verified collectors.')
    with gr.Tab('Computer Health'):
        health = gr.JSON(label='Health of machine running this app')
        gr.Button('Refresh health').click(health_view, session, health)
        gr.Markdown('When run in Colab or Hugging Face, this is **server health**, not laptop health.')
    with gr.Tab('Threats & Incidents'):
        incidents = gr.JSON(label='User-owned security incidents')
        gr.Button('Refresh incidents').click(incidents_view, session, incidents)
        gr.Markdown('Live IDS/IPS, verified vulnerabilities and per-user incident routing require further integration.')
    with gr.Tab('Devices'):
        with gr.Row():
            device_name = gr.Textbox(label='Device name')
            device_host = gr.Textbox(label='Hostname / private IP')
            device_os = gr.Dropdown(['Windows', 'macOS', 'Linux'], value='Windows', label='OS')
        device_msg = gr.Textbox(label='Device status')
        gr.Button('Register device').click(safe_add_device, [session, device_name, device_host, device_os], device_msg)
        devices = gr.Dataframe(label='My registered devices')
        gr.Button('Refresh devices').click(read_devices, session, devices)
        device_id = gr.Number(label='Device ID to remove', precision=0)
        gr.Button('Remove device').click(safe_remove_device, [session, device_id], device_msg)
        gr.Markdown('Registration does not establish a live computer connection.')
    with gr.Tab('Email Accounts'):
        gmail_address = gr.Textbox(label='Mailbox address (Gmail, Outlook or Hostinger record)')
        gmail_status = gr.Textbox(label='Status')
        gr.Button('Register mailbox record').click(safe_add_mail, [session, gmail_address], gmail_status)
        gmail_table = gr.Dataframe(label='Registered mailbox records')
        gr.Button('Refresh mailboxes').click(read_mailboxes, session, gmail_table)
        gmail_id = gr.Number(label='Mailbox record ID to remove', precision=0)
        gr.Button('Remove mailbox record').click(safe_remove_mail, [session, gmail_id], gmail_status)
        gr.Markdown('Provider-specific OAuth/API authorization is not established by adding a record.')
    with gr.Tab('Email Intelligence'):
        subj = gr.Textbox(label='Sample email subject')
        snippet = gr.Textbox(label='Sample email body or preview', lines=4)
        mail_result = gr.JSON(label='Saved-model predictions (review only)')
        gr.Button('Classify locally').click(email_model_preview, [session, subj, snippet], mail_result)
        received = gr.Number(value=10, label='Newsletter messages received')
        unread = gr.Number(value=9, label='Unread')
        engagement = gr.Textbox(label='Engagement estimate')
        gr.Button('Check subscription engagement').click(subscription_hint, [received, unread], engagement)
        gr.Markdown('No live mailbox reads, automatic labels, or deletions occur here.')
    with gr.Tab('Privacy & Consent'):
        monitoring = gr.Checkbox(label='Future device monitoring consent')
        email_scan = gr.Checkbox(label='Future email classification consent')
        alerts = gr.Checkbox(value=True, label='Notification preference')
        retention = gr.Dropdown([7, 30, 90, 365], value=30, label='Audit retention days')
        auto_delete = gr.Checkbox(value=False, label='Automatic trash (not supported)')
        priv_status = gr.Textbox(label='Privacy status')
        gr.Button('Load preferences').click(read_preferences, session, [monitoring, email_scan, alerts, retention, auto_delete])
        gr.Button('Save preferences').click(safe_privacy, [session, monitoring, email_scan, alerts, retention, auto_delete], priv_status)
        gr.Button('Purge expired audit records').click(safe_purge, session, priv_status)
    with gr.Tab('Security & Account'):
        display_name = gr.Textbox(label='New display name')
        account_status = gr.Textbox(label='Account status')
        gr.Button('Update profile').click(safe_update_profile, [session, display_name], account_status)
        old_pass = gr.Textbox(label='Current password', type='password')
        new_pass = gr.Textbox(label='New password', type='password')
        gr.Button('Change password').click(safe_password, [session, old_pass, new_pass], account_status)
        mfa_secret = gr.Textbox(label='Authenticator setup secret (copy privately)', type='password')
        gr.Button('Enable MFA').click(safe_mfa, session, [account_status, mfa_secret])
        recovery_codes = gr.Textbox(label='One-time recovery codes', lines=5)
        gr.Button('Rotate recovery codes').click(safe_recovery, session, recovery_codes)
        gr.Button('Revoke other sessions').click(safe_revoke, session, account_status)
        history = gr.Dataframe(label='My audit history')
        gr.Button('Refresh activity').click(read_activity, session, history)
    with gr.Tab('System Integrity'):
        integrity = gr.JSON(label='Integrity and lockdown status')
        gr.Button('Verify integrity').click(integrity_state, outputs=integrity)
        gr.Markdown('Sensitive account/device/privacy operations check integrity **server-side**. '
                    'Read-only access remains available during lockdown. '
                    'Restore the original integrity key after runtime restart; do not automatically re-seal.')
    with gr.Tab('Export / Delete'):
        export_box = gr.Code(label='My data export (JSON)', language='json')
        gr.Button('Export my data').click(read_export, session, export_box)
        confirmation = gr.Textbox(label='Type DELETE MY ACCOUNT to confirm')
        delete_status = gr.Textbox(label='Deletion status')
        gr.Button('Delete demo account', variant='stop').click(safe_delete, [session, confirmation], delete_status)
    with gr.Tab('Research Model Demo'):
        gr.Markdown('Synthetic demonstration only, separate from saved 15-category model.')
        with gr.Row():
            src = gr.Number(value=55000, label='Source port')
            dst = gr.Number(value=443, label='Destination port')
            rate = gr.Number(value=12, label='Packet rate')
        with gr.Row():
            bytes_ = gr.Number(value=1500, label='Bytes')
            dur = gr.Number(value=5, label='Duration')
            fails = gr.Number(value=0, label='Failed logins')
        prediction = gr.JSON()
        gr.Button('Inspect synthetic sample').click(model_preview, [src, dst, rate, bytes_, dur, fails], prediction)
print('Unified Stage 8 interface constructed. Continue to Stage 9 before launching.')
