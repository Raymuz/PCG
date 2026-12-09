import os, hashlib, hmac, json, re
from pathlib import Path
from functools import wraps
from flask import session, jsonify, request, g
from backend.db import connect

SAFE_METHODS={'GET','HEAD','OPTIONS'}

def csrf_guard():
    if request.method not in SAFE_METHODS and request.endpoint not in ('api.login','api.register'):
        if not hmac.compare_digest(str(session.get('csrf','')),str(request.headers.get('X-CSRF-Token',''))):
            return jsonify(error='CSRF token missing or invalid'),403

def signed_in(fn):
    @wraps(fn)
    def inner(*args,**kwargs):
        uid=session.get('uid')
        if not uid:return jsonify(error='Sign in required'),401
        c=connect()
        try:r=c.execute('SELECT id,email,display_name FROM users WHERE id=?',(uid,)).fetchone()
        finally:c.close()
        if r is None:
            session.clear();return jsonify(error='Session expired'),401
        g.user=dict(r)
        return fn(*args,**kwargs)
    return inner

def integrity_status():
    # Optional independent HMAC manifest. Fail closed for mutations if configured.
    manifest=os.getenv('PCG_INTEGRITY_MANIFEST','')
    key=os.getenv('PCG_INTEGRITY_KEY','')
    if not manifest or not key:return {'status':'UNCONFIGURED','note':'Production integrity gate not configured'}
    try:
        obj=json.loads(Path(manifest).read_text(encoding='utf-8'))
        payload=obj['payload']
        expected=hmac.new(key.encode(),json.dumps(payload,sort_keys=True,separators=(',',':')).encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,obj['signature']):raise ValueError('manifest signature mismatch')
        base=Path(os.getenv('PCG_INTEGRITY_ROOT','/app')).resolve()
        for name,digest in payload['files'].items():
            p=(base/name).resolve()
            if not p.is_relative_to(base) or not p.is_file():raise ValueError('missing or unsafe file')
            if not hmac.compare_digest(hashlib.sha256(p.read_bytes()).hexdigest(),digest):raise ValueError('file changed')
        return {'status':'NORMAL','verified_files':len(payload['files'])}
    except Exception:
        return {'status':'LOCKDOWN','note':'Integrity verification failed'}

def mutation_gate(fn):
    @wraps(fn)
    def inner(*args,**kwargs):
        status=integrity_status()['status']
        if status=='LOCKDOWN':return jsonify(error='Security lockdown: changes disabled'),423
        if status=='UNCONFIGURED' and os.getenv('PCG_REQUIRE_INTEGRITY','0')=='1':
            return jsonify(error='Integrity control required'),503
        return fn(*args,**kwargs)
    return inner
