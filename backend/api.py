import os,time,re,secrets
from flask import Blueprint,request,jsonify,session,g
from werkzeug.security import generate_password_hash,check_password_hash
from backend.db import transaction,audit
from backend.security import signed_in,mutation_gate,integrity_status
from backend.email_engine import classify,model_status
api=Blueprint('api',__name__,url_prefix='/api')

def body():return request.get_json(silent=True) or {}

def reject(message,code=400):return jsonify(error=message),code

@api.post('/register')
def register():
    data=body();email=str(data.get('email','')).strip().lower();password=str(data.get('password',''));name=str(data.get('name','')).strip()
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',email):return reject('Invalid email')
    if not 12<=len(password)<=256 or not 1<=len(name)<=80:return reject('Password must be 12+ characters and name 1-80 characters')
    with transaction() as c:
        try:
            cur=c.execute('INSERT INTO users(email,display_name,password_hash,created) VALUES(?,?,?,?)',
                          (email,name,generate_password_hash(password,method='scrypt'),time.time()))
        except Exception as exc:
            if 'UNIQUE' in str(exc):return reject('Account already exists',409)
            raise
        audit(c,cur.lastrowid,'register')
    return jsonify(status='created'),201

@api.post('/login')
def login():
    data=body();email=str(data.get('email','')).strip().lower();password=str(data.get('password',''))
    # Prevent trivial brute-force attempts. Production requires shared distributed rate limits.
    with transaction() as c:
        attempts=c.execute('SELECT failures,locked_until FROM login_attempts WHERE identifier=?',(email,)).fetchone()
        if attempts and attempts['locked_until']>time.time():return reject('Temporarily locked. Try later.',429)
        row=c.execute('SELECT id,password_hash FROM users WHERE email=?',(email,)).fetchone()
        if not row or not check_password_hash(row['password_hash'],password):
            failures=(attempts['failures'] if attempts else 0)+1
            locked=time.time()+300 if failures>=5 else 0
            c.execute('INSERT INTO login_attempts(identifier,failures,locked_until) VALUES(?,?,?) ON CONFLICT(identifier) DO UPDATE SET failures=excluded.failures,locked_until=excluded.locked_until',(email,failures,locked))
            return reject('Invalid credentials',401)
        c.execute('DELETE FROM login_attempts WHERE identifier=?',(email,))
        audit(c,row['id'],'login')
    session.clear();session['uid']=row['id'];session['csrf']=secrets.token_urlsafe(24)
    return jsonify(status='signed_in',csrf=session['csrf'])

@api.post('/logout')
def logout():
    session.clear();return jsonify(status='signed_out')

@api.get('/me')
@signed_in
def me():return jsonify(user=g.user,csrf=session.get('csrf') if __import__('os').getenv('PCG_OPERATOR_MODE','0')=='1' else None)

@api.get('/overview')
@signed_in
def overview():
    with transaction() as c:
        uid=g.user['id'];d=c.execute('SELECT COUNT(*) FROM devices WHERE user_id=?',(uid,)).fetchone()[0]
        m=c.execute('SELECT COUNT(*) FROM mailboxes WHERE user_id=?',(uid,)).fetchone()[0]
        a=c.execute('SELECT COUNT(*) FROM audit WHERE user_id=?',(uid,)).fetchone()[0]
    return jsonify(user=g.user,registered_devices=d,registered_mailboxes=m,audit_events=a,
        computer_health='Unavailable: no authorized laptop collector',live_threats='Unknown: no live telemetry',
        mailbox_unread='Unavailable: no provider authorization',integrity=integrity_status(),models=model_status())

@api.route('/devices',methods=['GET','POST'])
@signed_in
@mutation_gate
def devices():
    uid=g.user['id']
    if request.method=='GET':
        with transaction() as c:rows=c.execute('SELECT id,name,os,status FROM devices WHERE user_id=? ORDER BY id',(uid,)).fetchall()
        return jsonify(items=[dict(x) for x in rows])
    data=body();name=str(data.get('name','')).strip();system=str(data.get('os',''))
    if not 1<=len(name)<=80 or system not in ('Windows','macOS','Linux'):return reject('Invalid device name or OS')
    with transaction() as c:
        c.execute('INSERT INTO devices(user_id,name,os) VALUES(?,?,?)',(uid,name,system));audit(c,uid,'device_registered')
    return jsonify(status='registered_not_connected'),201

@api.route('/mailboxes',methods=['GET','POST'])
@signed_in
@mutation_gate
def mailboxes():
    uid=g.user['id']
    if request.method=='GET':
        with transaction() as c:rows=c.execute('SELECT id,address,provider,status FROM mailboxes WHERE user_id=? ORDER BY id',(uid,)).fetchall()
        return jsonify(items=[dict(x) for x in rows])
    data=body();address=str(data.get('address','')).strip().lower();provider=str(data.get('provider','')).lower()
    if not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+',address) or provider not in ('gmail','outlook','hostinger'):
        return reject('Invalid mailbox address or provider')
    with transaction() as c:
        try:c.execute('INSERT INTO mailboxes(user_id,address,provider) VALUES(?,?,?)',(uid,address,provider))
        except Exception as exc:
            if 'UNIQUE' in str(exc):return reject('Mailbox already registered',409)
            raise
        audit(c,uid,'mailbox_registered')
    return jsonify(status='registered_not_authorized'),201

@api.post('/email/classify')
@signed_in
def email_classify():
    data=body();subject=str(data.get('subject',''));message=str(data.get('body',''))
    if len(subject)>1000 or len(message)>20000:return reject('Message too long')
    return jsonify(classify(subject,message))

@api.get('/security/status')
@signed_in
def security_status():return jsonify(integrity=integrity_status(),live_endpoint_protection=False)
