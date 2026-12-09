import os,tempfile,unittest
from pathlib import Path

class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        os.environ['PCG_DB_PATH']=str(Path(self.tmp.name)/'test.sqlite3')
        os.environ['PCG_SESSION_SECRET']='test-session-secret-only-32-characters-long'
        from app import create_app
        self.app=create_app(testing=True)
        self.a=self.app.test_client();self.b=self.app.test_client()
    def tearDown(self):self.tmp.cleanup()
    def register(self,client,email):
        return client.post('/api/register',json={'email':email,'password':'StrongTestPassword!2026','name':'Test User'})
    def login(self,client,email):
        result=client.post('/api/login',json={'email':email,'password':'StrongTestPassword!2026'})
        return result,result.json.get('csrf')
    def test_health_and_auth(self):
        self.assertEqual(self.a.get('/healthz').status_code,200)
        self.assertEqual(self.a.get('/api/me').status_code,401)
        self.assertEqual(self.register(self.a,'a@example.test').status_code,201)
        self.assertEqual(self.a.post('/api/login',json={'email':'a@example.test','password':'wrong'}).status_code,401)
        login,csrf=self.login(self.a,'a@example.test')
        self.assertEqual(login.status_code,200)
        self.assertEqual(self.a.get('/api/me').status_code,200)
        self.assertEqual(self.a.post('/api/devices',json={'name':'PC','os':'Windows'}).status_code,403)
        self.assertEqual(self.a.post('/api/devices',json={'name':'PC','os':'Windows'},headers={'X-CSRF-Token':csrf}).status_code,201)
    def test_user_isolation(self):
        self.register(self.a,'a@example.test');self.register(self.b,'b@example.test')
        _,csrf_a=self.login(self.a,'a@example.test');_,csrf_b=self.login(self.b,'b@example.test')
        self.a.post('/api/mailboxes',json={'address':'first@gmail.com','provider':'gmail'},headers={'X-CSRF-Token':csrf_a})
        self.assertEqual(len(self.a.get('/api/mailboxes').json['items']),1)
        self.assertEqual(len(self.b.get('/api/mailboxes').json['items']),0)
        self.assertEqual(self.b.post('/api/mailboxes',json={'address':'second@hostinger.com','provider':'hostinger'},headers={'X-CSRF-Token':csrf_b}).status_code,201)
    def test_preview_and_integrity(self):
        self.register(self.a,'a@example.test');_,csrf=self.login(self.a,'a@example.test')
        r=self.a.post('/api/email/classify',json={'subject':'Bank statement available','body':'Review it'},headers={'X-CSRF-Token':csrf})
        self.assertEqual(r.json['category'],'Finance & Bills')
        self.assertEqual(r.json['status'],'preview_only')
        self.assertEqual(self.a.get('/api/security/status').json['integrity']['status'],'UNCONFIGURED')
    def test_lockdown(self):
        self.register(self.a,'a@example.test');_,csrf=self.login(self.a,'a@example.test')
        os.environ['PCG_INTEGRITY_MANIFEST']=str(Path(self.tmp.name)/'missing.json')
        os.environ['PCG_INTEGRITY_KEY']='test-integrity-key-long-enough'
        try:
            r=self.a.post('/api/devices',json={'name':'PC','os':'Windows'},headers={'X-CSRF-Token':csrf})
            self.assertEqual(r.status_code,423)
        finally:
            os.environ.pop('PCG_INTEGRITY_MANIFEST',None);os.environ.pop('PCG_INTEGRITY_KEY',None)
if __name__=='__main__':unittest.main()
