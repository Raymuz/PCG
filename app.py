import os
from datetime import timedelta
from pathlib import Path
from flask import Flask,send_from_directory,jsonify
from backend.db import initialize
from backend.api import api
from backend.security import csrf_guard

BASE=Path(__file__).resolve().parent

def create_app(testing=False):
    app=Flask(__name__,static_folder=str(BASE/'frontend'),static_url_path='/assets')
    secret=os.environ.get('PCG_SESSION_SECRET','')
    if not testing and len(secret)<32:
        raise RuntimeError('Set PCG_SESSION_SECRET (32+ random characters) in private environment')
    app.config.update(SECRET_KEY=secret or 'test-only-not-for-deployment',TESTING=testing,
       SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',
       SESSION_COOKIE_SECURE=(not testing and os.getenv('PCG_LOCAL_HTTP','0')!='1'),PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
       MAX_CONTENT_LENGTH=1024*1024)
    initialize()
    app.register_blueprint(api)
    app.before_request(csrf_guard)
    @app.get('/')
    def index():return send_from_directory(str(BASE/'frontend'),'index.html')
    @app.get('/healthz')
    def health():return jsonify(status='ok',mode='prototype',live_protection=False)
    @app.after_request
    def headers(response):
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers.pop('X-Frame-Options', None)
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors https://huggingface.co https://*.huggingface.co"
        response.headers['Cache-Control']='no-store'
        return response
    return app

app=create_app()
if __name__=='__main__':
    app.run(host='127.0.0.1',port=int(os.getenv('PORT','7860')))
