# Preview-only email intelligence
import os
from pathlib import Path

RULES=[('Security Alerts',['security alert','verification code','password reset']),
 ('Finance & Bills',['invoice','bank statement','payment due']),
 ('Business',['contract','project meeting','proposal']),
 ('Newsletters',['newsletter','weekly digest']),
 ('Promotions',['coupon','discount','sale'])]

def classify(subject,body):
    text=(str(subject)+' '+str(body)).lower()
    for category,terms in RULES:
        if any(t in text for t in terms):
            return {'category':category,'method':'rules','status':'preview_only','confidence':None}
    return {'category':'Other','method':'rules','status':'preview_only','confidence':None}

def model_status():
    path=os.getenv('PCG_MODEL_DIR','')
    names=['personal_guard_best_model.joblib','personal_guard_email_spam.joblib',
           'personal_guard_email_categories_multilabel.joblib']
    return {name:bool(path and (Path(path)/name).is_file()) for name in names}
