# Optional upload helper
import os
from pathlib import Path

def publish_reviewed_folder(folder: str,repo_id='raymuz/PCG'):
    from huggingface_hub import HfApi
    token=os.getenv('HF_TOKEN')
    if not token:raise RuntimeError('HF_TOKEN missing; load it privately from Colab Secrets')
    p=Path(folder)
    if not (p/'Dockerfile').is_file() or not (p/'app.py').is_file():raise ValueError('Not a complete package')
    # Explicitly opt in by calling this function. Never upload project root with secrets.
    return HfApi(token=token).upload_folder(folder_path=str(p),repo_id=repo_id,repo_type='space',
      ignore_patterns=['*.sqlite*','*.joblib','*.csv','*.env','*token*','*secret*','*backup*','__pycache__/**'])
