"""Public, non-authenticated preview only. No real account system or data access."""
from pathlib import Path
import gradio as gr
ROOT=Path(__file__).resolve().parent
CSS=(ROOT/'personal_guard_corporate_blue.css').read_text(encoding='utf-8')
with gr.Blocks(css=CSS,title='Personal Computer Guard | Public Preview') as demo:
    gr.Markdown('# Personal Computer Guard\n**Security and Email Intelligence** | Public preview')
    gr.Markdown('This is a safe deployment preview. The tested Colab account UI is not production-hardened and is deliberately not exposed on this public Space.')
    with gr.Tab('Security'):
        gr.Markdown('15-label network classification benchmark is complete. Live laptop monitoring, firewall enforcement, and alert delivery are not connected.')
    with gr.Tab('Email'):
        gr.Markdown('Spam/ham and 10-category research models have been trained. Gmail, Outlook, and Hostinger authorization is not connected here.')
    with gr.Tab('Privacy and Deployment'):
        gr.Markdown('No personal account records or tokens are collected by this preview. Production requires managed identity, persistent per-user storage, secure OAuth and verified endpoint connections.')
if __name__=='__main__':
    demo.launch()
