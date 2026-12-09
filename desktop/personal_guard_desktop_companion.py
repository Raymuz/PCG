# Minimal floating desktop launcher
import sys,webbrowser
from urllib.parse import urlparse

def main():
    if len(sys.argv)!=2:raise SystemExit('Usage: python personal_guard_desktop_companion.py https://YOUR-DASHBOARD')
    url=sys.argv[1];p=urlparse(url)
    if p.scheme!='https' or not p.hostname or p.username or p.password:raise SystemExit('Trusted HTTPS URL required')
    import tkinter as tk
    root=tk.Tk();root.title('Personal Guard');root.geometry('165x110+60+100');root.attributes('-topmost',True);root.configure(bg='#073765')
    tk.Label(root,text='PERSONAL GUARD',bg='#073765',fg='white',font=('Arial',11,'bold')).pack(pady=14)
    tk.Button(root,text='Open Dashboard',command=lambda:webbrowser.open(url,new=2),bg='#1895d4',fg='white').pack()
    root.mainloop()
if __name__=='__main__':main()
