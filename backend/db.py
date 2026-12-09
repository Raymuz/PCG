import os, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from flask import g

def path():
    return Path(os.getenv('PCG_DB_PATH','/tmp/pcg_app.sqlite3'))

def connect():
    p=path();p.parent.mkdir(parents=True,exist_ok=True)
    c=sqlite3.connect(p,timeout=20);c.row_factory=sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON');c.execute('PRAGMA journal_mode=WAL')
    return c

@contextmanager
def transaction():
    c=connect()
    try:
        yield c;c.commit()
    except Exception:
        c.rollback();raise
    finally:c.close()

def initialize():
    with transaction() as c:
        c.executescript('''
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT NOT NULL UNIQUE,
          display_name TEXT NOT NULL,password_hash TEXT NOT NULL,created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,
          name TEXT NOT NULL,os TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Registered, not connected',
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS mailboxes(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,
          address TEXT NOT NULL,provider TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'Not authorized',
          UNIQUE(user_id,address),FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL,
          action TEXT NOT NULL,created REAL NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS login_attempts(identifier TEXT PRIMARY KEY,failures INTEGER NOT NULL,
          locked_until REAL NOT NULL);
        ''')

def audit(c,uid,action):
    c.execute('INSERT INTO audit(user_id,action,created) VALUES(?,?,?)',(uid,action,time.time()))
