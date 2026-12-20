"""Offline synthetic authorization policy; never signs/broadcasts real transactions.
AI-assisted research demonstrator, no production security guarantee.
"""
import hashlib, json, sqlite3, subprocess, tempfile, time, os
from pathlib import Path
DOMAIN='synthetic-pq-recovery-v2'
ALGS=('ML-DSA-65','SLH-DSA-SHA2-128f')
SIZES=(3309,17088)
OWNERS=('owner0','owner1','owner2','owner3')
GUARDIANS=('g0','g1','g2')
REVIEWER='reviewer'
COOLDOWN=600  # illustrative seconds, not a recommended production delay
FIELDS={'domain','account','op','epoch','nonce','expires','target','payload'}
OPS={'activate','mock_action','freeze','emergency_freeze','start_recovery','finish_recovery','cancel_recovery','rotate'}

def encode(r): return json.dumps(r,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')
def message(role,r): return b'OFFLINE-PQ-RECOVERY-V2\0'+role.encode('ascii')+b'\0'+encode(r)
def verify(pub,msg,sig,size):
    if type(sig) is not bytes or len(sig)!=size: return False
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); (p/'pub').write_bytes(pub); (p/'msg').write_bytes(msg); (p/'sig').write_bytes(sig)
        return subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(p/'pub'),'-rawin','-in',str(p/'msg'),'-sigfile',str(p/'sig')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0

def init(db,registry):
    # Trusted fixture only. Distinct public keys and an authenticated registry are assumed.
    if set(registry)!=set(OWNERS+GUARDIANS+(REVIEWER,)): raise ValueError('registry')
    if any(len({registry[k][j] for k in registry})!=len(registry) for j in (0,1)): raise ValueError('duplicate fixture public keys')
    with sqlite3.connect(db) as c:
        c.executescript('''CREATE TABLE keys(id TEXT PRIMARY KEY, ml BLOB NOT NULL, slh BLOB NOT NULL);
        CREATE TABLE state(id TEXT PRIMARY KEY,mode TEXT NOT NULL,epoch INTEGER NOT NULL,nonce INTEGER NOT NULL,active TEXT NOT NULL,target TEXT NOT NULL,ready INTEGER NOT NULL,last_time INTEGER NOT NULL);
        CREATE TABLE retired(id TEXT PRIMARY KEY);
        CREATE TABLE audit(nonce INTEGER PRIMARY KEY,epoch INTEGER NOT NULL,op TEXT NOT NULL,digest TEXT NOT NULL,mode TEXT NOT NULL);''')
        c.executemany('INSERT INTO keys VALUES(?,?,?)',[(k,*v) for k,v in registry.items()])
        c.execute("INSERT INTO state VALUES('demo','staged',0,0,'owner0','',0,0)")

def snapshot(db):
    with sqlite3.connect(db) as c:
        c.execute('BEGIN')
        return (tuple(c.execute('SELECT mode,epoch,nonce,active,target,ready,last_time FROM state').fetchone()),tuple(c.execute('SELECT * FROM audit ORDER BY nonce')),tuple(c.execute('SELECT id FROM retired ORDER BY id')))

def checkpoint(db):
    # Caller must independently protect and maintain this value; not an external anchoring service.
    return hashlib.sha256(encode(snapshot(db))).hexdigest()

def check_checkpoint(db,expected): return checkpoint(db)==expected

def submit(db,r,sigs,*,now=None,advice=None,fault=None):
    # now/advice/fault are isolated test hooks, not untrusted network inputs.
    if type(r) is not dict or set(r)!=FIELDS or type(sigs) is not dict: return 'schema'
    if any(type(r[k]) is not int or not 0<=r[k]<2**63-1 for k in ('epoch','nonce','expires')): return 'schema'
    if any(type(r[k]) is not str or len(r[k])>128 for k in ('domain','account','op','target','payload')): return 'schema'
    if r['domain']!=DOMAIN or r['account']!='demo': return 'domain'
    op=r['op']; target=r['target']
    if op not in OPS or r['payload']!=('synthetic-no-value' if op=='mock_action' else ''): return 'schema'
    if (op in {'rotate','start_recovery','finish_recovery'}) != bool(target): return 'schema'
    c=sqlite3.connect(db,timeout=20,isolation_level=None)
    try:
        c.execute('PRAGMA synchronous=FULL'); c.execute('BEGIN IMMEDIATE')
        def reject(reason): c.rollback(); return reason
        t=int(time.time()) if now is None else now
        if type(t) is not int or not 0<=t<2**63-1-COOLDOWN: return reject('clock')
        mode,epoch,nonce,active,pending,ready,last_time=c.execute("SELECT mode,epoch,nonce,active,target,ready,last_time FROM state WHERE id='demo'").fetchone()
        if t<last_time: return reject('clock')
        if not t<=r['expires']<=t+300: return reject('expiry')
        if r['epoch']!=epoch: return reject('epoch')
        if r['nonce']!=nonce+1: return reject('nonce')
        allowed={'staged':{'activate'},'active':{'mock_action','rotate','freeze','emergency_freeze'},'frozen':{'start_recovery'},'pending':{'finish_recovery','cancel_recovery'}}
        if op not in allowed[mode]: return reject('transition')
        if target and (target not in OWNERS or target==active or c.execute('SELECT 1 FROM retired WHERE id=?',(target,)).fetchone()): return reject('target')
        if op=='finish_recovery' and (target!=pending or t<ready): return reject('target' if target!=pending else 'cooldown')
        def pair(role,keyid):
            pub=c.execute('SELECT ml,slh FROM keys WHERE id=?',(keyid,)).fetchone(); ss=sigs.get(role)
            return bool(pub and type(ss) is tuple and len(ss)==2 and all(verify(p,message(role,r),s,z) for p,s,z in zip(pub,ss,SIZES)))
        if not pair('reviewer',REVIEWER): return reject('reviewer')
        if op in {'emergency_freeze','start_recovery','finish_recovery'}:
            if sum(pair('guardian:'+g,g) for g in GUARDIANS)<2: return reject('quorum')
        elif not pair('owner',active): return reject('owner')
        if target and not pair('possession',target): return reject('possession')
        if op=='activate': mode='active'
        elif op in {'freeze','emergency_freeze'}: mode='frozen'
        elif op=='start_recovery': mode,pending,ready='pending',target,t+COOLDOWN
        elif op=='cancel_recovery': mode,pending,ready='frozen','',0
        elif op in {'rotate','finish_recovery'}:
            c.execute('INSERT INTO retired VALUES(?)',(active,)); mode,active,pending,ready,epoch='active',target,'',0,epoch+1
        c.execute('UPDATE state SET mode=?,epoch=?,nonce=?,active=?,target=?,ready=?,last_time=? WHERE id=?',(mode,epoch,r['nonce'],active,pending,ready,t,'demo'))
        if fault=='exception': raise RuntimeError('injected exception before audit/commit')
        if fault=='exit': os._exit(73)  # subprocess-only crash test; deliberately no clean rollback
        c.execute('INSERT INTO audit VALUES(?,?,?,?,?)',(r['nonce'],epoch,op,hashlib.sha256(encode(r)).hexdigest(),mode))
        c.commit(); return 'accepted'
    except (sqlite3.Error,RuntimeError,subprocess.SubprocessError,OSError):
        c.rollback(); return 'internal'
    finally: c.close()
