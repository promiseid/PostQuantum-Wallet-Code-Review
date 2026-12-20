"""Offline synthetic authorization demonstrator; no wallet or transaction broadcasting."""
import hashlib, json, sqlite3, subprocess, tempfile, time
from pathlib import Path
DOMAIN='synthetic-pq-migration-v1'
ALGS=('ML-DSA-65','SLH-DSA-SHA2-128f')
SIZES=(3309,17088)
FIELDS={'domain','account','op','epoch','nonce','expires','target','payload'}

def encode(r):
    return json.dumps(r,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')

def verify(pub,msg,sig,size):
    if not isinstance(sig,bytes) or len(sig)!=size: return False
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); (p/'pub').write_bytes(pub); (p/'msg').write_bytes(msg); (p/'sig').write_bytes(sig)
        return subprocess.run(['openssl','pkeyutl','-verify','-pubin','-inkey',str(p/'pub'),'-rawin','-in',str(p/'msg'),'-sigfile',str(p/'sig')],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0

def message(role,r): return b'OFFLINE-DEMO\x00'+role.encode('ascii')+b'\x00'+encode(r)

def init(db,registry):
    # Trusted out-of-band fixture enrollment, never callable through submit().
    with sqlite3.connect(db) as c:
        c.executescript('''CREATE TABLE keys(id TEXT PRIMARY KEY, ml BLOB NOT NULL, slh BLOB NOT NULL);
        CREATE TABLE state(account TEXT PRIMARY KEY, mode TEXT NOT NULL, epoch INTEGER NOT NULL, nonce INTEGER NOT NULL, active TEXT NOT NULL);
        CREATE TABLE audit(nonce INTEGER PRIMARY KEY, epoch INTEGER NOT NULL, op TEXT NOT NULL, digest TEXT NOT NULL, mode TEXT NOT NULL);
        ''')
        c.executemany('INSERT INTO keys VALUES(?,?,?)',[(k,*v) for k,v in registry.items()]); c.execute("INSERT INTO state VALUES('demo','staged',0,0,'owner0')")

def snapshot(db):
    with sqlite3.connect(db) as c: return tuple(c.execute('SELECT mode,epoch,nonce,active FROM state').fetchone()),tuple(c.execute('SELECT * FROM audit ORDER BY nonce'))

def submit(db,r,sigs,*,now=None,advice=None,fault=False):
    # advice is deliberately non-authoritative. fault/now are test harness hooks only.
    if not isinstance(r,dict) or set(r)!=FIELDS or not isinstance(sigs,dict): return 'schema'
    if any(type(r[k]) is not int or not 0<=r[k]<2**63-1 for k in ('epoch','nonce','expires')): return 'schema'
    if any(type(r[k]) is not str or len(r[k])>128 for k in ('domain','account','op','target','payload')): return 'schema'
    if r['domain']!=DOMAIN or r['account']!='demo': return 'domain'
    if r['op'] not in ('activate','mock_action','rotate','freeze','recover'): return 'schema'
    if r['payload']!=('synthetic-no-value' if r['op']=='mock_action' else ''): return 'schema'
    if (r['op'] in ('rotate','recover')) != bool(r['target']): return 'schema'
    c=sqlite3.connect(db,timeout=20,isolation_level=None)
    try:
        c.execute('PRAGMA synchronous=FULL'); c.execute('BEGIN IMMEDIATE')
        def reject(reason): c.rollback(); return reason
        t=int(time.time()) if now is None else now
        if not t<=r['expires']<=t+300: return reject('expiry')
        mode,epoch,nonce,active=c.execute("SELECT mode,epoch,nonce,active FROM state WHERE account='demo'").fetchone()
        if r['epoch']!=epoch: return reject('epoch')
        if r['nonce']!=nonce+1: return reject('nonce')
        op=r['op']; target=r['target']
        if op not in {'staged':{'activate'},'active':{'mock_action','rotate','freeze'},'frozen':{'recover'}}[mode]: return reject('transition')
        if target and (target not in {'owner0','owner1','owner2'} or target==active): return reject('target')
        def pair(role,keyid):
            pub=c.execute('SELECT ml,slh FROM keys WHERE id=?',(keyid,)).fetchone(); ss=sigs.get(role)
            return bool(pub and isinstance(ss,tuple) and len(ss)==2 and all(verify(p,message(role,r),s,z) for p,s,z in zip(pub,ss,SIZES)))
        if not pair('reviewer','reviewer'): return reject('reviewer')
        if not pair('authority','recovery' if op=='recover' else active): return reject('authority')
        if target and not pair('possession',target): return reject('possession')
        if op=='activate': mode='active'
        if op=='freeze': mode='frozen'
        if target: active=target; epoch+=1; mode='active'
        c.execute('UPDATE state SET mode=?,epoch=?,nonce=?,active=? WHERE account=?',(mode,epoch,r['nonce'],active,'demo'))
        if fault: raise RuntimeError('injected pre-commit failure')
        c.execute('INSERT INTO audit VALUES(?,?,?,?,?)',(r['nonce'],epoch,op,hashlib.sha256(encode(r)).hexdigest(),mode))
        c.commit(); return 'accepted'
    except (sqlite3.Error,RuntimeError,subprocess.SubprocessError,OSError):
        c.rollback(); return 'internal'
    finally: c.close()
