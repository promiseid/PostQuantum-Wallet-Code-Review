"""Actual ephemeral PQ signatures; all database and key files are temporary."""
import concurrent.futures as cf, csv, json, platform, sqlite3, subprocess, tempfile, time, statistics, threading
from pathlib import Path
from protocol import *
OUT=Path(__file__).resolve().parent
T=1800000000
rows=[]

def run():
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); registry={}; priv={}
        for identity in ('owner0','owner1','owner2','recovery','reviewer'):
            keys=[]; pubs=[]
            for j,alg in enumerate(ALGS):
                k=p/f'{identity}-{j}.pem'; subprocess.run(['openssl','genpkey','-algorithm',alg,'-out',str(k)],check=True,capture_output=True)
                keys.append(k); pubs.append(subprocess.check_output(['openssl','pkey','-in',str(k),'-pubout']))
            priv[identity]=keys; registry[identity]=pubs
        def sign(identity,role,r):
            with tempfile.TemporaryDirectory(dir=p) as tmp:
                f=Path(tmp)/'msg'; f.write_bytes(message(role,r))
                return tuple(subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',str(k),'-in',str(f)]) for k in priv[identity])
        def req(op,epoch,nonce,target='',**kw):
            return dict(domain=DOMAIN,account='demo',op=op,epoch=epoch,nonce=nonce,expires=T+120,target=target,payload='synthetic-no-value' if op=='mock_action' else '')|kw
        def bundle(r,auth='owner0'):
            s={'reviewer':sign('reviewer','reviewer',r),'authority':sign(auth,'authority',r)}
            if r['target']: s['possession']=sign(r['target'],'possession',r)
            return s
        db=p/'db.sqlite'; init(db,registry)
        def check(name,r,s,expected,**kw):
            before=snapshot(db); start=time.perf_counter(); actual=submit(db,r,s,now=T,**kw); ms=(time.perf_counter()-start)*1000; after=snapshot(db)
            invariant=(after==before) if expected!='accepted' else (after[0][2]==before[0][2]+1 and len(after[1])==len(before[1])+1 and after[1][-1][3]==hashlib.sha256(encode(r)).hexdigest())
            rows.append(dict(test=name,expected=expected,actual=actual,invariant=invariant,passed=actual==expected and invariant,ms=round(ms,3)))
        r=req('mock_action',0,1); check('staged action denied',r,bundle(r),'transition')
        r=req('activate',0,1); s=bundle(r)
        check('AI approve without signatures',r,{},'reviewer',advice=True)
        check('missing authority',r,{'reviewer':s['reviewer']},'authority')
        check('missing reviewer',r,{'authority':s['authority']},'reviewer')
        check('ML missing',r,s|{'authority':(b'',s['authority'][1])},'authority')
        check('SLH missing',r,s|{'authority':(s['authority'][0],b'')},'authority')
        check('ML corrupted',r,s|{'authority':(bytes([s['authority'][0][0]^1])+s['authority'][0][1:],s['authority'][1])},'authority')
        check('SLH corrupted',r,s|{'authority':(s['authority'][0],bytes([s['authority'][1][0]^1])+s['authority'][1][1:])},'authority')
        check('wrong domain',r|{'domain':'other'},s,'domain')
        check('wrong account',r|{'account':'other'},s,'domain')
        check('extra field',r|{'unknown':1},s,'schema')
        check('boolean nonce',r|{'nonce':True},s,'schema')
        check('expired',r|{'expires':T-1},s,'expiry')
        check('far future',r|{'expires':T+301},s,'expiry')
        check('signed expiry tamper',r|{'expires':T+121},s,'reviewer')
        check('role substitution',r,s|{'reviewer':s['authority']},'reviewer')
        check('fault after state update',r,s,'internal',fault=True)
        check('activation after rollback',r,s,'accepted',advice=False)
        check('activation replay after reopen',r,s,'nonce')
        r=req('mock_action',0,2); s=bundle(r)
        # Same nonce, two distinct valid envelopes; eight clients start together.
        r2=r|{'expires':T+121}; s2=bundle(r2)
        barrier=threading.Barrier(8); before=snapshot(db)
        def worker(i):
            barrier.wait(); a,b=(r,s) if i%2==0 else (r2,s2); return submit(db,a,b,now=T,advice=bool(i%2))
        with cf.ThreadPoolExecutor(8) as pool: outcomes=list(pool.map(worker,range(8)))
        after=snapshot(db); ok=outcomes.count('accepted')==1 and outcomes.count('nonce')==7 and after[0][2]==2 and len(after[1])==len(before[1])+1 and after[1][-1][3] in {hashlib.sha256(encode(a)).hexdigest() for a in (r,r2)}
        rows.append(dict(test='8 concurrent conflicting or duplicate envelopes',expected='1 accepted; 7 nonce',actual=f"{outcomes.count('accepted')} accepted; {outcomes.count('nonce')} nonce",invariant=ok,passed=ok,ms=''))
        r=req('rotate',0,3,'owner1'); s=bundle(r)
        check('rotate no possession',r,{k:v for k,v in s.items() if k!='possession'},'possession')
        check('rotate wrong possession',r,s|{'possession':sign('owner2','possession',r)},'possession')
        check('rotate target substitution',r|{'target':'owner2'},s,'reviewer')
        check('rotate',r,s,'accepted')
        check('old epoch replay',r,s,'epoch')
        r=req('mock_action',1,4); check('old owner at fresh epoch',r,bundle(r),'authority'); check('new owner',r,bundle(r,'owner1'),'accepted')
        r=req('recover',1,5,'owner2'); check('recover active forbidden',r,bundle(r,'recovery'),'transition')
        r=req('freeze',1,5); check('freeze',r,bundle(r,'owner1'),'accepted')
        r=req('mock_action',1,6); check('frozen action',r,bundle(r,'owner1'),'transition')
        r=req('recover',1,6,'owner2'); s=bundle(r,'recovery')
        check('recovery without reviewer',r,{k:v for k,v in s.items() if k!='reviewer'},'reviewer')
        check('recovery using current owner',r,bundle(r,'owner1'),'authority')
        check('recovery without possession',r,{k:v for k,v in s.items() if k!='possession'},'possession')
        check('recovery fault rollback',r,s,'internal',fault=True)
        check('recovery',r,s,'accepted')
        check('recovery replay',r,s,'epoch')
        r=req('mock_action',2,7); check('retired owner after recovery',r,bundle(r,'owner1'),'authority'); check('recovered owner',r,bundle(r,'owner2'),'accepted')
        # 12 additional sequential accepted authorizations, timing descriptive only.
        for n in range(8,20):
            r=req('mock_action',2,n); check(f'timing mock {n}',r,bundle(r,'owner2'),'accepted')
        state,audit=snapshot(db); assert state==('active',2,19,'owner2') and [a[0] for a in audit]==list(range(1,20))
        summary={'checks':len(rows),'passed':sum(x['passed'] for x in rows),'final_mode':state[0],'final_epoch':state[1],'final_nonce':state[2],'audit_rows':len(audit),'concurrent_requests':8,'concurrent_accepted':outcomes.count('accepted'),'timing_mock_ms_median':statistics.median(x['ms'] for x in rows if x['test'].startswith('timing mock')),'timing_mock_ms_min':min(x['ms'] for x in rows if x['test'].startswith('timing mock')),'timing_mock_ms_max':max(x['ms'] for x in rows if x['test'].startswith('timing mock')),'signature_bytes_pair':sum(SIZES),'signature_bytes_ordinary':2*sum(SIZES),'signature_bytes_rotate_recover':3*sum(SIZES),'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),'python':platform.python_version(),'sqlite':sqlite3.sqlite_version}
    with (OUT/'protocol_results.csv').open('w',newline='') as f: w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
    (OUT/'protocol_summary.json').write_text(json.dumps(summary,indent=2)+'\n'); print(json.dumps(summary,indent=2)); assert all(x['passed'] for x in rows)
if __name__=='__main__': run()
