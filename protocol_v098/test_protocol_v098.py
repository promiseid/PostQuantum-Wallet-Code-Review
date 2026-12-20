"""Reproducible, no-value tests using fresh ephemeral PQ signature keys."""
import csv, json, multiprocessing as mp, platform, shutil, statistics
from protocol_v098 import *
T=1800000000
OUT=Path(__file__).resolve().parent

def run():
    rows=[]
    with tempfile.TemporaryDirectory() as d:
        p=Path(d); registry={}; private={}
        for identity in OWNERS+GUARDIANS+(REVIEWER,):
            keys=[]; pubs=[]
            for i,alg in enumerate(ALGS):
                k=p/f'{identity}-{i}.pem'; subprocess.run(['openssl','genpkey','-algorithm',alg,'-out',str(k)],check=True,capture_output=True)
                keys.append(k); pubs.append(subprocess.check_output(['openssl','pkey','-in',str(k),'-pubout']))
            private[identity]=keys; registry[identity]=pubs
        cache={}
        def sign(identity,role,r):
            key=(identity,role,encode(r))
            if key not in cache:
                with tempfile.TemporaryDirectory(dir=p) as temp:
                    f=Path(temp)/'msg'; f.write_bytes(message(role,r))
                    cache[key]=tuple(subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',str(k),'-in',str(f)]) for k in private[identity])
            return cache[key]
        def req(op,epoch,n,at=T,target=''):
            return dict(domain=DOMAIN,account='demo',op=op,epoch=epoch,nonce=n,expires=at+120,target=target,payload='synthetic-no-value' if op=='mock_action' else '')
        def bundle(r,owner='owner0',guardians=(),possession=True):
            s={'reviewer':sign(REVIEWER,'reviewer',r)}
            if owner: s['owner']=sign(owner,'owner',r)
            for g in guardians: s['guardian:'+g]=sign(g,'guardian:'+g,r)
            if r['target'] and possession: s['possession']=sign(r['target'],'possession',r)
            return s
        db=p/'db.sqlite'; init(db,registry)
        def log(name,expected,actual,invariant,ms=''):
            rows.append(dict(test=name,expected=expected,actual=actual,invariant=bool(invariant),passed=expected==actual and bool(invariant),ms=ms))
        def check(name,r,s,expected,at=T,post=None,**kw):
            before=snapshot(db); start=time.perf_counter(); actual=submit(db,r,s,now=at,**kw); ms=round((time.perf_counter()-start)*1000,3); after=snapshot(db)
            if expected=='accepted':
                ok=(after[0][2]==before[0][2]+1 and len(after[1])==len(before[1])+1 and after[1][-1][3]==hashlib.sha256(encode(r)).hexdigest() and (post is None or after[0]==post))
            else: ok=after==before
            log(name,expected,actual,ok,ms)
        r=req('activate',0,1); s=bundle(r)
        check('advice alone cannot activate',r,{},'reviewer',advice=True)
        check('activate',r,s,'accepted',post=('active',0,1,'owner0','',0,T))
        old_db=p/'old.sqlite'; shutil.copy2(db,old_db)
        r=req('emergency_freeze',0,2); s=bundle(r,owner=None,guardians=('g0','g1'))
        check('owner alone cannot emergency freeze',r,bundle(r),'quorum')
        check('one guardian insufficient',r,bundle(r,owner=None,guardians=('g0',)),'quorum')
        check('same guardian cannot count twice',r,s|{'guardian:g1':s['guardian:g0']},'quorum')
        check('guardian ML signature missing',r,s|{'guardian:g1':(b'',s['guardian:g1'][1])},'quorum')
        check('quorum without reviewer denied',r,{k:v for k,v in s.items() if k!='reviewer'},'reviewer')
        check('emergency freeze without owner key',r,s,'accepted',post=('frozen',0,2,'owner0','',0,T))
        check('stale emergency freeze replay',r,s,'nonce')
        r=req('mock_action',0,3); check('frozen action denied',r,bundle(r),'transition')
        r=req('start_recovery',0,3,target='owner1'); s=bundle(r,owner=None,guardians=('g0','g2'))
        check('start requires target possession',r,{k:v for k,v in s.items() if k!='possession'},'possession')
        check('start with quorum',r,s,'accepted',post=('pending',0,3,'owner0','owner1',T+COOLDOWN,T))
        r=req('mock_action',0,4); check('pending action denied',r,bundle(r),'transition')
        r=req('finish_recovery',0,4,target='owner1'); s=bundle(r,owner=None,guardians=('g0','g1'))
        check('cooldown enforced',r,s,'cooldown')
        r=req('cancel_recovery',0,4); s=bundle(r)
        check('cancel requires owner',r,{'reviewer':s['reviewer']},'owner')
        check('cancel returns frozen',r,s,'accepted',post=('frozen',0,4,'owner0','',0,T))
        r=req('finish_recovery',0,5,T+COOLDOWN,'owner1'); check('cancelled recovery cannot finish',r,bundle(r,owner=None,guardians=('g1','g2')),'transition',at=T+COOLDOWN)
        r=req('start_recovery',0,5,T+1,'owner2'); s=bundle(r,owner=None,guardians=('g1','g2'))
        check('new target after cancellation',r,s,'accepted',at=T+1,post=('pending',0,5,'owner0','owner2',T+1+COOLDOWN,T+1))
        # Independent child process dies after state update and before audit/commit.
        t=T+1+COOLDOWN; r=req('finish_recovery',0,6,t,'owner2'); s=bundle(r,owner=None,guardians=('g0','g2'))
        other=req('finish_recovery',0,6,t,'owner1'); check('pending target binding',other,bundle(other,owner=None,guardians=('g0','g2')),'target',at=t)
        check('previous cooldown insufficient',r,s,'cooldown',at=t-1)
        check('finish requires fresh quorum',r,bundle(r,owner=None,guardians=('g0',)),'quorum',at=t)
        check('finish requires target proof',r,{k:v for k,v in s.items() if k!='possession'},'possession',at=t)
        check('exception rolls back all writes',r,s,'internal',at=t,fault='exception')
        before=snapshot(db); proc=mp.get_context('spawn').Process(target=submit,args=(db,r,s),kwargs={'now':t,'fault':'exit'}); proc.start(); proc.join(30)
        if proc.is_alive(): proc.terminate(); proc.join(); crashed='timeout'
        else: crashed=str(proc.exitcode)
        log('unclean subprocess exit before commit','73',crashed,snapshot(db)==before)
        check('finish accepted after subprocess exit',r,s,'accepted',at=t,post=('active',1,6,'owner2','',0,t))
        check('recovery cannot replay',r,s,'epoch',at=t)
        r=req('mock_action',1,7,t); check('retired owner denied',r,bundle(r),'owner',at=t)
        check('clock rollback denied',r,bundle(r,'owner2'),'clock',at=t-1)
        check('new owner authorizes',r,bundle(r,'owner2'),'accepted',at=t,post=('active',1,7,'owner2','',0,t))
        r=req('rotate',1,8,t,'owner0'); check('retired owner cannot re-enroll',r,bundle(r,'owner2'),'target',at=t)
        r=req('rotate',1,8,t,'owner3'); check('rotate to fresh enrolled target',r,bundle(r,'owner2'),'accepted',at=t,post=('active',2,8,'owner3','',0,t))
        expected=checkpoint(db); log('external checkpoint detects stale snapshot','rejected','matched' if check_checkpoint(old_db,expected) else 'rejected',check_checkpoint(db,expected))
        end=snapshot(db); assert end[0]==('active',2,8,'owner3','',0,t) and [a[0] for a in end[1]]==list(range(1,9)) and end[2]==(('owner0',),('owner2',))
        summary={'tests':len(rows),'passed':sum(x['passed'] for x in rows),'final_mode':end[0][0],'final_epoch':end[0][1],'final_nonce':end[0][2],'audit_rows':len(end[1]),'retired_owners':len(end[2]),'guardian_quorum':'2 of 3 distinct pre-enrolled identities, both PQ signatures per identity','cooldown_demo_seconds':COOLDOWN,'crash_exit_code':crashed,'raw_dual_signature_bytes_per_role':sum(SIZES),'raw_emergency_freeze_signature_bytes_min':3*sum(SIZES),'raw_recovery_stage_signature_bytes_min':4*sum(SIZES),'openssl':subprocess.check_output(['openssl','version'],text=True).strip(),'python':platform.python_version(),'sqlite':sqlite3.sqlite_version}
    with (OUT/'recovery_results.csv').open('w',newline='') as f: w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
    (OUT/'recovery_summary.json').write_text(json.dumps(summary,indent=2)+'\n'); print(json.dumps(summary,indent=2)); assert all(x['passed'] for x in rows)
if __name__=='__main__': run()
