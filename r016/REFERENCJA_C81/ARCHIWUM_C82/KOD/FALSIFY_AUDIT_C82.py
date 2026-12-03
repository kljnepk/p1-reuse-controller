"""Corrupt only isolated evidence copies and require independent rejection."""
import copy,hashlib,hmac,json,shutil,sqlite3,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from AUDIT_C82 import load,digest,canonical,file_sha,moments,independent_family,episode

def main(root):
    root=Path(root).resolve();out=root/'MUTATIONS';out.mkdir(exist_ok=False)
    fixture=load(root/'KOD/FIXTURE_C82.json');plan=load(root/'KOD/PLAN_C82.json')
    block=next(b for b in plan['blocks'] if b['id']=='N32768_R0');source=root/'WORK'/block['id']
    summaries={r:moments(source/'INPUTS'/(r+'.csv')) for r in ['A','B']};family=independent_family(fixture)
    code_sha=file_sha(root/'KOD/EXPERIMENT_C82.py');results=[]
    original={str(p.relative_to(source)):file_sha(p) for p in source.rglob('*') if p.is_file()}
    def execute(name,method,mutate):
        p=out/name;shutil.copytree(source/method,p);mutate(p)
        try:episode(p,method,block,fixture,summaries,family,code_sha)
        except (AssertionError,KeyError,StopIteration) as err:
            results.append({'name':name,'method':method,'rejected':True,'reason':str(err)})
        else:raise AssertionError('MUTATION_SURVIVED_'+name)
    def semantic_forgery(p,field):
        with sqlite3.connect(p/'CLIENT.sqlite') as c:
            ident,body=c.execute('SELECT id,response FROM observations LIMIT 1').fetchone();receipt=json.loads(body)
            if field=='label':receipt['semantic']['label']='DENY' if receipt['semantic']['label']=='ALLOW' else 'ALLOW'
            else:receipt['semantic']['prepared'][next(iter(receipt['semantic']['prepared']))]+=1
            receipt['semantic_sha256']=digest(receipt['semantic'])
            key=load(p/'TARGET/CONFIG.json')['key'];unsigned={k:v for k,v in receipt.items() if k!='signature'}
            receipt['signature']=hmac.new(key.encode(),canonical(unsigned).encode(),hashlib.sha256).hexdigest();encoded=canonical(receipt)
            c.execute('UPDATE observations SET response=? WHERE id=?',(encoded,ident))
            semantics=[json.loads(r[0])['semantic'] for r in c.execute('SELECT response FROM observations')]
        with sqlite3.connect(p/'TARGET/SERVICE.sqlite') as c:
            c.execute('UPDATE origins SET receipt=? WHERE id=?',(encoded,ident))
            seq=c.execute("SELECT seq FROM wire WHERE path='/target' ORDER BY seq LIMIT 1").fetchone()[0]
            c.execute('UPDATE wire SET reply=?,response_bytes=? WHERE seq=?',(encoded,len(encoded.encode()),seq))
        report=load(p/'RUN.json');report['semantic_sha256']=digest(semantics);(p/'RUN.json').write_text(json.dumps(report))
    execute('REHASHED_AND_RESIGNED_WRONG_LABEL','FULL',lambda p:semantic_forgery(p,'label'))
    execute('REHASHED_AND_RESIGNED_WRONG_PREPARED','CP2',lambda p:semantic_forgery(p,'prepared'))
    def sql(p,role,text):
        with sqlite3.connect(p/role/'SERVICE.sqlite') as c:c.execute(text)
    execute('UNCOUNTED_STATUS_HTTP','CP2',lambda p:sql(p,'A',"DELETE FROM wire WHERE seq=(SELECT seq FROM wire WHERE path='/status' LIMIT 1)"))
    execute('HIDDEN_SOURCE_SCAN','FULL',lambda p:sql(p,'B','DELETE FROM aggregate_runs WHERE seq=(SELECT MAX(seq) FROM aggregate_runs)'))
    execute('CACHE_WRONG_CONTEXT_KEY','MEMO',lambda p:sql(p,'A',"UPDATE cache SET key='wrong-context'"))
    def model(p):
        with sqlite3.connect(p/'CLIENT.sqlite') as c:
            hs=json.loads(c.execute('SELECT models FROM synthesis').fetchone()[0]);hs[0]['threshold']+=1
            c.execute('UPDATE synthesis SET models=?',(canonical(hs),))
        report=load(p/'RUN.json');report['models_sha256']=digest(hs);(p/'RUN.json').write_text(json.dumps(report))
    execute('REHASHED_DIFFERENT_DIAGNOSIS','FULL',model)
    check={str(p.relative_to(source)):file_sha(p) for p in source.rglob('*') if p.is_file()}
    assert check==original
    result={'status':'PASS_C82_AUDITOR_FALSIFICATIONS','count':len(results),'source_evidence_unchanged':True,'results':results}
    (out/'FALSIFICATIONS_C82.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(canonical(result))

if __name__=='__main__':main(sys.argv[1])
