"""Reconstruct votes and the temporal order of class replacement on real file reads."""
import argparse
from collections import Counter
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
HERE=Path(__file__).resolve().parent;ROOT=HERE.parent
sys.path[:0]=[str(ROOT/'RDZEN_R009'),str(ROOT/'RDZEN_R005')]
import regresja
from audyt import label

def require(v,msg):
    if not v:raise ValueError('R014 '+msg)

def run(work):
    result=regresja.replacement(work)
    with closing(sqlite3.connect(work/'MACHINE.sqlite')) as c:
        families={i:json.loads(raw) for i,raw in c.execute("SELECT revision,models FROM family WHERE domain='JOINT'")}
        old,new,rev,rid,paid,cut=c.execute('SELECT before_h,after_h,old_revision,request_id,paid_id,event_seq FROM v_clarifications').fetchone()
        old,new=json.loads(old),json.loads(new)
        point,truth=c.execute('SELECT coord,label FROM paid WHERE id=?',(paid,)).fetchone();point=json.loads(point)
        votes=dict(Counter(label(h,point) for h in old))
        require(old==families[rev] and set(votes)=={'ALLOW','DENY'} and
                [h for h in old if label(h,point)==truth]==new==families[rev+1],'głosy i fizyczne zawężenie')
        raw=json.loads(c.execute('SELECT body FROM c76_results WHERE request_id=?',(rid,)).fetchone()[0])
        require(raw['status']=='PHYSICAL_RESULT' and not raw['effects'],'spór skierowany do celu')
        revoke=publish=None;activate=[]
        for seq,op,data in c.execute("SELECT seq,op,payload FROM events WHERE domain='JOINT' ORDER BY seq"):
            d=json.loads(data)
            if op=='V_FAMILY_REVOKED' and d['old_revision']==rev:
                require(len(d['revoked'])==2,'wcześniejsi potomkowie');revoke=seq
            if op=='FAMILY_PUBLISHED' and d['rev']==rev+1:publish=seq
            if op=='CERTIFIED' and d['revision']==rev+1:activate.append(seq)
        require(revoke==cut and len(activate)==2 and revoke<publish<min(activate),'kolejność wymiany')
    return dict(verified_file_outputs=result['verified'],prior_models=len(old),votes=votes,physical_label=truth,
                effects_at_disagreement=len(raw['effects']),after_models=len(new),old_children_revoked=2,
                new_children=len(activate),order=['revoked','published','certified'],clarification_sigkill=result['clarification_kill'])

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--wynik',type=Path,required=True);a=p.parse_args()
    with tempfile.TemporaryDirectory(prefix='p1-r014-spor-') as td:
        data=run(Path(td)/'pliki')
    a.wynik.write_text(json.dumps(data,ensure_ascii=False,sort_keys=True,indent=2)+'\n');print('R014_SPOR_I_WYMIANA=OK',flush=True)
