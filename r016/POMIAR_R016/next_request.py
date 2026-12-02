"""Paired downstream counterexample. The physical converter changes two spellings simultaneously."""
import shutil
from recovery import LONG,SHORT,METHOD,setup,save_switch,task
from study import FIXTURE_SHA
from plan_r015 import ROOT,sha,check,stamp
from measure_r015 import committed,invoke,evidence,cut
from design import q,workers
from evidence_r014 import argv
from LOCAL_CLASSES_R014 import endpoint_code

def run(old,new,base):
    data={}
    for label,src,method in [('R015',old,METHOD),('R016',new,METHOD),('ODCZYT',new,'DIRECT')]:
        code=base/(label+'-kod');shutil.copytree(src,code)
        parser=code/'PARSER_VALUE_R013.py'
        native=(ROOT/'KOD'/parser.name).read_bytes()
        check(parser.read_bytes()==native,'ten sam początkowy parser')
        search=b'token==self.control and';replace=b'token in (self.control,self.control+"0") and'
        check(native.count(search)==1,'zmiana wartości w prywatnym konwerterze')
        parser.write_bytes(native.replace(search,replace))
        work=base/(label+'-stan');work.mkdir()
        cfg,job=setup(work)
        rows=[];marks=[]
        for i,(scope,value) in enumerate([('long',LONG),('short',SHORT)]):
            for name,point in [('trening',q(LONG+3,i,sign=1)),('znany',q(value,i,zeros=3)),('inny',q(value,i,zeros=2))]:
                rows.append(task(name+scope,scope,point))
        rows.extend([task('sygnal','short',q(SHORT,1,zeros=3)),task('nowy','short',q(SHORT,1,zeros=4)),
                     task('sasiad','long',q(LONG,0,zeros=4))])
        answers=[]
        with workers(code,work,cfg['schema'],job) as (ready,_):
            check(ready['TARGET']['protocol_files_sha']==endpoint_code(code),'tożsamość zmienianej aplikacji')
            save_switch(work);invoke(code,work,method);init=cut(work)
            for i,row in enumerate(rows):
                if i==6:save_switch(work,'short')
                _,raw=invoke(code,work,method,row)
                answers.append(committed(work,method,row,raw));marks.append(cut(work))
            physical=evidence(work,method,cfg,FIXTURE_SHA)
        data[label]=dict(answers=answers,trace=physical,init=init,marks=marks,parser_sha256=sha(parser.read_bytes()),
                         protocol_sha256=ready['TARGET']['protocol_files_sha'])
    return data

def assess(data):
    check(set(data)=={'R015','R016','ODCZYT'},'trzy rzeczywiste strumienie')
    signatures={(d['parser_sha256'],d['protocol_sha256']) for d in data.values()}
    source=(ROOT/'KOD/PARSER_VALUE_R013.py').read_bytes()
    expected=source.replace(b'token==self.control and',b'token in (self.control,self.control+"0") and')
    check(len(signatures)==1 and next(iter(signatures))[0]==sha(expected),'jednakowy konwerter')
    control=data['ODCZYT'];reference=control['answers']
    check(len(reference)==9 and [r['id'] for r in reference][-3:]==['sygnal','nowy','sasiad'],'strumień dalszego żądania')
    defined=[-(LONG+3),LONG,LONG,-(LONG+3),SHORT,SHORT,SHORT+1,SHORT+1,LONG]
    for i,(row,value) in enumerate(zip(reference,defined)):
        check(row['value']=={'kind':'number','binary64':float(value).hex()} and row['paid'] and not row['effects'],'odczyt kontrolny')
    summary={}
    for label,d in data.items():
        wrong=[];initial=late=0;wire=d['trace']['wire']
        check(len(d['answers'])==len(d['marks'])==9,'komplet klientów')
        for i,(row,truth) in enumerate(zip(d['answers'],reference)):
            check((row['id'],row['q'],row['scope'])==(truth['id'],truth['q'],truth['scope']),'równe wejście')
            start=d['init'] if i==0 else d['marks'][i-1];end=d['marks'][i]
            events=[e for e in wire if start<e['seq']<=end]
            if row['value']!=truth['value']:wrong.append(row['id'])
            for f in row['effects']:
                if f['kind']=='INITIAL_Y1':
                    check(any(r['id']==f['id'] and r['value']==f['delivered'] for r in d['trace']['initial'][row['scope']]),'odbiorca podczas nauki')
                    initial+=f['delivered']!=truth['value']
                else:
                    check(any(e['path']=='/commit' and e['id']==f['id'] and e['value']==f['delivered'] for e in events),'trwała wysyłka')
                    late+=f['delivered']!=truth['value']
            if row['paid']:
                check(any(e['path']=='/origin' and e['id']==row['paid'] and e['q']==row['q'] and e['value']==row['value'] for e in events),'pokrycie odpowiedzi fizycznej')
            else:
                check(row['effects'] and row['effects'][-1]['delivered']==row['value'],'wysłana wartość z pamięci')
        x=d['answers'][7]
        check(not any(e['path']=='/origin' and e['argv']==argv(x['q']) and e['seq']<=d['marks'][6] for e in wire),
              'druga pisownia rzeczywiście nowa')
        if label!='ODCZYT':
            history=d['trace']['branches']
            check(len(history['long'])==1 and (len(history['short'])==1 if label=='R015' else
                  history['short'][-1]['stage']=='OFF_FINAL' and history['short'][-1]['e2']==d['answers'][6]['paid']),'naprawa na właściwej obserwacji')
        summary[label]=dict(correct=9-len(wrong),wrong=wrong,initial=initial,late=late,target=d['trace']['counts']['TARGET']['/origin'],
                            next_value=float.fromhex(x['value']['binary64']))
    check(summary['R015']['wrong']==['nowy'] and summary['R015']['late']==1 and summary['R016']['wrong']==[]
          and summary['R016']['late']==0 and summary['R015']['initial']==summary['R016']['initial']==2,'wynik następnego klienta')
    return summary
