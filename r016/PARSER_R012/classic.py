"""Two preregistered classical alternatives and the diagnostic truth-table statistic."""
from fractions import Fraction
from design import FIELDS, PATTERNS, SPEC, SOURCE, bits_of, must, point, worker_job
from delta_debug import reduce_case, projection

def minimal_denials(table):
    must(set(table)==set(PATTERNS),'complete 16 interventions')
    failing=[set(f for f,v in zip(FIELDS,pattern) if v) for pattern,label in table.items() if label=='DENY']
    return sorted([sorted(fs) for fs in failing if not any(other < fs for other in failing)])

def tree_fit(rows,features=tuple(range(4))):
    """Categorical split with minimum sample-weighted Gini loss, exact rational comparison."""
    labels=[label for _,label in rows]
    if len(set(labels))==1:
        return labels[0]
    choices=[]
    for feature in features:
        branches=[[item for item in rows if item[0][feature]==v] for v in (0,1)]
        if all(branches):
            loss=Fraction(0)
            for branch in branches:
                count=sum(label=='DENY' for _,label in branch)
                loss+=Fraction(2*count*(len(branch)-count),len(branch))
            choices.append((loss,feature,branches))
    if not choices:
        return 'ALLOW' if labels.count('ALLOW')>=labels.count('DENY') else 'DENY'
    _,best,branches=min(choices,key=lambda v:(v[0],v[1]))
    return dict(feature=FIELDS[best],branches=[tree_fit(b,tuple(f for f in features if f!=best)) for b in branches])

def tree_predict(model,q):
    while isinstance(model,dict):
        a,b=model['feature'].split('.')
        model=model['branches'][q[a][b]]
    return model

class PhysicalDD:
    def __init__(self,domain,cfg,switch):
        self.cfg=cfg
        self.stage=domain.ParserStages(worker_job(switch))
        self.artifact=self.stage.prepare()
        self.ledger=[]

    def read(self,q,kind):
        rec=self.stage.target(q,1,self.artifact)
        self.ledger.append(dict(q=q,kind=kind,argv=rec['argv'],label=rec['label'],parsed=rec['parsed'],error=rec['parser_error']))
        return rec

    def prepare(self):
        return self.artifact

    def target(self,template,version,artifact):
        must(version==1 and artifact==self.artifact,'ddmin parser context')
        source=self.cfg['e1']
        q=point(bits_of(template),source['data']['sample'],source['number']['spelling'])
        return self.read(q,'ddmin')

    def train(self):
        self.read(self.cfg['seed_negative'],'missing_argument_control')
        result=reduce_case(FIELDS,SOURCE,self)
        must(1+len(result['queries'])==len(self.ledger),'all classical diagnostic calls counted')
        return result

def freeze_classics(training,dd,held,cfg):
    focus=cfg['e1']['number']['spelling']
    admitted=[r for r in training if r['q']['input']['present'] and r['q']['number']['spelling']==focus]
    tree=tree_fit([(bits_of(r['q']),r['label']) for r in admitted])
    result={}
    for rid,_,q in held:
        raw_dd=projection(dd['minimal'],q)
        raw_tree=tree_predict(tree,q)
        valid=q['number']['spelling']==focus
        result[rid]=dict(ddmin=raw_dd if valid else None,ddmin_unscoped=raw_dd,
                         tree=raw_tree if valid else None,tree_unscoped=raw_tree)
    return dict(tree=tree,tree_training=len(admitted),physical_evidence=len(training),predictions=result)
