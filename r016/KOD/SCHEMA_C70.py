"""Public coordinate/encoding contract; no decision policy or field aliases."""
import bisect,itertools,math,json
from KERNEL_C6D import require,dg
from RELATIONS_C6Z import value,fields,g1_ok,predict

def clone(x):return json.loads(json.dumps(x))
def set_value(q,path,v):
 p=q;names=path.split('.')
 for n in names[:-1]:p=p.setdefault(n,{})
 p[names[-1]]=v
class Schema:
 def __init__(self,spec):
  self.spec=spec;self.entries=spec['fields'];self.names=[e['path'] for e in self.entries];self.by_name={e['path']:e for e in self.entries};self.g1=spec['g1'];self.digest=dg(spec)
  require(len(self.names)==len(set(self.names)) and all(n and all(x.isidentifier() for x in n.split('.')) for n in self.names),'70_SCHEMA_NAMES')
  require(not any(a!=b and b.startswith(a+'.') for a in self.names for b in self.names),'70_SCHEMA_LEAF_CONFLICT')
  require(all(e['role'] in ('A','B') and type(e['multiplier']) is int and e['multiplier']!=0 and type(e['offset']) is int and len(e['values'])==len(set(e['values'])) and e['values'] and all(type(v) is int for v in e['values']) for e in self.entries),'70_FIELD_SPEC')
  self.region_mode = spec.get('certificate_region', 'single_box')
  require(self.region_mode in ('single_box', 'unanimous_cells_v1'), 'R004_UNKNOWN_REGION')
  self.validation_scope_fields = []
  for entry in self.entries:
   restricted = entry.get('certificate_requires_validated_value', False)
   require(type(restricted) is bool, 'P1_VALIDATION_SCOPE_FLAG_TYPE')
   if restricted:
    require(entry.get('representative_fixed') is True, 'P1_VALIDATION_SCOPE_REQUIRES_FIXED_REFERENCE')
    self.validation_scope_fields.append(entry['path'])
  require(set(t['field'] for t in self.g1['terms'])<=set(self.names) and all(type(t['coefficient']) is int for t in self.g1['terms']) and type(self.g1['value']) is int,'70_PUBLIC_G1')
 def valid(self,q):
  if not isinstance(q,dict):return False
  try:return self.shape(q)==set(self.names) and set(fields(q))==set(self.names) and all(value(q,e['path']) in e['values'] for e in self.entries)
  except (KeyError,TypeError,ValueError):return False
 def shape(self,q,prefix=''):
  result=set()
  if not q:raise ValueError('R004_EMPTY_OBJECT')
  for k,v in q.items():
   if not isinstance(k,str) or not k.isidentifier():raise ValueError('R004_INVALID_PUBLIC_KEY')
   path=prefix+'.'+k if prefix else k
   if isinstance(v,dict):result|=self.shape(v,path)
   else:result.add(path)
  return result
 def prepared(self,q,roles=('A','B')):
  require(self.valid(q),'70_INPUT_SCHEMA')
  return {e['path']:value(q,e['path'])*e['multiplier']+e['offset'] for e in self.entries if e['role'] in roles}
 def coherent(self,q,prepared,roles=('A','B')):return self.valid(q) and prepared==self.prepared(q,roles)
 def delta(self,a,b):
  require(self.valid(a) and self.valid(b),'70_DELTA_SCHEMA')
  return sorted(p for p in self.names if value(a,p)!=value(b,p))
 def patch(self,q,updates):
  require(set(updates)<=set(self.names),'70_PATCH_UNKNOWN')
  result=clone(q)
  for p,v in updates.items():set_value(result,p,v)
  require(self.valid(result),'70_PATCH_SCHEMA');return result
 def points(self,reference=None,representatives=False):
  ranges=[([value(reference,e['path'])] if representatives and e.get('representative_fixed') else e['values']) for e in self.entries]
  require(math.prod(map(len,ranges))<=self.spec['point_budget'],'70_POINT_BUDGET')
  for vs in itertools.product(*ranges):
   q={}
   for p,v in zip(self.names,vs):set_value(q,p,v)
   if g1_ok(q,self.g1):yield q
 def _cell_number(self, point):
  index = 0
  for entry in self.entries:
   domain = entry['values']
   index = index * len(domain) + domain.index(value(point, entry['path']))
  return index

 def _point_for_cell(self, index):
  point = {}
  for entry in reversed(self.entries):
   domain = entry['values']
   index, digit = divmod(index, len(domain))
   set_value(point, entry['path'], domain[digit])
  return point

 def _cell_ids(self, region):
  require(self.region_mode == 'unanimous_cells_v1' and
          set(region) == {'kind', 'cells'} and region['kind'] == self.region_mode,
          'R004_CELL_FORMAT')
  cells = region['cells']
  count = math.prod(len(e['values']) for e in self.entries)
  require(count <= self.spec['point_budget'] and type(cells) is list and cells and
          all(type(c) is int and 0 <= c < count for c in cells) and
          all(a < b for a,b in zip(cells,cells[1:])), 'R004_INVALID_CELL_INDEX')
  return cells

 def box_points(self,box):
  if box.get('kind') == 'unanimous_cells_v1':
   for index in self._cell_ids(box):
    yield self._point_for_cell(index)
   return
  require(set(box)==set(self.names),'70_BOX_SCHEMA')
  ranges=[[v for v in self.by_name[p]['values'] if box[p][0]<=v<=box[p][1]] for p in self.names]
  require(math.prod(map(len,ranges))<=self.spec['point_budget'],'70_BOX_BUDGET')
  for vs in itertools.product(*ranges):
   q={}
   for p,v in zip(self.names,vs):set_value(q,p,v)
   yield q
 def contains(self,q,box):
  if box.get('kind') == 'unanimous_cells_v1':
   cells = self._cell_ids(box)
   if not self.valid(q):
    return False
   index = self._cell_number(q)
   position = bisect.bisect_left(cells,index)
   return position < len(cells) and cells[position] == index
  try:return self.valid(q) and set(box)==set(self.names) and all(box[p][0]<=value(q,p)<=box[p][1] for p in self.names)
  except (KeyError,TypeError):return False
 def hypothesis(self,h,q):
  if h['kind']=='INITIAL_G1':
   label=h.get('source_label','ALLOW')
   require(label in ('ALLOW','DENY'),'INITIAL_MODEL_LABEL')
   return label if g1_ok(q,h['g1']) else 'DENY'
  return predict(h,q)
 def consensus(self,hs,q):
  if not hs:return None
  ys={self.hypothesis(h,q) for h in hs};return next(iter(ys)) if len(ys)==1 else None
 def permits_validation_scope(self, box, reference):
  if box.get('kind') == 'unanimous_cells_v1':
   return all(all(value(q,p) == value(reference,p) for p in self.validation_scope_fields)
              for q in self.box_points(box))
  return all(box[path] == [value(reference,path)] * 2 for path in self.validation_scope_fields)
 def region(self,anchor,hs,label):
  if self.region_mode == 'unanimous_cells_v1':
   require(self.valid(anchor) and g1_ok(anchor,self.g1) and
           self.consensus(hs,anchor) == label and label in ('ALLOW','DENY'), 'R004_REGION_ANCHOR')
   cells = [self._cell_number(q) for q in self.points()
            if all(value(q,p) == value(anchor,p) for p in self.validation_scope_fields)
            and self.consensus(hs,q) == label]
   return {'kind': self.region_mode, 'cells': cells}
  box={p:[value(anchor,p)]*2 for p in self.names};require(self.consensus(hs,anchor)==label and g1_ok(anchor,self.g1),'70_REGION_ANCHOR')
  for p in sorted(self.names):
   proposed=clone(box);proposed[p]=[min(self.by_name[p]['values']),max(self.by_name[p]['values'])]
   if self.permits_validation_scope(proposed,anchor) and all(g1_ok(q,self.g1) and self.consensus(hs,q)==label for q in self.box_points(proposed)):box=proposed
  return box
