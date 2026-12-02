"""Disjoint public local classes on a single endpoint. Split only on a named input field."""
import re
from KERNEL_C6D import dg,require,sha
from RELATIONS_C6Z import value
from VALUE_R013 import validate_spec

PROFILE='LOCAL_CLASSES_R014'
KEY='local_classes_r014'

class Catalog:
    def __init__(self,schema):
        self.schema=schema;spec=schema.spec
        definition=spec[KEY]
        require(set(definition)=={'field','classes'},'R014_PARTITION_FIELDS')
        self.field=definition['field']
        entry=next((e for e in schema.entries if e['path']==self.field),None)
        require(entry and entry.get('representative_fixed') is True and
                entry.get('certificate_requires_validated_value') is True,'R014_VALIDATED_PARTITION_COORDINATE')
        self.by_value={};self.by_name={}
        for item in definition['classes']:
            require(isinstance(item,dict) and set(item)=={'id','value'} and type(item['value']) is int and
                    isinstance(item['id'],str) and re.fullmatch(r'[a-z][a-z0-9_]{0,39}',item['id']) and
                    item['id'] not in self.by_name and item['value'] not in self.by_value,'R014_DISJOINT_CLASSES')
            self.by_value[item['value']]=item['id'];self.by_name[item['id']]=item['value']
        require(len(self.by_name)>=2 and set(self.by_value)==set(entry['values']),'R014_PARTITION_COVERAGE')
        self.rule=validate_spec(spec)
        self.digest=dg(definition)

    def owner(self,q):
        require(self.schema.valid(q) and all(type(value(q,p)) is int for p in self.schema.names),'R014_INPUT_DOMAIN')
        return self.by_value[value(q,self.field)]

    def local_source(self,root,scope):
        spec={k:v for k,v in root.items() if k not in ('profile','sources')}
        src=root['sources'][scope]
        require(set(src)=={'e1','seed_negative'} and all(self.owner(q)==scope for q in src.values()),'R014_SOURCE_OWNER')
        return dict(spec,profile='SCHEMA_LIFECYCLE_C71',source_id=self.rule['source_id'],r014_class=scope,**src)

    def guard(self,scope):
        return dict(class_id=scope,field=self.field,value=self.by_name[scope],catalog=self.digest)

def endpoint_code(folder):
    files=('SERVICE_R014.py','LOCAL_CLASSES_R014.py','PARSER_VALUE_R013.py','VALUE_R013.py',
           'ARGPARSE_DOMAIN.py','SCHEMA_C70.py','RELATIONS_C6Z.py','KERNEL_C6D.py')
    return dg({n:sha((folder/n).read_bytes()) for n in files})
