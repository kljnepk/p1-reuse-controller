"""Real, offline Git operations for immutable CI inputs. Uses only the standard library."""
from collections import OrderedDict
from contextlib import contextmanager
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
from time import perf_counter_ns


def must(value, text):
    if not value:
        raise ValueError(text)


def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(',', ':'))


def digest(data):
    return sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def git(*args, allow_describe_failure=False):
    exe=shutil.which('git')
    if not exe:
        raise RuntimeError('Wymagany jest program git.')
    env={k:v for k,v in os.environ.items() if not k.startswith('GIT_')}
    env.update(LC_ALL='C',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull,
               GIT_TERMINAL_PROMPT='0',GIT_ALLOW_PROTOCOL='file',GIT_NO_REPLACE_OBJECTS='1')
    trace=env.get('P1_CI_GIT_TRACE_FILE')
    if trace:
        env['GIT_TRACE2_EVENT']=trace
    cmd=[exe,'-c','core.hooksPath='+os.devnull,'-c','gc.auto=0','-c','protocol.file.allow=always',*map(str,args)]
    p=subprocess.run(cmd,capture_output=True,env=env,timeout=90)
    out=p.stdout.decode('utf-8','replace').strip()
    err=p.stderr.decode('utf-8','replace').strip()
    if p.returncode==0:
        return out,0
    if (allow_describe_failure and p.returncode==128 and
        ('No names found, cannot describe anything' in err or 'No tags can describe' in err)):
        return '',p.returncode
    raise RuntimeError('Git '+str(p.returncode)+' '+err[:650])


def exact_tag_evidence(refs, head, name, rc):
    """A long description can itself spell the name of an unrelated tag."""
    if rc or not name or re.search(r'-[0-9]+-g[0-9a-f]+$', name):
        return None
    ref = 'refs/tags/' + name
    objects = dict((key, oid) for oid, key in (line.split(' ', 1) for line in refs.splitlines()))
    if ref not in objects or objects.get(ref + '^{}', objects[ref]) != head:
        return None
    return {'format': 'GIT_EXACT_TAG_V1', 'ref': ref, 'object': objects[ref], 'head': head}


class GitStages:
    def __init__(self, config):
        self.bundle=Path(config['bundle']).resolve()
        self.refs=config['refs']
        self.pin=config['bundle_sha256']
        self.root=Path(config['objects']).resolve()
        self.root.mkdir(parents=True,exist_ok=True)
        must(digest(self.bundle.read_bytes())==self.pin,'bundle hash')
        self.original=config['source_id']
        self.cache=config.get('stage_cache',False)
        self.cache_checkout=config.get('checkout_cache',False)
        must(not self.cache_checkout or self.cache,'checkout cache requires a sealed upstream mirror')
        self.checkout_limit=config.get('checkout_limit',32)
        must(type(self.checkout_limit) is int and self.checkout_limit>0,'invalid checkout limit')
        self.checkouts=OrderedDict()
        self.bind=digest(encode([self.pin,self.refs,git('--version')[0],
                                 digest(Path(__file__).read_bytes())]).encode())
        self.attestations={}
        self.hit=False

    def _key(self, origin):
        scope='shared-preparation' if self.cache else origin
        return digest(encode([self.bind,scope]).encode())

    def _directory(self,key):
        must(isinstance(key,str) and len(key)==64 and all(ch in '0123456789abcdef' for ch in key),'artifact key')
        return self.root/key

    def mirror(self,origin):
        start=perf_counter_ns()
        key=self._key(origin); dest=self._directory(key)
        self.hit=dest.is_dir()
        if not self.hit:
            with tempfile.TemporaryDirectory(dir=self.root,prefix='stage-a-') as td:
                built=Path(td)/'mirror.git'
                git('clone','--quiet','--mirror',self.bundle,built)
                built.rename(dest)
        return {'key':key,'input':self.pin},perf_counter_ns()-start

    def verify(self,asset):
        start=perf_counter_ns()
        must(asset['input']==self.pin,'source binding')
        root=self._directory(asset['key'])
        self.hit=False
        if self.cache and asset['key'] in self.attestations:
            memo=self.attestations[asset['key']]
            must(self.fingerprint(root)==memo['files_sha'],'cached mirror changed')
            self.hit=True
            return memo,perf_counter_ns()-start
        git('--git-dir',root,'fsck','--full','--strict','--no-reflogs')
        rows,_=git('--git-dir',root,'for-each-ref','--format=%(refname) %(objectname)','refs/heads/ci-*')
        actual={line.split()[0].split('/')[-1]:line.split()[1] for line in rows.splitlines()}
        must(actual==self.refs,'CI reference manifest')
        all_refs,_=git('--git-dir',root,'show-ref')
        result={'mirror':asset,'refs_sha':digest(all_refs.encode()),'input':self.pin}
        if self.cache:
            result['files_sha']=self.fingerprint(root)
            self.attestations[asset['key']]=result
        return result,perf_counter_ns()-start

    def fingerprint(self,root):
        entries=[]
        for file in sorted(root.rglob('*')):
            must(not file.is_symlink(),'unexpected link in private Git mirror')
            if file.is_file():
                entries.append((file.relative_to(root).as_posix(),digest(file.read_bytes())))
        return digest(encode(entries).encode())

    def upstream(self,role,query):
        ident=query['id'];mode=query['mode']
        if role=='A':
            obj,elapsed=self.mirror(ident)
        else:
            must(ident.endswith('/B'),'B job identity')
            parent=self.original if mode in ('DELTA_SUBSET','ACTIVE_CHECKPOINT') else ident[:-2]
            obj,elapsed=self.verify({'key':self._key(parent+'/A'),'input':self.pin})
        return {'artifact':obj,'stage_ns':elapsed,'stage_cache_hit':self.hit}

    @contextmanager
    def checkout(self,root,verified,version,branch,depth):
        # Width and channel affect describe, never the bytes copied by clone.
        key=digest(encode([self.bind,verified,version,branch,self.refs[branch],depth]).encode())
        state='CREATED'
        if self.cache_checkout:
            memo=self.checkouts.pop(key,None)
            if memo is not None:
                owner,clone,seal=memo
                if clone.is_dir() and not clone.is_symlink() and self.fingerprint(clone)==seal:
                    self.checkouts[key]=memo
                    yield clone,'REUSED',key
                    return
                owner.cleanup()
                state='REBUILT'
        owner=tempfile.TemporaryDirectory(dir=self.root,prefix='target-')
        kept=False
        try:
            clone=Path(owner.name)/'checkout.git'
            git('clone','--quiet','--bare','--single-branch','--no-local','--branch',branch,
                '--depth',str(depth),root.as_uri(),clone)
            if self.cache_checkout:
                seal=self.fingerprint(clone)
                if len(self.checkouts)>=self.checkout_limit:
                    _,old=self.checkouts.popitem(last=False)
                    old[0].cleanup()
                self.checkouts[key]=(owner,clone,seal)
                kept=True
            yield clone,state,key
        finally:
            if not kept:
                owner.cleanup()

    def target(self,q,version,verified):
        start=perf_counter_ns()
        must(verified['input']==verified['mirror']['input']==self.pin,'sealed Git input')
        root=self._directory(verified['mirror']['key'])
        if self.cache:
            must(self.fingerprint(root)==verified['files_sha'],'Git mirror changed after attestation')
        full_refs,_=git('--git-dir',root,'show-ref','--dereference')
        plain_refs='\n'.join(line for line in full_refs.splitlines() if not line.endswith('^{}'))
        must(verified['refs_sha']==digest(plain_refs.encode()),'references changed since validation')
        branch='ci-%d-%d'%(version,q['source']['revision'])
        must(branch in self.refs,'unknown source revision')
        depth=q['checkout']['depth']; width=q['display']['width'];channel=q['release']['channel']
        must(type(depth) is int and depth>0 and type(width) is int and 4<=width<=40 and channel in (0,1),'Git input')
        with self.checkout(root,verified,version,branch,depth) as (clone,copy_state,copy_key):
            head,_=git('--git-dir',clone,'rev-parse','HEAD')
            must(head==self.refs[branch],'incorrect checkout')
            args=['--git-dir',clone,'describe','--tags','--abbrev='+str(width)]
            if not channel:args.extend(['--match','nightly-*'])
            desc,rc=git(*args,'HEAD',allow_describe_failure=True)
        return {'label':'ALLOW' if rc==0 else 'DENY','git_name':desc,'git_rc':rc,'head':head,
                'exact_tag':exact_tag_evidence(full_refs,head,desc,rc),'refs_sha':verified['refs_sha'],
                'input':self.pin,'artifact_key':verified['mirror']['key'],'stage_ns':perf_counter_ns()-start,
                'checkout_state':copy_state,'checkout_key':copy_key}


def in_service(stages,q,version,request,checkpoint):
    if checkpoint is None:
        a=request['upstream']['A']['artifact']; b=request['upstream']['B']['artifact']
    else:
        a=checkpoint['upstream_receipts']['A']['artifact']
        b=(request['fresh_b'] if checkpoint['stage']==1 else checkpoint['upstream_receipts']['B'])['artifact']
    must(a==b['mirror'],'B verified a different A artifact')
    return stages.target(q,version,b)
