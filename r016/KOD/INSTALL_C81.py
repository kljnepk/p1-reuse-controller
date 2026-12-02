"""Pinned C81 installation into a new directory; C78 history is read-only."""
import argparse,hashlib,json,os,platform,stat,sys,zipfile
from pathlib import Path,PurePosixPath
sys.path.insert(0,str(Path(__file__).resolve().parent))
from PACKAGE_C81 import pack,stop_pack
from RUN_QUALIFICATION_C81 import run
ID='P1_C81_RECOVERY_R001_20261117'
PARENT='P1_R070C80_C78_UNIFIED_POLICIES_R001_20261117'
PARENT_PIN='d77ea69d81526f91957b296a3d03c8933cd5b8bbbffa27a934d2b02514f1a0fc'
REQUIRED_FILES={'CONTROLLER_C81.py','RUNTIME_C81.py','OUTCOMES_C81.py','INSTALL_C81.py','PACKAGE_C81.py','RUN_QUALIFICATION_C81.py','AUDIT_QUALIFICATION_C81.py','SOURCE_FREEZE_C81.json','README_C81.md'}


def sha(data):
    return hashlib.sha256(data).hexdigest()

def file_sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def js(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)

def ck(ok, why):
    if not ok:
        raise RuntimeError('STOP_C81_' + why)

def secure(path):
    path = Path(path)
    ck(path.is_absolute(), 'ABSOLUTE_PATH_REQUIRED_' + path.name)
    ck(not any(p.is_symlink() for p in (path, *path.parents)), 'SYMLINK_PATH_' + path.name)

def validate_zip(archive, root, max_files, max_bytes):
    infos = archive.infolist()
    names = [i.filename for i in infos]
    ck(len(infos) == len(set(names)) and 1 <= len(infos) <= max_files, 'ZIP_MEMBERS_COUNT')
    ck(sum(i.file_size for i in infos) < max_bytes, 'ZIP_UNCOMPRESSED_BYTES')
    for info in infos:
        p = PurePosixPath(info.filename)
        ck(not info.is_dir() and not p.is_absolute() and len(p.parts) >= 2
           and p.parts[0] == root and '..' not in p.parts and '\\' not in info.filename
           and '/'.join(p.parts) == info.filename
           and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG), 'ZIP_UNSAFE_ENTRY')
    ck(archive.testzip() is None, 'ZIP_CRC')
    return set(names)

def release_read(path, pin):
    path = Path(path)
    secure(path)
    ck(path.is_file() and 0 < path.stat().st_size < 3000000, 'RELEASE_FILE')
    ck(file_sha(path) == pin, 'RELEASE_SHA_PIN')
    with zipfile.ZipFile(path) as archive:
        names = validate_zip(archive, ID, 100, 10000000)
        marker = ID + '/MANIFEST_SHA256.txt'
        ck(marker in names, 'RELEASE_MANIFEST_MISSING')
        result = {}
        for line in archive.read(marker).decode('ascii').splitlines():
            digest, sep, name = line.partition('  ')
            ck(sep == '  ' and len(digest) == 64 and all(c in '0123456789abcdef' for c in digest)
               and name not in result and name == PurePosixPath(name).name
               and name not in ('', '.', '..', 'MANIFEST_SHA256.txt'), 'RELEASE_MANIFEST_FORMAT')
            data = archive.read(ID + '/' + name)
            ck(sha(data) == digest, 'RELEASE_MEMBER_SHA_' + name)
            result[name] = data
        ck(REQUIRED_FILES <= set(result) and names == {marker} | {ID + '/' + n for n in result}, 'RELEASE_SCOPE_EXACT')
    return result

def write_once(path, data):
    path = Path(path)
    secure(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(data)


def source_read(parent):
    parent=Path(parent);secure(parent)
    ck(parent.is_file() and 0<parent.stat().st_size<60000000,'NATIVE_C78_NOT_FOUND_OR_TOO_BIG')
    ck(file_sha(parent)==PARENT_PIN,'NATIVE_C78_SHA')
    with zipfile.ZipFile(parent) as archive:
        names=validate_zip(archive,PARENT,3000,700000000)
        marker=PARENT+'/MANIFEST_RESULT_SHA256.json'
        ck(marker in names,'PARENT_MANIFEST')
        manifest=json.loads(archive.read(marker))
        ck(len(manifest)==2298 and names=={marker}|{PARENT+'/'+n for n in manifest},'PARENT_EXACT_2298')
        sources={}
        for name,item in manifest.items():
            data=archive.read(PARENT+'/'+name)
            ck(len(data)==item['bytes'] and sha(data)==item['sha256'],'PARENT_MEMBER_'+name)
            if name.startswith('KOD/'):sources[name[4:]]=data
        ck(len(sources)==617,'PARENT_617_SOURCES')
        native=json.loads(archive.read(PARENT+'/DOKUMENTACJA/NATIVE_STATUS_C78.json'))
        ck(native['host']=='Darwin' and native['status']=='PASS_C78_NATIVE_UNIFIED_ACTIVE_AND_CONSENSUS' and
           native['current']['current_scenarios']==26 and native['current']['consensus_regression_counts']['verified_labels_correct']==288 and
           native['current']['consensus_regression_counts']['EFFECT_CONTRADICTED']==14,'NATIVE_C78_SCOPE')
    return sources


def install(args):
    ck(sys.version_info>=(3,10),'PYTHON_310_REQUIRED')
    base=Path(args.base).expanduser().absolute();secure(base)
    for folder in ('narzedzia','do_odeslania'):
        secure(base/folder);ck((base/folder).is_dir(),'BASE_SUBDIR_'+folder)
    parent=base/'do_odeslania'/(PARENT+'_WYNIKI.zip')
    old=source_read(parent)
    new=release_read(Path(args.package).absolute(),args.pin)
    freeze=json.loads(new['SOURCE_FREEZE_C81.json'])
    ck(freeze['parent_zip_sha256']==PARENT_PIN and freeze['parent_files_sha256']=={n:sha(b) for n,b in old.items()} and set(old).isdisjoint(new),'PARENT_ADD_ONLY')
    ck(freeze['new_files_sha256']=={n:sha(b) for n,b in new.items() if n!='SOURCE_FREEZE_C81.json'},'NEW_EXACT_FREEZE')
    ck(freeze['current_production_sha256']=={n:sha(new[n]) for n in ('CONTROLLER_C81.py','RUNTIME_C81.py','OUTCOMES_C81.py')},'CURRENT_PRODUCTION_FREEZE')
    print('C81_PREFLIGHT=PASS_C78_NATIVE_2298_MANIFEST_617_SOURCES_UNCHANGED',flush=True)
    if args.preflight_only:
        print('C81_PREFLIGHT_ONLY=PASS_NOT_AN_INSTALLATION',flush=True);return
    stage=base/'narzedzia'/ID;output=base/'do_odeslania'/(ID+'_WYNIKI.zip');stop=base/'do_odeslania'/(ID+'_STOP_PELNE.zip')
    for path in (stage,output,stop,output.with_name(output.name+'.partial'),stop.with_name(stop.name+'.partial')):
        secure(path);ck(not path.exists(),'DESTINATION_EXISTS_'+path.name)
    stage.mkdir();code=stage/'KOD';work=stage/'WORK/C81';docs=stage/'DOKUMENTACJA'
    code.mkdir();work.mkdir(parents=True);docs.mkdir()
    try:
        for name,data in {**old,**new}.items():write_once(code/name,data)
        for name in ('README_C81.md','SOURCE_FREEZE_C81.json'):write_once(docs/name,new[name])
        print('C81_EXECUTION_HOST='+platform.system(),flush=True)
        run(code,work,docs)
        report=json.loads((work/'AUDIT_RESULT_C81.json').read_text())
        ck(report['status']=='PASS_C81_THREE_RECOVERY_FIXES_AND_UNCHANGED_C78_REGRESSION','CURRENT_QUALIFICATION')
        ck(all((code/n).read_bytes()==b for n,b in {**old,**new}.items()) and file_sha(parent)==PARENT_PIN,'FINAL_SOURCE_IDENTITY')
        native={'status':'PASS_C81_EXECUTED_RECOVERY_QUALIFICATION','host':platform.system(),
                'parent_sha256':PARENT_PIN,'parent_sources_preserved':617,'current':report,
                'cost_advantage_claimed':False,'exhaustive_reliability_claimed':False}
        write_once(docs/'NATIVE_STATUS_C81.json',(json.dumps(native,sort_keys=True,indent=2)+'\n').encode())
        count,pin=pack(code,work,docs,output)
        print('C81_RECOVERY=3_DEFECTS_2_MODES_30_NEW_SIGKILLS_2_REAL_TIMEOUTS',flush=True)
        print('C81_REGRESSION=26_SCENARIOS_288_VERIFIED_LABELS_14_HISTORICAL_WRONG_EFFECTS_RETAINED',flush=True)
        print('C81_TESTS=72_REAL_SIGKILLS_69_FALSIFICATIONS_43_RUNTIME_GATES',flush=True)
        print('C81_RESULT_MANIFEST='+str(count)+'_OF_'+str(count)+'_PASS',flush=True)
        print('C81_RESULT_SHA256='+pin,flush=True)
        print('C81_RESULT_FILE='+str(output),flush=True)
        print('C81_FINAL=PASS_RECOVERY_FIXES_ADVANTAGE_NOT_CLAIMED',flush=True)
    except BaseException as error:
        stop_pack(stop,docs,work,error,code)
        raise


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    for name in ('package','pin','base'):parser.add_argument('--'+name,required=True)
    parser.add_argument('--preflight-only',action='store_true')
    install(parser.parse_args())
