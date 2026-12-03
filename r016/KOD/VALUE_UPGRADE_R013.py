"""Recognize exactly the pinned R012 binary-controller binding in an existing work area."""
import json
from KERNEL_C6D import dg,event,js,txn,sha
OLD_CONTROLLER='e3b6da9bb6a9444e42b5a33194d1ae851875914cbe9a1bba9e98ff5b85cd6780'

def upgrade(db,binding,review,pause,code):
    previous=dict(binding)
    previous['CONTROLLER_C81.py']=OLD_CONTROLLER
    row=db.execute('SELECT body,digest FROM c81_binding WHERE id=1').fetchone()
    if not row or tuple(row)==(js(binding),dg(binding)):
        return
    operation='R013_BINARY_READER_UPGRADED'
    if tuple(row)!=(js(previous),dg(previous)):
        previous['CONTROLLER_C81.py']='90f32c5733800a69c1ea5f8d2ccf137216421d98450728e0b0454fbf8e142154'
        if tuple(row)!=(js(previous),dg(previous)):
            return
        operation='R014_C81_READER_UPGRADED'
    def apply():
        review.check_schema()
        review.full_audit()
        if operation=='R014_C81_READER_UPGRADED' and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='r013_binding'").fetchone():
            from LOCAL_UPGRADE_R014 import upgrade_value
            current={n:sha((code/n).read_bytes()) for n in
                     ('VALUE_R013.py','VALUE_CONTROLLER_R013.py','VALUE_OUTCOME_R013.py','VALUE_ADAPTER_R013.py','SERVICE_R013.py','PARSER_VALUE_R013.py')}
            old=db.execute('SELECT body,digest FROM r013_binding WHERE id=1').fetchone()
            if old and tuple(old)!=(js(current),dg(current)):
                upgrade_value(db,old,current,review,pause)
        db.execute('UPDATE c81_binding SET body=?,digest=? WHERE id=1',(js(binding),dg(binding)))
        event(db,'JOINT',operation,dict(before=dg(previous),after=dg(binding)))
        pause('R013_UPGRADE_BEFORE_COMMIT',{})
    txn(db,apply)
