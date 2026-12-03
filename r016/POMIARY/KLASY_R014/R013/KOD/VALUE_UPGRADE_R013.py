"""Recognize exactly the pinned R012 binary-controller binding in an existing work area."""
import json
from KERNEL_C6D import dg,event,js,txn
OLD_CONTROLLER='e3b6da9bb6a9444e42b5a33194d1ae851875914cbe9a1bba9e98ff5b85cd6780'

def upgrade(db,binding,review,pause):
    previous=dict(binding)
    previous['CONTROLLER_C81.py']=OLD_CONTROLLER
    row=db.execute('SELECT body,digest FROM c81_binding WHERE id=1').fetchone()
    if not row or tuple(row)!=(js(previous),dg(previous)) or previous==binding:
        return
    def apply():
        review.check_schema()
        review.full_audit()
        db.execute('UPDATE c81_binding SET body=?,digest=? WHERE id=1',(js(binding),dg(binding)))
        event(db,'JOINT','R013_BINARY_READER_UPGRADED',dict(before=dg(previous),after=dg(binding)))
        pause('R013_UPGRADE_BEFORE_COMMIT',{})
    txn(db,apply)
