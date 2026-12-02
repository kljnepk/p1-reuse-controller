"""Migrate the exact preceding single-class implementation after verifying every saved publication."""
from KERNEL_C6D import dg,event,js,require,txn

PREVIOUS={'VALUE_CONTROLLER_R013.py':'0e9fe50ae1cca0cb97889acf6c413d1bf72a9e520cc733fdd76268ec76b676e1',
          'VALUE_ADAPTER_R013.py':'416ed4be39d2ea11c0b1556fb0b4aaf4a994077bc1c0a765f6139886e17884f3',
          'VALUE_OUTCOME_R013.py':'8109c39890f14fb596dc644863ca05556379b3e42e06235c04e3bfc2e129014d'}

def upgrade_value(db,row,binding,review,pause):
    old={**binding,'VALUE_CONTROLLER_R013.py':'8a237199ac9fa82c9466aaa88f016f98b73418d0e9b742a12788e397552c3cac'}
    operation='R016_VALUE_READER_UPGRADED'
    boundary='R016_UPGRADE_BEFORE_COMMIT'
    if tuple(row)!=(js(old),dg(old)):
        old={**binding,**PREVIOUS}
        operation='R014_VALUE_READER_UPGRADED'
        boundary='R014_VALUE_UPGRADE_BEFORE_COMMIT'
        require(tuple(row)==(js(old),dg(old)),'R014_UNKNOWN_VALUE_READER')
    def apply():
        review.check_schema();review.full_audit()
        db.execute('UPDATE r013_binding SET body=?,digest=? WHERE id=1',(js(binding),dg(binding)))
        event(db,'JOINT',operation,dict(before=dg(old),after=dg(binding)))
        pause(boundary,{})
    if db.in_transaction:
        apply()
    else:
        txn(db,apply)
