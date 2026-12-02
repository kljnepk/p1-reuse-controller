"""Challenge stored receipts and canonical full-output evidence on independent SQLite copies."""
from contextlib import closing
import sqlite3
from KERNEL_C6D import dg,js
from GIT_RESULT_R003 import stored_result
from git_stages import must


def challenges(path,rid):
    successes=[]
    with closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True)) as original:
        for which in ('FORGED_NAME','WRONG_HEAD','WRONG_GENERATION','ABSENT_WITNESS',
                      'WRONG_PRIOR_AUDIT','INVENTED_FRESH_MEASUREMENT','BROKEN_ACK'):
            with closing(sqlite3.connect(':memory:')) as db:
                db.row_factory=sqlite3.Row
                original.backup(db)
                row=db.execute('select * from l_inbox where id=?',(rid,)).fetchone()
                original_proof=stored_result(db,row)
                must(original_proof is not None,'missing unmutated proof')
                if which=='BROKEN_ACK':
                    db.execute('update receiver set receipt_sha=? where id=?',('0'*64,original_proof['effect_id']))
                else:
                    altered=dict(original_proof)
                    field,value={'FORGED_NAME':('version_name','other-tag'),
                                 'WRONG_HEAD':('head','0'*40),
                                 'WRONG_GENERATION':('generation',original_proof['generation']+1),
                                 'ABSENT_WITNESS':('witness_id','not-in-ledger'),
                                 'WRONG_PRIOR_AUDIT':('previous_checked_effect','different-request'),
                                 'INVENTED_FRESH_MEASUREMENT':('fresh_physical_for_request',True)}[which]
                    altered[field]=value
                    db.execute('drop trigger r003_no_update')
                    seq=db.execute('select event_seq from r003_named_results where request_id=?',(rid,)).fetchone()[0]
                    db.execute('update r003_named_results set body=?,digest=? where request_id=?',(js(altered),dg(altered),rid))
                    db.execute('update events set payload=? where seq=?',
                               (js({'id':rid,'sha256':dg(altered),'context_checked':altered['context']}),seq))
                try:
                    stored_result(db,row)
                except AssertionError as e:
                    must('R003_' in str(e),'unrelated test failure '+str(e))
                    successes.append(which)
                else:
                    raise AssertionError('accepted '+which)
    return successes
