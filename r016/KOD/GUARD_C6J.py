"""Evidence-triggered, domain-scoped monitoring gate (no policy or origin import).

A monitor ticket must be armed before *each bounded release batch*; until a
fresh physical signed-origin record is attached, JOIN issue/deliver is denied.
A contradictory canary yields fail-closed quarantine. Graph and SQL unaffected.
The mechanism cannot guarantee safety against a change *between* a passing
canary and its associated release batch; that limitation is measured explicitly.
"""
from __future__ import annotations
import json
from KERNEL_C6D import require,js,dg,event,txn

class Guard:
    domain='JOINT'
    def __init__(self,k):
        self.k=k
        k.c.executescript('''CREATE TABLE blind_monitor (
         ticket TEXT PRIMARY KEY, domain TEXT, revision INTEGER, expected TEXT,
         state TEXT, physical_id TEXT, actual TEXT, receipt_sha TEXT,
         armed_event INTEGER, observation_event INTEGER, reason TEXT);
         CREATE TABLE blind_denial (
         id TEXT PRIMARY KEY, domain TEXT, ticket TEXT, reason TEXT,
         revision INTEGER, receipt_event INTEGER);
        ''')
        self.current=None
    def arm(self,ticket,revision,expected,reason):
        require(self.current is None or self.k.c.execute('SELECT state FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()[0]!='AWAITING','PREVIOUS_TICKET_UNRESOLVED')
        require(expected in ('ALLOW','DENY'),'BAD_EXPECTED')
        f=self.k.c.execute("SELECT status FROM family WHERE domain='JOINT' AND revision=?",(revision,)).fetchone()
        require(f and f[0]=='ACTIVE','MONITOR_FAMILY_NOT_ACTIVE')
        seq=event(self.k.c,'JOINT','BLIND_MONITOR_ARM',{'ticket':ticket,'revision':revision,'expected':expected,'reason':reason})
        self.k.c.execute('INSERT INTO blind_monitor VALUES(?,?,?,?,?,?,?,?,?,?,?)',
          (ticket,'JOINT',revision,expected,'AWAITING',None,None,None,seq,None,reason))
        self.current=ticket
    def forbid(self,rid,reason='MONITOR_FRESHNESS_REQUIRED'):
        require(self.current is not None,'MONITOR_NEVER_ARMED')
        r=self.k.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()
        require(r,'MONITOR_MISSING')
        eventseq=event(self.k.c,'JOINT','BLIND_RELEASE_DENIED',{'id':rid,'ticket':self.current,'reason':reason,'monitor_state':r['state']})
        self.k.c.execute('INSERT INTO blind_denial VALUES(?,?,?,?,?,?)',(rid,'JOINT',self.current,reason,r['revision'],eventseq))
        return 'DENIED'
    def require_fresh(self,rid):
        require(self.current is not None,'MONITOR_MISSING')
        r=self.k.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()
        require(r and r['state']=='PASS' and r['physical_id'] is not None,'MONITOR_NOT_FRESH')
        epoch=self.k.c.execute("SELECT epoch,status FROM epochs WHERE domain='JOINT'").fetchone()
        fam=self.k.c.execute("SELECT revision,status FROM family WHERE domain='JOINT' AND status='ACTIVE' ORDER BY revision DESC LIMIT 1").fetchone()
        p=self.k.c.execute('SELECT * FROM paid WHERE id=?',(r['physical_id'],)).fetchone()
        require(epoch and epoch['status']=='ACTIVE' and fam and fam['revision']==r['revision'] and p and p['domain']=='JOINT' and p['epoch']==epoch['epoch'],'MONITOR_WRONG_EPOCH_REVISION')
        require(r['observation_event']>r['armed_event'] and r['actual']==r['expected']==p['label'] and r['receipt_sha']==p['receipt_sha'],'MONITOR_OBSERVATION_NOT_PHYSICAL')
    def observe(self,physical_id):
        require(self.current is not None,'MONITOR_NO_TICKET')
        r=self.k.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()
        require(r and r['state']=='AWAITING','MONITOR_NOT_AWAITING')
        p=self.k.c.execute('SELECT * FROM paid WHERE id=? AND domain=?',(physical_id,'JOINT')).fetchone()
        require(p,'MONITOR_PAID_NOT_FOUND')
        source_event=next((e['seq'] for e in self.k.c.execute("SELECT seq,payload FROM events WHERE domain='JOINT' AND op='PAID' ORDER BY seq") if json.loads(e['payload']).get('id')==physical_id),None)
        require(source_event and source_event>r['armed_event'],'MONITOR_STALE_PHYSICAL_RECEIPT')
        state='PASS' if p['label']==r['expected'] else 'MISMATCH'
        seq=event(self.k.c,'JOINT','BLIND_MONITOR_OBSERVED',{'ticket':r['ticket'],'physical_id':physical_id,'label':p['label'],'expected':r['expected'],'match':state=='PASS','receipt_sha':p['receipt_sha']})
        self.k.c.execute('UPDATE blind_monitor SET state=?,physical_id=?,actual=?,receipt_sha=?,observation_event=? WHERE ticket=?',
          (state,physical_id,p['label'],p['receipt_sha'],source_event,r['ticket']))
        return state
    def quarantine(self,reason):
        require(self.current is not None,'QUARANTINE_NO_TICKET')
        row=self.k.c.execute('SELECT * FROM blind_monitor WHERE ticket=?',(self.current,)).fetchone()
        require(row and row['state']=='MISMATCH','QUARANTINE_REQUIRES_PAID_CONTRADICTION')
        def t():
            n=self.k.c.execute("UPDATE certificates SET status='REVOKED' WHERE domain='JOINT' AND status='ACTIVE'").rowcount
            x=self.k.c.execute("UPDATE issues SET status='CANCELLED' WHERE domain='JOINT' AND status='PENDING'").rowcount
            require(n>=1 and x>=1,'QUARANTINE_EXPECTED_AFFECTED_CLASS')
            self.k.c.execute('UPDATE blind_monitor SET state=? WHERE ticket=?',('QUARANTINED',row['ticket']))
            event(self.k.c,'JOINT','BLIND_SCOPED_QUARANTINE',{'ticket':row['ticket'],'physical_id':row['physical_id'],'reason':reason,'certs_revoked':n,'pending_cancelled':x})
            return n,x
        return txn(self.k.c,t)

from JOINT_C6E import JointKernel
class BlindKernel(JointKernel):
    """Mandatory gate for all cross issues/deliveries in this experiment."""
    guard=None
    def cross_issue(self,adapter,id,q,revision,cert):
        require(self.guard is not None,'BLIND_GUARD_UNINITIALIZED')
        self.guard.require_fresh(id)
        return super().cross_issue(adapter,id,q,revision,cert)
    def cross_deliver(self,adapter,id):
        require(self.guard is not None,'BLIND_GUARD_UNINITIALIZED')
        self.guard.require_fresh(id)
        return super().cross_deliver(adapter,id)
