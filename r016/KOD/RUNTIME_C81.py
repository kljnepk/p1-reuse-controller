"""C81 commit transport: only a known refusal proves that no effect happened.

The unchanged, hash-bound SERVICE_C71 checks committed IDs before the lease,
and rolls back its transaction on 70_LEASE. All other failures remain uncertain.
The profile trusts that loopback service; this is not a remote trust protocol.
"""
import http.client
import json
from KERNEL_C6D import require, js, dg, sha
from RUNTIME_C74 import Adapter as Parent

SERVICE_PIN = '9c2334a99395a679ed6deb3e010810a04a8ecc084103906630fe16113b630244'


class DefiniteNoEffect(RuntimeError):
    def __init__(self, evidence):
        self.evidence = evidence
        super().__init__('C81_DEFINITE_LEASE_REFUSAL')


class Adapter(Parent):
    def fresh_b_id(self, ident):
        tries = self.k.c.execute('SELECT count(*) FROM r005_retired_replays WHERE id=?',(ident,)).fetchone()[0]
        base = super().fresh_b_id(ident)
        return base if tries==0 else base+'/retry/'+str(tries)

    def remote_commit(self, ident, coord, label, cert_sha, source_sha, lease):
        require(sha((self.code / 'SERVICE_C71.py').read_bytes()) == SERVICE_PIN,
                '81_REFUSAL_SERVICE_SEMANTICS')
        payload = {'id': ident, 'coord': coord, 'label': label, 'cert_sha': cert_sha,
                   'source_sha': source_sha, 'lease': lease}
        connection = http.client.HTTPConnection('127.0.0.1', self.ready['TARGET']['port'], timeout=20)
        try:
            connection.request('POST', '/commit', js(payload).encode(), {'Content-Type': 'application/json'})
            response = connection.getresponse()
            reply = json.loads(response.read())
            if response.status == 200:
                # The inherited ack validator still checks every receipt binding.
                return 200, reply, None
            if response.status == 409 and reply == {'error': 'KERNEL_C6D_70_LEASE'}:
                raise DefiniteNoEffect({
                    'status': 'DENIED_LEASE_NO_EFFECT', 'id': ident,
                    'payload_sha': dg(payload), 'wire_status': 409, 'wire_reply': reply,
                    'service_sha256': SERVICE_PIN, 'committed': False,
                    'basis': 'TRUSTED_FROZEN_SERVICE_CHECKS_EXISTING_EFFECT_BEFORE_LEASE_AND_ROLLS_BACK',
                })
            require(False, '81_UNCLASSIFIED_COMMIT_RESPONSE_' + str(response.status) + '_' + js(reply))
        finally:
            connection.close()
