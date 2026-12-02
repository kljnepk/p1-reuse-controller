"""Physical range-read node for the R005 qualification. The controller receives receipts."""
import hashlib
import os
from pathlib import Path


class FileStages:
    def __init__(self, config):
        self.folder = Path(config['folder'])
        self.bank = config['bank_id']

    def upstream(self, role, request):
        source = {'fileset':self.bank}
        artifact = source if role=='A' else {'source':source}
        return {'artifact':artifact}

    def target(self, point, version, artifact):
        if artifact != {'source':{'fileset':self.bank}}:
            raise ValueError('R005_FILESET_BINDING')
        file = point['file']
        offset = point['range']['offset']
        length = point['range']['length']
        name = ('sample-%d-%d.bin' % (file['copy'], file['extent'])) if point['input']['present'] else 'absent.bin'
        try:
            fd = os.open(self.folder/name, os.O_RDONLY)
        except FileNotFoundError:
            data, outcome = b'', 'missing'
        else:
            try:
                data = os.pread(fd,length,offset)
            finally:
                os.close(fd)
            outcome = 'complete' if len(data)==length else 'short'
        return {'label':'ALLOW' if outcome=='complete' else 'DENY',
                'read_evidence':{'file':name,'offset':offset,'requested':length,'returned':len(data),
                                 'bytes_sha256':hashlib.sha256(data).hexdigest(),'outcome':outcome}}
