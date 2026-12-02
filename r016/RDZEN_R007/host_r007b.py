"""Compute a stable, opaque host identifier without random MAC fallbacks."""
from hashlib import sha256
from pathlib import Path
import os
import platform
import plistlib
import subprocess


def host_identity():
    kind=platform.system()
    identifier=''
    if kind=='Darwin':
        try:
            plist=subprocess.check_output(['/usr/sbin/ioreg','-a','-r','-d','1','-c','IOPlatformExpertDevice'],
                                         stderr=subprocess.DEVNULL,timeout=5)
            for entry in plistlib.loads(plist):
                value=entry.get('IOPlatformUUID')
                if isinstance(value,str) and value.strip():
                    identifier='platform-uuid/'+value.strip()
                    break
        except (OSError,ValueError,TypeError,AttributeError,plistlib.InvalidFileException,subprocess.SubprocessError):
            pass
    elif kind=='Linux':
        for path in (Path('/etc/machine-id'),Path('/var/lib/dbus/machine-id')):
            try:
                value=path.read_text(encoding='ascii').strip().lower()
            except (OSError,UnicodeError):
                continue
            if len(value)==32 and all(c in '0123456789abcdef' for c in value) and value!='0'*32:
                identifier='machine-id/'+value+'/'+platform.node()
                break
    if not identifier:
        root=os.stat('/')
        identifier='local/'+platform.node()+'/'+str(root.st_dev)+'/'+str(root.st_ino)
    return sha256((kind+'/'+identifier).encode('utf-8')).hexdigest()
