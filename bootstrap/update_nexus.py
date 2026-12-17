"""Code-only update channel. No personal files are sent or overwritten."""
import hashlib, json, os, re, shutil, socket, tempfile, urllib.request
from pathlib import Path
from urllib.parse import urlsplit
ROOT=Path(__file__).resolve().parent
CHANNEL='https://raw.githubusercontent.com/jyan00775-lgtm/nexus-ai-updates/main/'
NAMES=('nexus.py','index.html')
VERSION=ROOT/'installed-version.txt'
PENDING=ROOT/'pending-update'
def current():
    return VERSION.read_text().strip() if VERSION.exists() else '0.5.0'
def version(s):
    if not isinstance(s,str) or not re.fullmatch(r'[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}',s):raise ValueError('Invalid version')
    return tuple(map(int,s.split('.')))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError('Unexpected update redirect')
def fetch(relative,limit):
    req=urllib.request.Request(CHANNEL+relative,headers={'User-Agent':'NEXUS-AI-Updater','Cache-Control':'no-cache'})
    with urllib.request.build_opener(NoRedirect()).open(req,timeout=12) as r:
        data=r.read(limit+1)
    if len(data)>limit:raise ValueError('Update exceeds size limit')
    return data
def validate_manifest(m):
    v=m['version'];version(v)
    if set(m['sha256'])!=set(NAMES) or not all(re.fullmatch(r'[a-f0-9]{64}',x) for x in m['sha256'].values()):raise ValueError('Invalid update file list')
    if not isinstance(m.get('notes',''),str):raise ValueError('Invalid notes')
    return m
def check():
    m=validate_manifest(json.loads(fetch('manifest.json',16000)))
    pending=''
    if (PENDING/'manifest.json').exists():
        try:pending=validate_manifest(json.loads((PENDING/'manifest.json').read_text()))['version']
        except Exception:pass
    return {'current':current(),'latest':m['version'],'available':version(m['version'])>version(current()),'notes':m.get('notes','')[:2000],'pending':pending}
def verify(m,name,data):
    if hashlib.sha256(data).hexdigest()!=m['sha256'][name]:raise ValueError('Update hash mismatch: '+name)
    if name=='nexus.py':compile(data,name,'exec')
    elif b'<!doctype html>' not in data.lower()[:200]:raise ValueError('Invalid HTML')
def stage(expected):
    m=validate_manifest(json.loads(fetch('manifest.json',16000)))
    if m['version']!=expected or version(expected)<=version(current()):raise ValueError('Update changed. Check again.')
    tmp=Path(tempfile.mkdtemp(prefix='nexus-update-',dir=ROOT))
    try:
        for name in NAMES:
            data=fetch('versions/'+expected+'/'+name,2000000)
            verify(m,name,data)
            (tmp/name).write_bytes(data)
        (tmp/'manifest.json').write_text(json.dumps(m),encoding='utf-8')
        if PENDING.exists():shutil.rmtree(PENDING)
        tmp.rename(PENDING)
    finally:
        if tmp.exists():shutil.rmtree(tmp)
    return {'pending':expected}
def apply_pending():
    if not PENDING.exists():return
    # Do not replace files if the application is already running.
    with socket.socket() as s:
        try:s.bind(('127.0.0.1',8765))
        except OSError:raise RuntimeError('Close the running NEXUS AI before applying an update')
    m=validate_manifest(json.loads((PENDING/'manifest.json').read_text()))
    if version(m['version'])<=version(current()):raise ValueError('Pending version is not newer')
    for name in NAMES:verify(m,name,(PENDING/name).read_bytes())
    backup=ROOT/'update-backups'/current()
    backup.mkdir(parents=True,exist_ok=True)
    for name in NAMES:shutil.copy2(ROOT/name,backup/name)
    old_version=current()
    try:
        for name in NAMES:
            p=ROOT/(name+'.update-tmp')
            shutil.copy2(PENDING/name,p);os.replace(p,ROOT/name)
        p=ROOT/'installed-version.tmp';p.write_text(m['version']);os.replace(p,VERSION)
    except Exception:
        for name in NAMES:shutil.copy2(backup/name,ROOT/name)
        VERSION.write_text(old_version)
        raise
    shutil.rmtree(PENDING)
    print('Update installed: '+m['version'],flush=True)
if __name__=='__main__':
    try:apply_pending()
    except Exception as e:print('Update not installed: '+str(e),flush=True);raise SystemExit(1)
