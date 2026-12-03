#!/usr/bin/env python3
"""Zapis 4 publicznych migawek GTFS-RT ZTM Poznań i odpowiadającej paczki GTFS."""
import argparse
from collections import Counter, defaultdict
import csv
from datetime import date, datetime, time as clocktime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from uuid import uuid4
import zipfile
from zoneinfo import ZoneInfo

STATIC='https://www.ztm.poznan.pl/pl/dla-deweloperow/getGTFSFile'
LIVE='https://www.ztm.poznan.pl/pl/dla-deweloperow/getGtfsRtFile?file=trip_updates.pb'
ZONE=ZoneInfo('Europe/Warsaw')
STOPS={'MILO42','ROSR46','RRAT73'}
DAYS=('monday','tuesday','wednesday','thursday','friday','saturday','sunday')
CURL='/usr/bin/curl'
HEADERS={'User-Agent':'P1-C83T-Transit-Research/2.0','Accept':'application/octet-stream',
         'Content-Type':'application/x-www-form-urlencoded','Accept-Encoding':'identity'}

def sha(data):
    return hashlib.sha256(data).hexdigest()

def save(path,obj):
    path.write_text(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+'\n')

class TransferError(Exception):
    def __init__(self,kind,message,http=None):
        super().__init__(message)
        self.kind=kind
        self.http=http


class SourcesFailed(Exception):
    def __init__(self,attempts):
        self.attempts=attempts
        super().__init__(' | '.join(a['client']+': '+a['kind']+' '+a['detail'] for a in attempts))


def https_url(url):
    if urllib.parse.urlsplit(url).scheme!='https':
        raise TransferError('REDIRECT_PROTOCOL','Oczekiwano HTTPS')
    return url


class HttpsRedirect(urllib.request.HTTPRedirectHandler):
    max_redirections=5

    def redirect_request(self,req,fp,code,msg,headers,newurl):
        return super().redirect_request(req,fp,code,msg,headers,https_url(newurl))


def python_get(url,cap):
    opener=urllib.request.build_opener(HttpsRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(urllib.request.Request(https_url(url),headers=HEADERS),timeout=40) as response:
            return response.read(cap+1),response.status,https_url(response.geturl())
    except urllib.error.HTTPError as exc:
        try:
            raise TransferError('HTTP',str(exc),exc.code) from exc
        finally:
            exc.close()
    except (urllib.error.URLError,OSError) as exc:
        cause=getattr(exc,'reason',exc)
        kind='TLS_CERTIFICATE' if isinstance(cause,ssl.SSLCertVerificationError) else 'NETWORK'
        raise TransferError(kind,str(cause)) from exc


def curl_get(url,cap):
    # -q is first so user-specific curl startup options cannot change this transfer.
    marker='C83T_META_R002'
    fmt='%{stderr}\\n'+marker+'\\t%{http_code}\\t%{url_effective}\\n'
    args=[CURL,'-q','--silent','--show-error','--fail','--location','--max-redirs','5',
          '--proto','=https','--proto-redir','=https','--connect-timeout','12','--max-time','40',
          '--max-filesize',str(cap),'--write-out',fmt]
    for key,val in HEADERS.items():
        args.extend(['--header',key+': '+val])
    args.extend(['--url',https_url(url)])
    try:
        with tempfile.TemporaryFile() as diag:
            with subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=diag) as proc:
                try:
                    data=proc.stdout.read(cap+1)
                    if len(data)>cap:
                        raise TransferError('SIZE_LIMIT','Przekroczony limit danych')
                    rc=proc.wait(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()
            diag.seek(0)
            lines=diag.read(8192).decode('utf-8','replace').splitlines()
    except (FileNotFoundError,PermissionError) as exc:
        raise TransferError('CLIENT_UNAVAILABLE',str(exc)) from exc
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise TransferError('NETWORK',str(exc)) from exc
    parts=next((line.split('\t',2) for line in reversed(lines) if line.startswith(marker+'\t')),[])
    http=int(parts[1]) if len(parts)==3 and parts[1].isascii() and parts[1].isdigit() and int(parts[1]) else None
    if rc:
        if rc in (51,60,77,83,90,91):kind='TLS_CERTIFICATE'
        elif rc==22:kind='HTTP'
        elif rc==63:kind='SIZE_LIMIT'
        elif rc==1:kind='REDIRECT_PROTOCOL'
        elif rc in (2,4):kind='CLIENT_UNAVAILABLE'
        else:kind='NETWORK'
        detail=' '.join(line for line in lines if line and not line.startswith(marker))
        raise TransferError(kind,('curl '+str(rc)+' '+detail)[:500],http)
    if http is None or len(parts)!=3:
        raise TransferError('CLIENT_UNAVAILABLE','Brak metadanych HTTP w tej wersji curl')
    return data,http,https_url(parts[2])


def fetch(url,cap):
    python=('python-urllib',python_get)
    native=('/usr/bin/curl',curl_get)
    clients=(native,python) if platform.system()=='Darwin' else (python,native)
    attempts=[]
    for name,client in clients:
        try:
            data,status,final_url=client(url,cap)
            if status!=200:raise TransferError('HTTP','HTTP '+str(status),status)
            if not data or len(data)>cap:raise TransferError('SIZE_LIMIT','Pusta lub zbyt duża odpowiedź')
            attempts.append({'client':name,'http':status,'kind':'OK'})
            return data,{'url':final_url,'http':status,'bytes':len(data),'sha256':sha(data),
                         'received_utc':int(time.time()),'client':name,'attempts':attempts}
        except TransferError as exc:
            attempts.append({'client':name,'kind':exc.kind,'http':exc.http,'detail':str(exc)[:500]})
            if exc.kind not in ('TLS_CERTIFICATE','CLIENT_UNAVAILABLE','NETWORK'):
                break
    raise SourcesFailed(attempts)


def record_error(record,exc):
    record['error']=str(exc)[:1200]
    if isinstance(exc,SourcesFailed):
        record['attempts']=exc.attempts
        kinds={a['kind'] for a in exc.attempts}
        if 'TLS_CERTIFICATE' in kinds and kinds<= {'TLS_CERTIFICATE','CLIENT_UNAVAILABLE'}:
            record['kind']='TLS_CERTIFICATE'
        else:
            record['kind']=exc.attempts[-1]['kind']
    else:
        record['kind']='FORMAT_OR_CONTENT'

def varint(data, pos):
    n=0
    for i in range(10):
        if pos>=len(data):raise ValueError('Ucięty varint')
        b=data[pos]; pos+=1
        if i==9 and b>1:raise ValueError('Przekroczony zakres uint64')
        n|=(b&127)<<(7*i)
        if b<128:return n,pos
    raise ValueError('Niepoprawny varint')

def fields(data):
    out=defaultdict(list)
    p=0
    while p<len(data):
        key,p=varint(data,p)
        number,typ=key>>3,key&7
        if not number:raise ValueError('Puste pole protobuf')
        if typ==0:
            v,p=varint(data,p)
        elif typ in (1,2,5):
            if typ==2:n,p=varint(data,p)
            else:n=8 if typ==1 else 4
            if n>len(data)-p:raise ValueError('Ucięte pole protobuf')
            v=data[p:p+n];p+=n
        else:raise ValueError('Nieobsługiwany typ pola protobuf')
        out[number].append(v)
    return out

def one(msg,n,default=None):
    vals=msg.get(n,[])
    if len(vals)>1:raise ValueError('Powtórzone pole pojedyncze')
    return vals[0] if vals else default

def string(msg,n):
    return one(msg,n,b'').decode('utf-8')

def signed32(n):
    return (n+2**31)%2**32-2**31

def sec_of_day(time_text):
    if not time_text:return None
    h,m,s=map(int,time_text.split(':'))
    if h<0 or not 0<=m<60 or not 0<=s<60:raise ValueError('Niepoprawna godzina GTFS')
    return h*3600+m*60+s

def service_epoch(day, seconds):
    # GTFS time is measured from local noon minus 12 elapsed hours, including DST transition days.
    noon=datetime.combine(day,clocktime(12),tzinfo=ZONE)
    return int(noon.timestamp())-43200+seconds

class Catalog:
    def __init__(self,data):
        self.records=defaultdict(dict)
        self.services={}
        self.exceptions={}
        self.trips={}
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names={Path(n).name:n for n in archive.namelist() if n.endswith('.txt')}
            def rows(file):
                with archive.open(names[file]) as raw, io.TextIOWrapper(raw,encoding='utf-8-sig',newline='') as txt:
                    yield from csv.DictReader(txt)
            agencies={r['agency_timezone'] for r in rows('agency.txt')}
            if agencies!={'Europe/Warsaw'}:raise ValueError('Inna strefa czasowa GTFS '+str(agencies))
            routes={r['route_id']:r['route_short_name'].strip() for r in rows('routes.txt')}
            stops={r['stop_id']:(r.get('stop_code','').strip() if r.get('stop_code','').strip() in STOPS else r['stop_id']) for r in rows('stops.txt')}
            self.trips={r['trip_id']:(routes.get(r['route_id']),r['service_id'],r['route_id'])
                        for r in rows('trips.txt') if routes.get(r['route_id']) in ('6','8')}
            if 'calendar.txt' in names:
                for r in rows('calendar.txt'):
                    self.services[r['service_id']]=(r['start_date'],r['end_date'],tuple(r[d]=='1' for d in DAYS))
            if 'calendar_dates.txt' in names:
                for r in rows('calendar_dates.txt'):
                    self.exceptions[(r['service_id'],r['date'])]=r['exception_type']=='1'
            for r in rows('stop_times.txt'):
                t=r['trip_id']
                if t not in self.trips or stops.get(r['stop_id']) not in STOPS:continue
                seq=int(r['stop_sequence'])
                self.records[t][seq]=(r['stop_id'],stops[r['stop_id']],sec_of_day(r['arrival_time']),sec_of_day(r['departure_time']))
        # Use trips visiting both required platforms in the published direction.
        selected={}
        for trip,points in self.records.items():
            required=('MILO42','ROSR46') if self.trips[trip][0]=='8' else ('ROSR46','RRAT73')
            pairs=[(i,j) for i,x in points.items() for j,y in points.items()
                   if i<j and (x[1],y[1])==required]
            if len(pairs)==1:
                i,j=pairs[0];selected[trip]={i:points[i],j:points[j]}
        self.records=selected
        self.counts={'trips_on_lines':len(self.trips),'trips_in_corridor_direction':len(self.records),
                     'recognized_stop_codes':sorted({rec[1] for stops in self.records.values() for rec in stops.values()})}

    def active(self,service,day):
        ymd=day.strftime('%Y%m%d')
        if (service,ymd) in self.exceptions:return self.exceptions[service,ymd]
        r=self.services.get(service)
        return bool(r and r[0]<=ymd<=r[1] and r[2][day.weekday()])

    def identify(self,trip,seq,sid):
        stops=self.records.get(trip,{})
        if seq is not None:
            hit=stops.get(seq)
            return hit if hit and (not sid or hit[0]==sid) else None
        hits=[i for i in stops.values() if sid and i[0]==sid]
        return hits[0] if len(hits)==1 else None

    def day_for(self,service,declared,seconds,seen):
        if declared:
            day=datetime.strptime(declared,'%Y%m%d').date()
            return day if self.active(service,day) else None
        today=datetime.fromtimestamp(seen,ZONE).date()
        candidates=[]
        for shift in (-2,-1,0,1):
            day=today+timedelta(days=shift)
            if self.active(service,day) and -3600<=service_epoch(day,seconds)-seen<=14400:
                candidates.append(day)
        return candidates[0] if len(candidates)==1 else None

def decode(data,catalog,seen):
    feed=fields(data)
    h=fields(one(feed,1,b''))
    version=string(h,1)
    if version not in ('1.0','2.0'):raise ValueError('Nieznana wersja GTFS-RT '+version)
    stamp=one(h,3)
    if type(stamp) is not int or not stamp:raise ValueError('Brak czasu nagłówka')
    age=seen-stamp
    incr=one(h,2,0)
    current=-30<=age<=180 and incr==0
    stats=Counter()
    events={}
    ids=set()
    for ent in feed.get(2,[]):
        e=fields(ent)
        eid=string(e,1)
        if not eid or eid in ids:raise ValueError('Brak lub duplikat ID encji')
        ids.add(eid)
        if one(e,2,0) or not one(e,3):continue
        stats['trip_updates']+=1
        u=fields(one(e,3)); desc=fields(one(u,1,b'')); trip=string(desc,1)
        if not catalog or trip not in catalog.records:continue
        route,service,route_id=catalog.trips[trip]
        if string(desc,5) not in ('',route_id) or one(desc,4,0)!=0:continue
        stats['scheduled_updates_lines_6_8']+=1
        ustamp=one(u,4)
        if ustamp is not None and not -30<=seen-ustamp<=180:
            stats['stale_trip_updates']+=1;continue
        sd=string(desc,3)
        sequence_counts=Counter()
        for raw in u.get(2,[]):
            st=fields(raw)
            if one(st,5,0)!=0:continue
            hit=catalog.identify(trip,one(st,1),string(st,4))
            if not hit:continue
            sid,code,arr,dep=hit
            for typ,sched,tag in [('arrival',arr,2),('departure',dep,3)]:
                if sched is None or not one(st,tag):continue
                ev=fields(one(st,tag))
                day=catalog.day_for(service,sd,sched,seen)
                if day is None:continue
                eta=one(ev,2)
                if eta is None and one(ev,1) is not None:eta=service_epoch(day,sched)+signed32(one(ev,1))
                if eta is None:continue
                # Count only near-term future predictions, never label them as observed arrivals.
                if not seen-60<=eta<=seen+4*3600:continue
                key=(trip,day.isoformat(),route,code,sid,typ,str(sched))
                sequence_counts[key]+=1
                if sequence_counts[key]>1 or key in events:raise ValueError('Niejednoznaczna prognoza przystankowa')
                events[key]=eta
    return {'header_utc':stamp,'header_age_s':age,'feed_version':version,'incrementality':incr,
            'fresh_full_feed':current,'entities':len(ids),'counts':dict(stats),'joined_predictions':len(events)},events

def selftest():
    # Encode a small independent fixture with one actual update of an existing static trip.
    def vi(n):
        b=bytearray()
        while n>127:b.append(128|(n&127));n>>=7
        b.append(n);return bytes(b)
    def wire(i,x):
        if isinstance(x,int):return vi(i<<3)+vi(x)
        return vi(i<<3|2)+vi(len(x))+x
    sample=io.BytesIO()
    with zipfile.ZipFile(sample,'w') as z:
        for file,txt in {'agency':'agency_timezone\nEurope/Warsaw','routes':'route_id,route_short_name\nr8,8',
               'stops':'stop_id,stop_code\nx,MILO42\ny,ROSR46','trips':'trip_id,service_id,route_id\nt,s,r8',
               'calendar_dates':'service_id,date,exception_type\ns,20261118,1',
               'stop_times':'trip_id,stop_sequence,stop_id,arrival_time,departure_time\nt,7,x,08:00:00,08:00:00\nt,8,y,08:07:00,08:07:00'}.items():
            z.writestr(file+'.txt',txt+'\n')
    c=Catalog(sample.getvalue()); stamp=service_epoch(date(2026,11,18),8*3600)
    desc=wire(1,b't')+wire(3,b'20261118')
    def msg(sec,stop=b'x'):
        upd=wire(1,7)+wire(4,stop)+wire(3,wire(1,sec))
        return wire(1,wire(1,b'2.0')+wire(3,stamp))+wire(2,wire(1,b'e')+wire(3,wire(1,desc)+wire(2,upd)))
    a,ev=decode(msg(20),c,stamp)
    assert a['fresh_full_feed'] and len(ev)==1 and list(ev.values())==[stamp+20]
    assert decode(msg(40),c,stamp)[1].keys()==ev.keys() and decode(msg(40),c,stamp)[1]!=ev
    assert not decode(msg(40),c,stamp+300)[0]['fresh_full_feed']
    assert not decode(msg(20,b'wrong'),c,stamp)[1]
    assert not c.day_for('s','20261119',8*3600,stamp)
    assert signed32(2**64-5)==-5
    assert c.day_for('s','',8*3600,stamp)==date(2026,11,18)
    try:fields(b'\x12\x03x')
    except ValueError:pass
    else:raise AssertionError('truncated input')
    print('C83T_COLLECTOR_SELFTEST=PASS')

def collect(folder):
    prefix='P1_C83T_ZTM_R002_'+datetime.now(ZONE).strftime('%Y%m%d_%H%M%S')+'_'+uuid4().hex[:8]
    folder.mkdir(parents=True,exist_ok=True)
    destination=folder/(prefix+'.zip')
    with tempfile.TemporaryDirectory(prefix='.p1_c83t_',dir=folder) as td:
        out=Path(td)
        report={'scope':'Zapis danych do późniejszego odtworzenia, bez wyniku przewagi P1.',
                'collector':'C83T_R002','static_url':STATIC,'live_url':LIVE,'snapshots':[]}
        catalog=None
        print('Pobieram rozkład GTFS z ZTM.',flush=True)
        try:
            raw,meta=fetch(STATIC,100*1024*1024)
            (out/'GTFS.zip').write_bytes(raw)
            report['static_download']=meta
            catalog=Catalog(raw);report['static']={**meta,**catalog.counts}
            print('GTFS pobrany przez '+meta['client']+'.',flush=True)
        except Exception as ex:
            failure={}
            record_error(failure,ex)
            report['static_failure']=failure
            report['static_error']=failure['error']
            print('Rozkład: '+failure['kind']+' '+failure['error'],flush=True)
        all_changes=Counter()
        seen_times=set()
        both_line_headers=0
        seen_values={}
        for seq in range(1,5):
            if seq>1:time.sleep(60)
            print('Migawka',seq,'z 4',flush=True)
            rec={'sample':seq}
            try:
                raw,meta=fetch(LIVE,24*1024*1024)
                (out/('RT_%02d.pb'%seq)).write_bytes(raw)
                rec.update(meta)
                detail,events=decode(raw,catalog,meta['received_utc'])
                rec.update(detail)
                if detail['fresh_full_feed'] and (not seen_times or detail['header_utc']>max(seen_times)):
                    seen_times.add(detail['header_utc'])
                    if {key[2] for key in events}=={'6','8'}:both_line_headers+=1
                    for key,val in events.items():
                        if key in seen_values and seen_values[key]!=val:all_changes[key[2]]+=1
                        seen_values[key]=val
            except Exception as ex:
                record_error(rec,ex)
                print('Prognozy: '+rec['kind']+' '+rec['error'],flush=True)
            report['snapshots'].append(rec)
            if seq==1 and catalog is None and 'bytes' not in rec:break
        report['distinct_ordered_fresh_headers']=len(seen_times)
        report['fresh_headers_with_both_lines']=both_line_headers
        report['changed_predictions_by_line']=dict(all_changes)
        report['unique_matched_events_by_line']=dict(Counter(k[2] for k in seen_values))
        static_failure=report.get('static_failure',{})
        errors=[static_failure,*report['snapshots']]
        if all(r.get('kind')=='TLS_CERTIFICATE' for r in errors):
            status='BLAD_WERYFIKACJI_CERTYFIKATU_TLS'
        elif all(r.get('kind')=='HTTP' and r['attempts'][-1]['http']==403 for r in errors):
            status='ODMOWA_HTTP_403'
        elif not catalog:
            status='BRAK_ZWERYFIKOWANEGO_ROZKLADU'
        elif len(seen_times)<2:
            status='BRAK_DWOCH_SWIEZYCH_MIGAWEK'
        elif both_line_headers<2:
            status='NIEPELNE_POKRYCIE_BADANYCH_LINII'
        elif not all_changes:
            status='BRAK_ZMIANY_WSPOLNEJ_PROGNOZY'
        else:
            status='ZAPISANO_ZMIANE_PROGNOZY_DO_ANALIZY'
        report['status']=status
        save(out/'ODBIOR.json',report)
        files=sorted(p for p in out.iterdir() if p.is_file())
        manifest={p.name:sha(p.read_bytes()) for p in files}
        save(out/'SHA256.json',manifest)
        temp=out/'result.zip'
        with zipfile.ZipFile(temp,'x',compression=zipfile.ZIP_DEFLATED) as z:
            for p in files+[out/'SHA256.json']:z.write(p,p.name)
        with zipfile.ZipFile(temp) as z:
            assert z.testzip() is None and all(sha(z.read(n))==v for n,v in manifest.items())
        # Publish only complete files; name is unique even for same-second captures.
        os.link(temp,destination)
    print('C83T_ZTM='+status+'\nC83T_PLIK='+str(destination),flush=True)
    if platform.system()=='Darwin':
        subprocess.run(['/usr/bin/open','-R',str(destination)],check=False)
    return 0 if status=='ZAPISANO_ZMIANE_PROGNOZY_DO_ANALIZY' else 2

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--self-test',action='store_true')
    p.add_argument('--output',type=Path,default=Path.home()/'implementacja_p1'/'do_odeslania')
    a=p.parse_args()
    if a.self_test:selftest()
    else:raise SystemExit(collect(a.output))
