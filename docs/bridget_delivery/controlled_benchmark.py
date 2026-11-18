"""Reproduce a controlled ~100 MB HTTP/SMTP PNG extraction benchmark.
Usage: python controlled_benchmark.py --source PATH_TO_REPOSITORY --out OUTPUT_DIR
No network traffic is sent. No detection accuracy claim is made.
"""
import argparse,io,json,hashlib,os,platform,sys,time,statistics,csv
from pathlib import Path
p=argparse.ArgumentParser(); p.add_argument('--source',required=True); p.add_argument('--out',required=True); a=p.parse_args()
source=Path(a.source).resolve(); out=Path(a.out).resolve(); out.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(source/'src'))
import numpy as np
from PIL import Image
from netsteg.demo.capture import Capture,http_get,smtp_send
from netsteg.workflows import benchmark
from netsteg.extraction.artifacts import extract_pngs
import tempfile
scratch=out/'scratch'; scratch.mkdir(exist_ok=True); tempfile.tempdir=str(scratch)
cap=Capture(start_ts=1794830400.0); rng=np.random.default_rng(20261116)
truth=[]; size=24; idx=0
while size<100_000_000:
    pixels=rng.integers(0,256,size=(256,256,3),dtype=np.uint8)
    buf=io.BytesIO(); Image.fromarray(pixels).save(buf,format='PNG'); body=buf.getvalue()
    before=len(cap.frames); name=f'controlled_{idx:04d}.png'
    if idx%4==3:
        smtp_send(cap,'10.20.0.114','10.20.0.25','analyst@lab.example','recipient@lab.example',f'Controlled {idx}','Generated benchmark attachment.',[(name,body)]); proto='smtp'
    else:
        http_get(cap,'10.20.0.114','203.0.113.10','benchmark.example',f'/images/{name}',body); proto='http'
    size+=sum(16+len(frame) for _,frame in cap.frames[before:])
    truth.append({'filename':name,'protocol':proto,'sha256':hashlib.sha256(body).hexdigest(),'size_bytes':len(body)})
    idx+=1
pcap=cap.write(out/'controlled-100MB.pcap'); frames=len(cap.frames); del cap
(out/'ground-truth.json').write_text(json.dumps(truth,indent=2))
print(f'Generated {pcap.stat().st_size} bytes, {frames} packets, {len(truth)} images',flush=True)
start=time.perf_counter(); recovered=extract_pngs(pcap,out/'validation'); validation_seconds=time.perf_counter()-start
expected=sorted(r['sha256'] for r in truth); actual=sorted(r['sha256'] for r in recovered)
if expected!=actual or any(r['status']!='complete' for r in recovered): raise RuntimeError('Recovery validation failed')
print('Validated exact recovery of every PNG',flush=True)
benchmark(pcap,out/'benchmark.json',repeats=5)
r=json.loads((out/'benchmark.json').read_text())
r['scope']='HTTP/SMTP/FTP/SMB extraction and fallback carving, PNG validation, SHA-256 hashing and disk writes; no detection/scoring'
r.update({'workload':'Controlled generated HTTP (75%) and SMTP (25%) PNG transfers; seeded random 256x256 RGB pixels; no live network capture','seed':20261116,'image_count':len(truth),'packet_count':frames,'protocol_counts':{k:sum(x['protocol']==k for x in truth) for k in ['http','smtp']},'recovery_verified':True,'validation_seconds':validation_seconds,'validation_is_warmup':True,'logical_cpu_count':os.cpu_count(),'processor':os.environ.get('PROCESSOR_IDENTIFIER',platform.processor()),'source_archive_sha256':'fd1d9d3bd4ed206f31aae8f0bf9f10a3326ca5db39671460b882542203fd6f64','source_commit':'aa0b616 (main observed 16 November 2026)','limitations':['Generated workload, not representative of real incident traffic','Uniform image dimensions and random pixels; no gzip/chunked traffic, retransmissions or packet loss','Extraction only; detection, model training, scoring and reporting excluded','Warm-cache runs after validation; cache not flushed','RAM/storage hardware not available through restricted system query']})
(out/'benchmark.json').write_text(json.dumps(r,indent=2))
with (out/'timings.csv').open('w',newline='') as f:
    w=csv.writer(f); w.writerow(['run','seconds','seconds_per_100_MB']); w.writerows((i+1,t,t*100_000_000/r['size_bytes']) for i,t in enumerate(r['seconds']))
print(json.dumps(r,indent=2),flush=True)
