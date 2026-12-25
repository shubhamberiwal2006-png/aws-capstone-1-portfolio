"""Read a local .json.gz CloudTrail log. Show only selected fields from the project event."""
import argparse,json,gzip,re,hashlib
from pathlib import Path
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('log', type=Path)
p.add_argument('--account',required=True)
p.add_argument('--site',default='portfolio-shubham-beriwal-2024')
p.add_argument('--event',choices=['PutObject','PutBucketPolicy'],default='PutObject')
p.add_argument('--key',default='audit-check.txt')
a=p.parse_args()
if not re.fullmatch('[0-9]{12}',a.account): p.error('Supply the verified account ID.')
found=0
with gzip.open(a.log,'rt',encoding='utf-8') as src:
    raw=src.read(32*1024*1024+1)
    if len(raw)>32*1024*1024: p.error('Large file. Process offline in bounded chunks.')
    for e in json.loads(raw)['Records']:
        r=e.get('requestParameters') or {}
        who=e.get('userIdentity') or {}
        if not (e.get('eventName')==a.event and e.get('eventSource')=='s3.amazonaws.com' and e.get('awsRegion')=='us-east-1' and not e.get('errorCode') and r.get('bucketName')==a.site and who.get('arn')=='arn:aws:iam::'+a.account+':user/portfolio-admin'):continue
        if a.event=='PutObject' and r.get('key')!=a.key:continue
        print(json.dumps(dict({k:e.get(k) for k in ('eventTime','eventName','eventID','awsRegion','eventSource','eventCategory')},userIdentity={k:who[k] for k in ('type','arn','accountId','userName') if k in who},requestParameters={k:r[k] for k in ('bucketName','key') if k in r}),indent=2))
        found+=1
if not found: raise SystemExit('No matching successful event in this log.')
print('SHA256 of source log:',hashlib.sha256(a.log.read_bytes()).hexdigest())
