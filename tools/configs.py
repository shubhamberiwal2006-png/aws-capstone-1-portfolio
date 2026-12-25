"""Render AWS JSON locally. This program never connects to AWS."""
import re, json, argparse
from pathlib import Path
root=Path(__file__).resolve().parent.parent
def configs(account,site,logs,audit):
    base='arn:aws:s3:::'
    trail=f'arn:aws:cloudtrail:us-east-1:{account}:trail/portfolio-audit-trail'
    topic=f'arn:aws:sns:us-east-1:{account}:portfolio-alerts'
    def policy(*statements):
        return dict(Version='2012-10-17',Statement=statements)
    def allow(sid,service,op,res,cond=None):
        r=dict(Sid=sid,Effect='Allow',Principal={'Service':service} if service else '*',Action='s3:'+op,Resource=base+res)
        if cond: r['Condition']=cond
        return r
    c={'StringEquals':{'aws:SourceArn':trail}}
    t='cloudtrail.amazonaws.com'
    def selector(name,filters):
        return dict(Name=name,FieldSelectors=[dict(Field=k,**{op:[v]}) for k,op,v in filters])
    m=selector('Management events',[('eventCategory','Equals','Management')])
    data=selector('Portfolio object uploads',[('eventCategory','Equals','Data'),('resources.type','Equals','AWS::S3::Object'),('resources.ARN','StartsWith',base+site+'/'),('eventName','Equals','PutObject')])
    def alarm(name,ns,metric,stat,period,threshold,dims):
        return dict(AlarmName=name,ActionsEnabled=True,AlarmActions=[topic],Namespace=ns,MetricName=metric,Dimensions=[dict(Name=k,Value=v) for k,v in dims.items()],Statistic=stat,Period=period,EvaluationPeriods=1,DatapointsToAlarm=1,Threshold=threshold,ComparisonOperator='GreaterThanThreshold',TreatMissingData='missing')
    def widget(x,title,metric,kind):
        return dict(type='metric',x=x,y=0,width=12,height=5,properties=dict(title=title,region='us-east-1',view='singleValue',period=86400,stat='Average',setPeriodToTimeRange=False,metrics=[['AWS/S3',metric,'BucketName',site,'StorageType',kind]]))
    bill='billing-safety-alarm'
    size='portfolio-size-alarm'
    arns=[f'arn:aws:cloudwatch:us-east-1:{account}:alarm:{n}' for n in [bill,size]]
    return {
      'site-read':policy(allow('PortfolioPublicRead',None,'GetObject',site+'/*')),
      'site-read-update':policy(allow('PortfolioPublicReadV2',None,'GetObject',site+'/*')),
      'website':dict(IndexDocument={'Suffix':'index.html'},ErrorDocument={'Key':'error.html'}),
      'site-bucket-block':dict(BlockPublicAcls=True,IgnorePublicAcls=True,BlockPublicPolicy=False,RestrictPublicBuckets=False),
      'versioning':dict(Status='Enabled'),
      'access-log-delivery':policy(allow('AllowAccessLogDelivery','logging.s3.amazonaws.com','PutObject',logs+'/access/*',{'ArnLike':{'aws:SourceArn':base+site},'StringEquals':{'aws:SourceAccount':account}})),
      'access-logging':dict(LoggingEnabled=dict(TargetBucket=logs,TargetPrefix='access/')),
      'trail-delivery':policy(allow('TrailAclCheck',t,'GetBucketAcl',audit,c),allow('TrailWrite',t,'PutObject',audit+'/AWSLogs/'+account+'/*',{'StringEquals':{'aws:SourceArn':trail,'s3:x-amz-acl':'bucket-owner-full-control'}})),
      'trail-selectors':[m,data],
      'billing-safety-alarm':alarm(bill,'AWS/Billing','EstimatedCharges','Maximum',21600,5,dict(Currency='USD')),
      'portfolio-size-alarm':alarm(size,'AWS/S3','BucketSizeBytes','Average',86400,50000000,dict(BucketName=site,StorageType='StandardStorage')),
      'portfolio-dashboard':dict(start='-P3D',periodOverride='inherit',widgets=[widget(0,'Standard storage in bytes','BucketSizeBytes','StandardStorage'),widget(12,'Objects across storage types','NumberOfObjects','AllStorageTypes'),dict(type='alarm',x=0,y=5,width=24,height=5,properties=dict(title='Portfolio alarms',alarms=arns))])
    }
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    a=p.add_mutually_exclusive_group(required=True)
    a.add_argument('--account', help='Verified 12-digit AWS account ID. Use locally only.')
    a.add_argument('--examples', action='store_true',help='Recreate example templates with ACCOUNT_ID placeholders.')
    p.add_argument('--site',default='portfolio-shubham-beriwal-2024')
    p.add_argument('--logs',default='portfolio-logs-shubham-beriwal')
    p.add_argument('--audit',default='portfolio-cloudtrail-shubham-beriwal')
    args=p.parse_args()
    names=[args.site,args.logs,args.audit]
    if not args.examples and not re.fullmatch('[0-9]{12}',args.account):p.error('Invalid account ID')
    if len(set(names))<3 or any(not re.fullmatch('[a-z0-9][a-z0-9-]{1,61}[a-z0-9]',x) for x in names):p.error('Use three distinct lowercase bucket names with hyphens, no dots.')
    folder=root/('policies' if args.examples else 'project/rendered')
    folder.mkdir(parents=True,exist_ok=True)
    outputs={folder/(name+'.json'):json.dumps(v,indent=2)+'\n' for name,v in configs(args.account or 'ACCOUNT_ID',*names).items()}
    if any(f.exists() and f.read_text()!=s for f,s in outputs.items()):p.error('Conflicting files. Preserve prior versions before changing settings.')
    for f,s in outputs.items():
        if not f.exists():f.write_text(s, encoding='utf-8')
    print('Local JSON files checked:',len(outputs))
