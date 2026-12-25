"""Offline regression checks for the supplied portfolio and policy examples."""
import json
from pathlib import Path
from html.parser import HTMLParser
from configs import configs
root = Path(__file__).resolve().parents[1]
class Links(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids, self.links = [], []
        self.feed(path.read_text(encoding="utf8"))
        self.close()
        assert len(self.ids) == len(set(self.ids))
        for link in self.links:
            assert link == "/" or link == "https://github.com/shubhamberiwal2006-png" or (link.startswith("#") and link[1:] in self.ids)
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        assert tag not in ("script","form","iframe") and "src" not in a
        if "id" in a: self.ids.append(a["id"])
        if "href" in a: self.links.append(a["href"])
for i in (1,2):
    file = root / f"site/v{i}/index.html"
    html = file.read_text(encoding="utf8")
    assert f"Portfolio v{i}" in html and html.count('class="badge"') == 7+i
    assert ('>SNS</span>' in html) == (i == 2)
    assert "#contact" in Links(file).links
    print(file.relative_to(root), file.stat().st_size, "bytes, anchors and badges passed")
error = root / "site/error.html"
assert "404" in error.read_text() and Links(error).links == ["/"]
print("error.html",error.stat().st_size,"bytes, 404 and home link passed")
site = "portfolio-shubham-beriwal-2024"
p = {f.stem:json.loads(f.read_text()) for f in (root/"policies").glob("*.json")}
assert len(p)==12 and p == json.loads(json.dumps(configs("ACCOUNT_ID",site,"portfolio-logs-shubham-beriwal","portfolio-cloudtrail-shubham-beriwal")))
s,t = (p[k]["Statement"][0].copy() for k in ("site-read","site-read-update"))
assert s.pop("Sid") != t.pop("Sid") and s==t==dict(Effect="Allow",Action="s3:GetObject",Principal="*",Resource="arn:aws:s3:::"+site+"/*")
for name,period,value in [("billing-safety-alarm",21600,5),("portfolio-size-alarm",86400,50000000)]:
    a=p[name]
    assert (a["Period"],a["Threshold"],a["ComparisonOperator"],a["TreatMissingData"])==(period,value,"GreaterThanThreshold","missing")
    assert a["AlarmActions"]==["arn:aws:sns:us-east-1:ACCOUNT_ID:portfolio-alerts"]
w=p["portfolio-dashboard"]["widgets"]
assert [x["type"] for x in w]==["metric","metric","alarm"] and len(w[-1]["properties"]["alarms"])==2
assert [x["properties"]["metrics"][0][-1] for x in w[:2]]==["StandardStorage","AllStorageTypes"]
assert p["trail-selectors"][1]["FieldSelectors"][-1]==dict(Field="eventName",Equals=["PutObject"])
print("12 JSON examples match renderer. Read scope, alarms, widgets and upload selector passed.")
