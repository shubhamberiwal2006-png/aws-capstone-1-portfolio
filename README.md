# Static portfolio for Amazon S3

This source package contains two revisions of a static portfolio, a custom error page and example configuration files for us-east-1. It makes no deployment claims.

## Preview and test

Run `python3 tools/check.py` from the repository root with Python 3.10 or newer. The checks work offline. Open each index file directly for a quick preview. To test root links locally, serve a directory containing one index.html and error.html at the root.

The first version has eight AWS badges. The second adds SNS and changes the revision label. A versioning test uses the same index.html key for both uploads. Keep error.html at the root alongside the current index. Only these public files belong in the website bucket.

## Design

Visitors request the S3 website over HTTP. A separate private bucket receives access logs. A validated trail writes audit records to a third private bucket. CloudWatch tracks storage and estimated charges and sends alarm notifications through SNS. Budgets provide separate cost alerts.

The files in policies are examples. ACCOUNT_ID is a substitution marker. The local renderer in tools/configs.py writes account-specific files under project/rendered, outside the public file list. Keep that directory private. The optional trail selector includes billable S3 data events. Do not enable it without verified coverage. The offline log filter in tools/trail_event.py is for private use. Never commit its output.

Public access requires separate approval. Keep account protections in place. Review costs and resource ownership before deployment and removal. No script here deploys resources.
