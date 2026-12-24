# Security policy

## Report a vulnerability

Use [private vulnerability reporting](https://github.com/0gulcandogann/awsherlock/security/advisories/new).
If that page is not available to you, open an issue that only asks for a private contact. Do not
describe the vulnerability in public.

Include the affected version, the steps with invented data, and what you expected instead.
Never send credentials, real account data or a real report. The maintainer,
[@0gulcandogann](https://github.com/0gulcandogann), reviews reports, coordinates the fix and
publishes an advisory.

## Supported versions

Fixes go into the newest release on [PyPI](https://pypi.org/project/awsherlock/). Older versions
do not receive separate fixes.

## What AWSherlock does with your data

- **AWS:** it only reads, with the credentials you already use. It never stores them.
- **Secrets:** secret values are not collected. AWS returns plaintext build variables in
  CodeBuild answers; AWSherlock keeps only their names.
- **Your files:** workflow files are parsed, never executed.
- **Updates:** the screen asks PyPI for the newest version number at most every four hours. The request
  carries no version, account or computer details. Nothing is installed until you type `/update`
  or run `awsherlock --update`. Scripts and CI never ask; `AWSHERLOCK_NO_UPDATE_CHECK=1` turns it
  off everywhere.
- **Models:** nothing is sent until you choose a model. A question then sends account IDs, ARNs,
  resource names and finding evidence to it. AWSherlock starts the program you are signed in to
  and never reads that sign-in.

Reports, snapshots and load files contain account IDs, ARNs and resource names. Treat them as
sensitive.

Findings about your own AWS account are not vulnerabilities in AWSherlock. For those, start with
the [reference](docs/reference.md).
