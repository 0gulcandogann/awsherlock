# Try a change on a real account

An [emulator](emulator.md) answers most requests, but a real account answers differently: it leaves
out empty fields, has roles that were deleted long ago and policies with thousands of actions. Try
changes that read AWS on both.

AWSherlock only reads. `scripts/read_only.py` makes sure of it from outside, even with credentials
that may do anything: a request that is not a reading one is stopped before it leaves your computer.
So are the requests that read the inside of a secret or of an object.

```bash
python scripts/read_only.py requests.log scan --profile YOUR-PROFILE --output json --save-snapshot live.json
python scripts/read_only.py requests.log load --profile YOUR-PROFILE
```

Without further arguments it opens nothing; give it the same arguments as `awsherlock`. The log has
one line for each request with service, operation, region and result, and nothing about the account.
`NotReading` in it means that a request was stopped, which is a mistake in AWSherlock. Roles are not
assumed either, so `--role` and organization scans do not work with it.

- Use an identity that can only read, with `SecurityAudit` and `CloudWatchReadOnlyAccess`.
- Compare what matters with the AWS CLI, for example `aws iam get-account-summary`.
- Most reading requests are free. `/load` uses `GetMetricStatistics`, which is free up to a monthly
  number of requests.
- Do not run commands from `/fix` in an account you need.
- The snapshot has account IDs, ARNs and resource names. Keep it out of the repository and out of
  issues, and delete it afterwards.

## Use the screen from start to end

`scripts/walk_screen.py` opens the program in a real terminal and uses it as a person would: a scan, all five
kinds of models, a new window size, Esc, leaving and going on. The models are stand-ins on your computer and
AWS is never asked, so it costs nothing. It runs for every pull request on Linux, macOS and Windows.

```bash
pip install pyte ptyprocess  # pywinpty on Windows
python scripts/walk_screen.py .venv/bin/awsherlock
```

## Try an update

`scripts/try_update.py` installs the release before the newest one from PyPI into a new folder, opens the
screen, waits for the notice and types `/update`. The way is `pipx`, `uv` or `venv`:

```bash
pip install pyte ptyprocess  # pywinpty on Windows
python scripts/try_update.py pipx
```

The workflow [Update trial](../.github/workflows/update-trial.yml) does it on Linux, macOS and Windows.
Start it by hand after a release. On Windows a program that runs cannot always replace itself: in a plain
virtual environment, and with pipx if Windows lets it make links, as with developer mode. AWSherlock then
changes nothing and names a command, and the trial follows it.
