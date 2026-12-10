# AWS Security Assessment Framework

Early-stage, offline defensive AWS configuration review utility. The initial implementation evaluates manually prepared, normalized JSON configuration records; it does not contact AWS, enumerate resources, use credentials, or modify infrastructure.

## Quick start

Requires Python 3.9+; no third-party dependencies.

```sh
python analyzer.py examples/sample.json
python -m unittest discover -s tests -v
```

## Implemented checks

- S3 bucket-level public access block settings (all four switches).
- S3 default encryption configuration reported by the inventory.
- CloudTrail logging state.
- RDS storage encryption state.
- IAM root MFA status.

Input fields are normalized booleans supplied by the reviewer, not raw AWS CLI responses. Missing or invalid values yield UNKNOWN, not PASS. Results are configuration observations, not proof of exploitability or formal compliance. S3 default encryption alone does not establish encryption of every existing object. Bucket-level settings do not establish effective public exposure. No CIS compliance certification is claimed.

## Roadmap

Additional service-specific configuration checks, including Lightsail, assessment permission blockers, verified compliance references and reporting. These are planned, not implemented.

## Responsible use

Assess only environments you are authorized to review. Never commit real customer data or secrets. The included example is synthetic.

See LICENSE, SECURITY.md and CONTRIBUTING.md.
