"""Offline review of normalized defensive AWS configuration records."""
import argparse
import json
from pathlib import Path

RULES = {
    's3': [
        ('S3-001', 'Bucket-level public access block', ('block_public_acls', 'ignore_public_acls', 'block_public_policy', 'restrict_public_buckets'), 'Review bucket-level and account-level public access controls; enable appropriate blocks.'),
        ('S3-002', 'Default encryption configured', ('default_encryption',), 'Review default encryption configuration and organizational key requirements.'),
    ],
    'cloudtrail': [('CT-001', 'Trail logging enabled', ('logging_enabled',), 'Enable logging for the approved audit trail and validate delivery.')],
    'rds': [('RDS-001', 'Storage encryption enabled', ('storage_encrypted',), 'Plan an approved encrypted migration if required.')],
    'iam': [('IAM-001', 'Root MFA enabled', ('root_mfa_enabled',), 'Enable root MFA according to the account security policy.')],
}


def assess(records):
    if not isinstance(records, list):
        raise ValueError('Input must be a JSON array of normalized records')
    results = []
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get('id'), str) or not isinstance(record.get('service'), str):
            raise ValueError('Each record must contain string id and service fields')
        service = record['service']
        for rule, title, fields, advice in RULES.get(service, []):
            values = [record.get(field) for field in fields]
            status = 'UNKNOWN' if any(type(value) is not bool for value in values) else ('PASS' if all(values) else 'REVIEW')
            results.append({'resource': record['id'], 'rule': rule, 'title': title, 'status': status, 'recommendation': advice})
        if service not in RULES:
            results.append({'resource': record['id'], 'rule': 'UNSUPPORTED', 'status': 'UNKNOWN', 'title': 'No implemented checks for service'})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path, help='Local normalized JSON records')
    args = parser.parse_args()
    try:
        records = json.loads(args.input.read_text(encoding='utf-8'))
        print(json.dumps(assess(records), indent=2))
    except (OSError, ValueError) as exc:
        parser.exit(2, f'Error: {exc}\n')


if __name__ == '__main__':
    main()
