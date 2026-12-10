import unittest
from analyzer import assess

class AssessmentTests(unittest.TestCase):
    def test_pass(self):
        self.assertEqual(assess([{'id':'demo','service':'iam','root_mfa_enabled':True}])[0]['status'], 'PASS')
    def test_review(self):
        self.assertEqual(assess([{'id':'demo','service':'cloudtrail','logging_enabled':False}])[0]['status'], 'REVIEW')
    def test_missing(self):
        self.assertEqual(assess([{'id':'demo','service':'rds'}])[0]['status'], 'UNKNOWN')
    def test_wrong_type(self):
        self.assertEqual(assess([{'id':'demo','service':'iam','root_mfa_enabled':'true'}])[0]['status'], 'UNKNOWN')
    def test_unsupported(self):
        self.assertEqual(assess([{'id':'demo','service':'lightsail'}])[0]['status'], 'UNKNOWN')
    def test_invalid_input(self):
        with self.assertRaises(ValueError):
            assess({})
    def test_all_public_access_flags(self):
        record = {'id':'demo','service':'s3','block_public_acls':True,'ignore_public_acls':True,'block_public_policy':True,'restrict_public_buckets':False}
        self.assertEqual(assess([record])[0]['status'], 'REVIEW')
