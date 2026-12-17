import unittest
from src.defense import *
class T(unittest.TestCase):
 def test_hash(self):
  h=hash_password('SenhaForte!123',iterations=1000)
  self.assertTrue(verify_password('SenhaForte!123',h)); self.assertFalse(verify_password('errada',h))
 def test_policy(self): self.assertTrue(password_issues('abc')); self.assertEqual(password_issues('SenhaForte!123'),[])
 def test_headers(self): self.assertIn('X-Frame-Options',audit_headers({}))
 def test_username(self): self.assertTrue(safe_username('iran.dev')); self.assertFalse(safe_username('<script>'))
 def test_secret_scan(self): self.assertTrue(scan_text_for_secrets('api_key = "123456789012345"'))
 def test_anomaly(self): self.assertEqual(len(detect_log_anomalies(['10.0.0.1 401 login_failed']*6)),1)
if __name__=='__main__': unittest.main()
