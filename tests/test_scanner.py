import unittest
from unittest.mock import patch
from ash.scanner import validate_target,ScanError
from ash.report import markdown_report
class ValidationTests(unittest.TestCase):
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("127.0.0.1",443))])
 def test_blocks_loopback(self,_):
  with self.assertRaises(ScanError):validate_target("http://localhost")
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))])
 def test_rejects_credentials(self,_):
  with self.assertRaises(ScanError):validate_target("https://user:pass@example.com")
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))])
 def test_accepts_public_and_pins_ip(self,_):
  _,host,scheme,ips=validate_target("example.com")
  self.assertEqual((host,scheme,ips),("example.com","https",["8.8.8.8"]))
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))])
 def test_rejects_path(self,_):
  with self.assertRaises(ScanError):validate_target("https://example.com/admin")
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443)),(2,1,6,"",("10.0.0.2",443))])
 def test_blocks_mixed_public_private_dns(self,_):
  with self.assertRaises(ScanError):validate_target("example.com")
 def test_bilingual_report(self):
  d={"target":"example.test","scanned_at":"now","summary":{"total":0},"findings":[],"limitations":[]}
  self.assertIn("گزارش بررسی امنیتی",markdown_report(d,"fa"))
  self.assertIn("Security Review Report",markdown_report(d,"en"))
if __name__=="__main__":unittest.main()
