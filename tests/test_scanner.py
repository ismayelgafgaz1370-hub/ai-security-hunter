import unittest
from unittest.mock import patch
from ash.scanner import validate_target,ScanError
class ValidationTests(unittest.TestCase):
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("127.0.0.1",443))])
 def test_blocks_loopback(self,_):
  with self.assertRaises(ScanError): validate_target("http://localhost")
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))])
 def test_rejects_credentials(self,_):
  with self.assertRaises(ScanError): validate_target("https://u:p@example.com")
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))])
 def test_accepts_public_domain(self,_):
  url,host=validate_target("example.com");self.assertEqual(host,"example.com");self.assertTrue(url.startswith("https://"))
 @patch("ash.scanner.socket.getaddrinfo",return_value=[(2,1,6,"",("8.8.8.8",443))])
 def test_rejects_paths(self,_):
  with self.assertRaises(ScanError): validate_target("https://example.com/admin")
if __name__=="__main__": unittest.main()
