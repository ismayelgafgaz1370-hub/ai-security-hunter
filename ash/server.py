from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import json
from ash.scanner import scan_site,ScanError
ROOT=Path(__file__).resolve().parent.parent
class Handler(BaseHTTPRequestHandler):
 def send_data(self,code,data,ctype="application/json; charset=utf-8"):
  body=data if isinstance(data,bytes) else json.dumps(data,ensure_ascii=False).encode()
  self.send_response(code);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(body)));self.send_header("X-Content-Type-Options","nosniff");self.end_headers();self.wfile.write(body)
 def do_GET(self):
  if self.path in ("/","/index.html"): self.send_data(200,(ROOT/"static/index.html").read_bytes(),"text/html; charset=utf-8")
  else: self.send_data(404,{"error":"not_found"})
 def do_POST(self):
  if self.path!="/api/scan": self.send_data(404,{"error":"not_found"});return
  try:
   n=int(self.headers.get("Content-Length","0"))
   if n<2 or n>2048: raise ValueError("اندازه درخواست نامعتبر است.")
   self.send_data(200,scan_site(json.loads(self.rfile.read(n)).get("target","")))
  except (ValueError,ScanError) as e: self.send_data(400,{"error":str(e)})
  except Exception as e: self.send_data(500,{"error":"خطای داخلی: "+str(e)})
 def log_message(self,fmt,*args): print("[HTTP] "+fmt%args)
if __name__=="__main__":
 print("AI Security Hunter: http://127.0.0.1:8080")
 ThreadingHTTPServer(("127.0.0.1",8080),Handler).serve_forever()
