from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from collections import defaultdict,deque
from threading import Lock,BoundedSemaphore
import json,os,time
from ash.scanner import scan_site,ScanError
ROOT=Path(__file__).resolve().parent.parent
PASSWORD=os.environ.get("ASH_PASSWORD","")
requests=defaultdict(deque); rate_lock=Lock(); slots=BoundedSemaphore(2)
def rate_allowed(ip):
 now=time.monotonic()
 with rate_lock:
  q=requests[ip]
  while q and now-q[0]>60:q.popleft()
  if len(q)>=5:return False
  q.append(now);return True
class Handler(BaseHTTPRequestHandler):
 def send_data(self,code,data,ctype="application/json; charset=utf-8"):
  body=data if isinstance(data,bytes) else json.dumps(data,ensure_ascii=False).encode()
  self.send_response(code);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(body)))
  self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
  self.send_header("Referrer-Policy","no-referrer")
  self.send_header("Content-Security-Policy","default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
  self.end_headers();self.wfile.write(body)
 def do_GET(self):
  if self.path in ("/","/index.html"):self.send_data(200,(ROOT/"static/index.html").read_bytes(),"text/html; charset=utf-8")
  else:self.send_data(404,{"error":"not_found"})
 def do_POST(self):
  if self.path!="/api/scan":self.send_data(404,{"error":"not_found"});return
  if PASSWORD and self.headers.get("X-Ash-Password","")!=PASSWORD:self.send_data(401,{"error":"رمز داشبورد نادرست است."});return
  if not rate_allowed(self.client_address[0]):self.send_data(429,{"error":"حداکثر ۵ بررسی در دقیقه مجاز است."});return
  if not slots.acquire(blocking=False):self.send_data(429,{"error":"دو بررسی هم‌زمان در حال اجراست."});return
  try:
   n=int(self.headers.get("Content-Length","0"))
   if n<2 or n>2048:raise ValueError("اندازه درخواست نامعتبر است.")
   payload=json.loads(self.rfile.read(n));self.send_data(200,scan_site(payload.get("target","")))
  except (ValueError,ScanError) as e:self.send_data(400,{"error":str(e)})
  except Exception as e:self.send_data(500,{"error":"خطای داخلی: "+str(e)[:300]})
  finally:slots.release()
 def log_message(self,fmt,*args):print("[HTTP] "+fmt%args)
if __name__=="__main__":
 port=int(os.environ.get("PORT","8765"))
 print(f"AI Security Hunter: http://127.0.0.1:{port}")
 print("API password enabled" if PASSWORD else "Loopback-only; set ASH_PASSWORD for API password.")
 ThreadingHTTPServer(("127.0.0.1",port),Handler).serve_forever()
