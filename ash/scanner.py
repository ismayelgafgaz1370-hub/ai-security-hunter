"""Passive public website posture checks; no exploit tests."""
import ipaddress, socket, ssl, urllib.error, urllib.request
from datetime import datetime, timezone
from urllib.parse import urlparse

class ScanError(ValueError): pass
UA="AI-Security-Hunter/0.1 (+passive-review)"
def validate_target(raw):
    raw=raw.strip()
    if not raw or len(raw)>2048: raise ScanError("آدرس سایت معتبر نیست.")
    if "://" not in raw: raw="https://"+raw
    p=urlparse(raw)
    if p.scheme not in ("http","https") or not p.hostname: raise ScanError("فقط HTTP یا HTTPS پذیرفته می‌شود.")
    if p.username or p.password or p.port not in (None,80,443): raise ScanError("اطلاعات ورود یا پورت سفارشی پذیرفته نیست.")
    host=p.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if len(host)>253 or p.path not in ("","/") or p.query or p.fragment: raise ScanError("فقط نام دامنه و ریشه سایت وارد شود.")
    if host=="localhost" or host.endswith((".localhost",".local",".internal")): raise ScanError("آدرس محلی مجاز نیست.")
    try: infos=socket.getaddrinfo(host,p.port or (443 if p.scheme=="https" else 80),type=socket.SOCK_STREAM)
    except socket.gaierror as e: raise ScanError("DNS قابل resolve نیست: "+str(e))
    ips={ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos}
    if not ips or any(not x.is_global for x in ips): raise ScanError("دامنه باید به IP عمومی resolve شود.")
    return p.scheme+"://"+host+"/",host

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs): return None

def get_public(url):
    req=urllib.request.Request(url,headers={"User-Agent":UA,"Accept":"text/html,text/plain,*/*"},method="GET")
    try:
        with urllib.request.build_opener(NoRedirect).open(req,timeout=8) as r:
            r.read(256000)
            return {"status":r.status,"headers":{k.lower():v for k,v in r.headers.items()}}
    except urllib.error.HTTPError as e: return {"status":e.code,"headers":{k.lower():v for k,v in e.headers.items()}}
    except Exception as e: return {"status":None,"headers":{},"error":str(e)}

def tls_check(host):
    try:
        with socket.create_connection((host,443),timeout=8) as sock:
            with ssl.create_default_context().wrap_socket(sock,server_hostname=host) as s:
                return {"valid":True,"version":s.version(),"not_after":s.getpeercert().get("notAfter")}
    except Exception as e: return {"valid":False,"error":str(e)}

def scan_site(target):
    url,host=validate_target(target); scheme=urlparse(url).scheme
    root=get_public(url); h=root["headers"]; findings=[]
    def add(code,title,sev,conf,evidence,impact,fix):
        findings.append(dict(id=code,title=title,severity=sev,confidence=conf,evidence=evidence,impact=impact,remediation=fix))
    if root.get("error"):
        add("HTTP-ERROR","دریافت صفحه اصلی ممکن نشد","info","low",root["error"],"وضعیت امنیتی قابل ارزیابی نیست.","دسترسی عمومی سایت و پیکربندی شبکه را بررسی کنید.")
    else:
        checks=[
        ("strict-transport-security","هدر HSTS مشاهده نشد","medium","پس از اطمینان از HTTPS سراسری، HSTS را تدریجی فعال کنید."),
        ("content-security-policy","هدر CSP مشاهده نشد","low","CSP متناسب با منابع واقعی طراحی و ابتدا در حالت Report-Only آزمایش شود."),
        ("x-content-type-options","هدر X-Content-Type-Options مشاهده نشد","low","هدر X-Content-Type-Options: nosniff را تنظیم کنید."),
        ("referrer-policy","هدر Referrer-Policy مشاهده نشد","low","سیاست Referrer-Policy متناسب با نیاز حریم خصوصی تنظیم کنید."),
        ("permissions-policy","هدر Permissions-Policy مشاهده نشد","info","قابلیت‌های غیرضروری مرورگر را محدود کنید.")]
        for key,title,sev,fix in checks:
            if key not in h: add("HEADER-"+key.upper(),title,sev,"high","هدر "+key+" در پاسخ عمومی وجود نداشت.","به‌تنهایی اثبات نفوذ یا سرقت اطلاعات نیست؛ ممکن است برخی دفاع‌های مرورگر کاهش یابد.",fix)
        if scheme=="http": add("HTTP-ONLY","صفحه با HTTP ارائه شده","high","high",url,"ترافیک ممکن است در مسیر شبکه خوانده یا تغییر داده شود.","HTTPS را اجباری و HTTP را به HTTPS هدایت کنید.")
        cookie=h.get("set-cookie","").lower()
        if cookie and "secure" not in cookie: add("COOKIE-SECURE","کوکی پاسخ فاقد Secure است","medium","medium","ویژگی Secure در Set-Cookie مشاهده نشد.","در شرایط اتصال ناامن، کوکی ممکن است افشا شود.","برای کوکی نشست Secure را فعال کنید.")
        if cookie and "httponly" not in cookie: add("COOKIE-HTTPONLY","کوکی پاسخ فاقد HttpOnly است","low","medium","ویژگی HttpOnly در Set-Cookie مشاهده نشد.","در صورت وجود XSS، دسترسی اسکریپت به کوکی می‌تواند ریسک را افزایش دهد.","برای کوکی‌های نشست HttpOnly را فعال کنید.")
    tls=tls_check(host) if scheme=="https" else {"valid":False,"error":"HTTP"}
    if scheme=="https" and not tls["valid"]: add("TLS-INVALID","اعتبارسنجی TLS ناموفق بود","high","high",tls.get("error","خطای TLS"),"هویت سرور ممکن است به‌درستی تأیید نشود.","گواهی معتبر و زنجیره کامل نصب کنید.")
    sec=get_public(scheme+"://"+host+"/.well-known/security.txt")
    robots=get_public(scheme+"://"+host+"/robots.txt")
    return {"target":scheme+"://"+host,"scanned_at":datetime.now(timezone.utc).isoformat(),"mode":"passive-public-http-checks","http_status":root["status"],"tls":tls,"security_txt_status":sec["status"],"robots_txt_status":robots["status"],"findings":findings,"summary":{k:sum(f["severity"]==k for f in findings) for k in ("high","medium","low","info")}|{"total":len(findings)},"limitations":["فقط درخواست‌های عمومی GET محدود انجام شده است.","هیچ payload، ورود، تغییر داده، آزمون برداشت یا دسترسی به حساب انجام نشده است.","نبود هدر به‌تنهایی آسیب‌پذیری قابل‌سوءاستفاده را اثبات نمی‌کند.","اثبات اثر بر داده یا دارایی نیازمند مجوز کتبی و آزمون کنترل‌شده است."]}
