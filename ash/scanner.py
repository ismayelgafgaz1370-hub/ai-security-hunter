"""Passive public-HTTP posture checks. No exploit payloads or state changes."""
import http.client, ipaddress, socket, ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

UA="AI-Security-Hunter/0.2 (+passive-review)"
class ScanError(ValueError): pass

def resolve_public_host(host,port):
    try: rows=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
    except socket.gaierror as e: raise ScanError("DNS قابل resolve نیست: "+str(e))
    ips=list(dict.fromkeys(r[4][0].split("%")[0] for r in rows))
    if not ips or any(not ipaddress.ip_address(x).is_global for x in ips):
        raise ScanError("دامنه به IP خصوصی یا رزروشده resolve می‌شود.")
    return ips

def validate_target(raw):
    raw=raw.strip()
    if not raw or len(raw)>2048: raise ScanError("آدرس نامعتبر است.")
    if "://" not in raw: raw="https://"+raw
    p=urlparse(raw)
    if p.scheme not in ("http","https") or not p.hostname: raise ScanError("فقط HTTP یا HTTPS پذیرفته می‌شود.")
    try: port=p.port
    except ValueError: raise ScanError("پورت نامعتبر است.")
    if p.username or p.password or port not in (None,80,443): raise ScanError("اطلاعات ورود یا پورت سفارشی پذیرفته نیست.")
    host=p.hostname.encode("idna").decode("ascii").lower().rstrip(".")
    if len(host)>253 or p.path not in ("","/") or p.query or p.fragment: raise ScanError("فقط دامنه و ریشه سایت وارد شود.")
    if host=="localhost" or host.endswith((".localhost",".local",".internal")): raise ScanError("آدرس محلی مجاز نیست.")
    scheme=p.scheme; port=port or (443 if scheme=="https" else 80)
    return f"{scheme}://{host}/",host,scheme,resolve_public_host(host,port)

def request_pinned(host,ip,scheme,path):
    port=443 if scheme=="https" else 80
    raw=socket.create_connection((ip,port),timeout=8); sock=raw
    try:
        if scheme=="https": sock=ssl.create_default_context().wrap_socket(raw,server_hostname=host)
        req=f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {UA}\r\nAccept: text/html,text/plain,*/*\r\nConnection: close\r\n\r\n"
        sock.sendall(req.encode("ascii")); response=http.client.HTTPResponse(sock); response.begin()
        headers={k.lower():v for k,v in response.getheaders()}; response.read(256000)
        return {"status":response.status,"headers":headers}
    finally:
        try: sock.close()
        except Exception: pass
        if sock is not raw:
            try: raw.close()
            except Exception: pass

def safe_request(host,ips,scheme,path):
    errors=[]
    for ip in ips:
        try: return request_pinned(host,ip,scheme,path)
        except Exception as e: errors.append(str(e))
    return {"status":None,"headers":{},"error":"; ".join(errors)[:400]}

def tls_check(host,ips):
    errors=[]
    for ip in ips:
        raw=None
        try:
            raw=socket.create_connection((ip,443),timeout=8)
            with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as s:
                cert=s.getpeercert()
                return {"valid":True,"version":s.version(),"cipher":s.cipher()[0] if s.cipher() else None,"not_after":cert.get("notAfter"),"issuer":cert.get("issuer")}
        except Exception as e: errors.append(str(e))
        finally:
            if raw:
                try: raw.close()
                except Exception: pass
    return {"valid":False,"error":"; ".join(errors)[:400]}

def scan_site(target):
    url,host,scheme,ips=validate_target(target); root=safe_request(host,ips,scheme,"/")
    h=root.get("headers",{}); findings=[]
    def add(code,title,sev,conf,evidence,impact,fix,path,category="hardening"):
        findings.append({"id":code,"title":title,"severity":sev,"confidence":conf,"category":category,
          "evidence":evidence,"impact":impact,"attack_path":path,"remediation":fix,
          "validation":"فقط پس از مجوز کتبی، در محیط آزمایشی یا با حساب آزمایشی بررسی شود."})
    if root.get("error"):
        add("HTTP-ERROR","دریافت صفحه عمومی ممکن نشد","info","low",root["error"],"وضعیت امنیتی پاسخ قابل ارزیابی نیست.","دسترسی عمومی و شبکه را بررسی کنید.","از این نتیجه نمی‌توان وجود آسیب‌پذیری را استنباط کرد.")
    else:
        checks=[
        ("strict-transport-security","هدر HSTS مشاهده نشد","medium","پس از HTTPS سراسری، HSTS را تدریجی فعال کنید.","نبود HSTS ممکن است خطر downgrade را در برخی شرایط افزایش دهد."),
        ("content-security-policy","هدر CSP مشاهده نشد","low","CSP را متناسب با منابع طراحی و ابتدا Report-Only آزمایش کنید.","در صورت وجود XSS مستقل، نبود CSP می‌تواند اثر آن را افزایش دهد."),
        ("x-content-type-options","هدر X-Content-Type-Options مشاهده نشد","low","هدر X-Content-Type-Options: nosniff را تنظیم کنید.","تفسیر MIME در مرورگر ممکن است در برخی شرایط ناامن باشد."),
        ("referrer-policy","هدر Referrer-Policy مشاهده نشد","low","سیاست Referrer-Policy متناسب با حریم خصوصی تنظیم کنید.","ممکن است بخشی از URL در درخواست بین‌سایتی افشا شود."),
        ("permissions-policy","هدر Permissions-Policy مشاهده نشد","info","قابلیت‌های غیرضروری مرورگر را محدود کنید.","سطح قابلیت‌های در دسترس صفحه ممکن است بیش از نیاز باشد.")]
        for key,title,sev,fix,impact in checks:
            if key not in h: add("HEADER-"+key.upper(),title,sev,"high","هدر "+key+" در پاسخ ریشه مشاهده نشد.",impact,fix,"این مشاهده به‌تنهایی مسیر نفوذ یا سرقت را اثبات نمی‌کند.")
        if scheme=="http":
            add("HTTP-ONLY","صفحه با HTTP ارائه شده","high","high",url,"ترافیک ممکن است در مسیر شبکه خوانده یا تغییر داده شود.","HTTPS را اجباری و HTTP را به HTTPS هدایت کنید.","مهاجمِ واقع در مسیر شبکه ممکن است ترافیک ناامن را مشاهده یا دستکاری کند.","transport")
        cookie=h.get("set-cookie","")
        if cookie and "secure" not in cookie.lower():
            add("COOKIE-SECURE","ویژگی Secure در Set-Cookie مشاهده نشد","medium","medium","Set-Cookie فاقد Secure بود.","در اتصال ناامن، کوکی ممکن است افشا شود.","برای کوکی نشست Secure را فعال و HTTPS را اجباری کنید.","این فقط یک نشانه پیکربندی است؛ حساسیت کوکی باید بررسی شود.","cookie")
        if cookie and "httponly" not in cookie.lower():
            add("COOKIE-HTTPONLY","ویژگی HttpOnly در Set-Cookie مشاهده نشد","low","medium","Set-Cookie فاقد HttpOnly بود.","در صورت وجود XSS، دسترسی اسکریپت به کوکی می‌تواند ریسک را افزایش دهد.","برای کوکی نشست HttpOnly را فعال کنید.","این به‌تنهایی سرقت نشست را ثابت نمی‌کند.","cookie")
        server=h.get("server"); powered=h.get("x-powered-by")
        if server or powered:
            evidence="; ".join(x for x in [("Server: "+server) if server else "",("X-Powered-By: "+powered) if powered else ""] if x)
            add("TECH-DISCLOSURE","اطلاعات فناوری در هدرها افشا می‌شود","info","high",evidence,"این اطلاعات به شناسایی فناوری کمک می‌کند اما به‌تنهایی آسیب‌پذیری نیست.","هدرهای غیرضروری نسخه و فناوری را حذف کنید و نرم‌افزارها را به‌روز نگه دارید.","مهاجم ممکن است فناوری را شناسایی کند و نسخه‌های آسیب‌پذیر را جست‌وجو کند؛ این ابزار آسیب‌پذیری نسخه را ادعا نمی‌کند.","information-disclosure")
    tls=tls_check(host,ips) if scheme=="https" else {"valid":False,"error":"HTTP"}
    if scheme=="https" and not tls["valid"]:
        add("TLS-INVALID","اعتبارسنجی TLS ناموفق بود","high","high",tls.get("error","خطای TLS"),"هویت سرور ممکن است به‌درستی تأیید نشود.","گواهی معتبر، زنجیره کامل و نام دامنه منطبق نصب کنید.","در صورت اعتماد کاربر به اتصال نامعتبر، خطر حمله واسط مطرح است؛ این ابزار چنین حمله‌ای انجام نمی‌دهد.","transport")
    sec=safe_request(host,ips,scheme,"/.well-known/security.txt"); robots=safe_request(host,ips,scheme,"/robots.txt")
    counts={x:sum(f["severity"]==x for f in findings) for x in ("critical","high","medium","low","info")}; counts["total"]=len(findings)
    return {"target":url.rstrip("/"),"scanned_at":datetime.now(timezone.utc).isoformat(),"mode":"passive-public-http-checks",
      "resolved_public_ips":ips,"http_status":root.get("status"),"tls":tls,
      "technology_headers":{"server":h.get("server"),"x_powered_by":h.get("x-powered-by"),"content_type":h.get("content-type")},
      "security_txt_status":sec.get("status"),"robots_txt_status":robots.get("status"),"findings":findings,"summary":counts,
      "limitations":["فقط درخواست‌های عمومی GET به IP عمومی ازپیش‌اعتبارسنجی‌شده ارسال شده است.",
      "اتصال به IP اعتبارسنجی‌شده خطر DNS rebinding و SSRF را کاهش می‌دهد.",
      "هیچ payload، ورود، تغییر داده، آزمون برداشت، اسکن پورت یا دسترسی به حساب انجام نشده است.",
      "نبود هدر یا افشای نسخه به‌تنهایی آسیب‌پذیری قابل‌سوءاستفاده را اثبات نمی‌کند.",
      "اثبات اثر بر داده یا دارایی نیازمند مجوز کتبی و آزمون کنترل‌شده است."]}
