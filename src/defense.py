import hashlib, hmac, os, re
from collections import Counter

def hash_password(pw, iterations=200_000):
    salt=os.urandom(16)
    dk=hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"
def verify_password(pw, stored):
    try:
        _,it,salt,dk=stored.split('$')
        cand=hashlib.pbkdf2_hmac('sha256',pw.encode(),bytes.fromhex(salt),int(it))
        return hmac.compare_digest(cand.hex(),dk)
    except Exception: return False
def password_issues(pw):
    issues=[]
    if len(pw)<12: issues.append('mínimo de 12 caracteres')
    if not re.search(r'[A-Z]',pw): issues.append('falta maiúscula')
    if not re.search(r'[a-z]',pw): issues.append('falta minúscula')
    if not re.search(r'\d',pw): issues.append('falta número')
    if not re.search(r'[^A-Za-z0-9]',pw): issues.append('falta símbolo')
    if pw.lower() in {'password123!','senha123456!','qwerty123456!'}: issues.append('senha comum')
    return issues
RECOMMENDED_HEADERS={
 'Strict-Transport-Security':'max-age=31536000; includeSubDomains',
 'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',
 'Content-Security-Policy':"default-src 'self'",'Referrer-Policy':'no-referrer'}
def audit_headers(headers):
    h={k.lower():v for k,v in headers.items()}
    return [k for k in RECOMMENDED_HEADERS if k.lower() not in h]
def safe_username(name):
    return bool(re.fullmatch(r'[a-zA-Z0-9_.-]{3,32}',name or ''))
SECRET_PATTERNS=[r'AKIA[0-9A-Z]{16}',r'ghp_[A-Za-z0-9]{30,}',r'-----BEGIN (RSA |EC )?PRIVATE KEY-----',r'(?i)(api[_-]?key|secret|token)\s*=\s*["\'][^"\']{12,}']
def scan_text_for_secrets(text):
    return [p for p in SECRET_PATTERNS if re.search(p,text)]
def detect_log_anomalies(lines, threshold=5):
    ips=Counter(); fails=Counter()
    for line in lines:
        m=re.search(r'(\d+\.\d+\.\d+\.\d+)',line)
        if m:
            ips[m.group(1)]+=1
            if '401' in line or 'login_failed' in line: fails[m.group(1)]+=1
    return [{'ip':ip,'failed_logins':n} for ip,n in fails.items() if n>=threshold]
