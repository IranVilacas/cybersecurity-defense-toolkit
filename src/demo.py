from src.defense import *
print('headers faltando:',audit_headers({'X-Content-Type-Options':'nosniff'}))
print('senha:',password_issues('abc'))
print('anomalias:',detect_log_anomalies(['1.2.3.4 login_failed 401']*6))
