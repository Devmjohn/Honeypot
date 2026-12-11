import threading
import smtplib
import requests
import time
from email.mime.text import MIMEText
from flask import current_app
from threading import Timer

# Global storage for "smart" debouncing
# session_summaries = { session_id: { data } }
session_summaries = {}
summary_lock = threading.Lock()

def _get_or_create_summary(session_id, ip_address, user_agent):
    if session_id not in session_summaries:
        session_summaries[session_id] = {
            'ip_address': ip_address,
            'user_agent': user_agent,
            'bruteforce': {}, # endpoint: {count, tool, last_user, last_pass}
            'general_alerts': set(),
            'max_score': 0,
            'timer': None,
            'last_dispatched': 0,
            'initial_alert_sent': False
        }
    summary = session_summaries[session_id]
    summary['ip_address'] = ip_address
    summary['user_agent'] = user_agent
    return summary

def trigger_alert(session_id, score, ip_address, reason):
    try:
        app = current_app._get_current_object()
        with summary_lock:
            summary = _get_or_create_summary(session_id, ip_address, "Unknown")
            summary['general_alerts'].add(reason)
            summary['max_score'] = max(summary['max_score'], score)
            _handle_dispatch_logic(app, session_id, meets_threshold=True)
    except Exception as e:
        print(f"Critial Error in trigger_alert: {e}")

def trigger_bruteforce_alert(session_id, ip_address, user_agent, username, password, endpoint, failed_count):
    try:
        ua_lower = (user_agent or "").lower()
        tool = "Standard"
        if "hydra" in ua_lower: tool = "HYDRA 🐉"
        elif "curl" in ua_lower: tool = "CURL ➰"
        elif "python" in ua_lower: tool = "PYTHON SCRIPT 🐍"

        app = current_app._get_current_object()
        
        with summary_lock:
            summary = _get_or_create_summary(session_id, ip_address, user_agent)
            
            if endpoint not in summary['bruteforce']:
                summary['bruteforce'][endpoint] = {'count': 0, 'tool': tool}
            
            summary['bruteforce'][endpoint]['count'] = max(summary['bruteforce'][endpoint]['count'], failed_count)
            summary['bruteforce'][endpoint]['tool'] = tool
            summary['bruteforce'][endpoint]['last_user'] = username
            summary['bruteforce'][endpoint]['last_pass'] = password
            
            # Calculate tool-specific threshold for immediate dispatch
            threshold = 30
            if "HYDRA" in tool: threshold = 100
            elif "CURL" in tool: threshold = 10
            
            _handle_dispatch_logic(app, session_id, failed_count >= threshold)
    except Exception as e:
        print(f"Critical Error in trigger_bruteforce_alert: {e}")

def _handle_dispatch_logic(app, session_id, meets_threshold=True):
    summary = session_summaries[session_id]
    now = time.time()
    
    # 1. Immediate Alert for the very first event in a session (if it meets threshold)
    if not summary['initial_alert_sent'] and meets_threshold:
        summary['initial_alert_sent'] = True
        summary['last_dispatched'] = now
        data_snapshot = _copy_summary_data(summary)
        threading.Thread(target=_dispatch_immediately, args=(app, session_id, data_snapshot, "[INITIAL DETECT]")).start()
        
    # 2. Reset the consolidation timer (2-second delay after last activity)
    if summary['timer']:
        summary['timer'].cancel()
    
    def _deferred_dispatch():
        with summary_lock:
            data = session_summaries.get(session_id)
            if not data: return
            # Create snapshot before deleting from global storage
            data_snapshot = _copy_summary_data(data)
            del session_summaries[session_id]
            
        _send_smart_summary(app, session_id, data_snapshot, "[FINAL CONSOLIDATED REPORT]")

    summary['timer'] = Timer(2.0, _deferred_dispatch)
    summary['timer'].start()

    # 3. Periodic update if attack is sustained (> 15 seconds since last dispatch)
    if meets_threshold and (now - summary['last_dispatched'] > 15):
        summary['last_dispatched'] = now
        data_snapshot = _copy_summary_data(summary)
        threading.Thread(target=_dispatch_immediately, args=(app, session_id, data_snapshot, "[SUSTAINED ACTIVITY UPDATE]")).start()

def _dispatch_immediately(app, session_id, data, prefix):
    # This runs in its own thread
    _send_smart_summary(app, session_id, data, prefix)

def _copy_summary_data(summary):
    """Create a thread-safe copy of the summary data for dispatching."""
    return {
        'ip_address': summary['ip_address'],
        'user_agent': summary['user_agent'],
        'bruteforce': {ep: dict(details) for ep, details in summary['bruteforce'].items()},
        'general_alerts': set(summary['general_alerts']),
        'max_score': summary['max_score']
    }

def _send_smart_summary(app, session_id, data, prefix=""):
    with app.app_context():
        try:
            ip = data['ip_address']
            lines = [f"🛡️ {prefix} HONEYPOT REPORT 🛡️", "━━━━━━━━━━━━━━━━━━━━━━━━"]
            lines.append(f"🌐 IP: {ip}")
            lines.append(f"🆔 Session: {session_id}")
            ua = data.get('user_agent') or "Unknown"
            lines.append(f"📱 UA: {ua[:60]}...")
            
            if data['bruteforce']:
                lines.append(f"\n🔥 BRUTEFORCE:")
                for ep, details in data['bruteforce'].items():
                    lines.append(f" • {ep}: {details['count']} hits ({details['tool']})")
                    lines.append(f"   - {details['last_user']} / {details['last_pass']}")
            
            if data['general_alerts'] or data['max_score'] > 0:
                lines.append(f"\n⚠️ SYSTEM ALERTS:")
                for alert in data['general_alerts']:
                    lines.append(f" • {alert}")
                if data['max_score'] > 0:
                    lines.append(f" • Peak Risk: {data['max_score']}")

            full_msg = "\n".join(lines)
            subject = f"{prefix} Honeypot: {ip}"
            
            _dispatch_message(app, subject, full_msg)
        except Exception as e:
            app.logger.error(f"Failed to generate/send summary: {e}")

def _dispatch_message(app, subject, msg):
    def retry_dispatch(task_name, func):
        max_retries = 3
        for attempt in range(max_retries):
            try:
                func()
                return True
            except (requests.exceptions.RequestException, smtplib.SMTPException, OSError) as e:
                # Catch OSError for [Errno 11001] getaddrinfo failed
                if attempt == max_retries - 1:
                    app.logger.error(f"{task_name} failed after {max_retries} attempts: {e}")
                else:
                    app.logger.info(f"Retrying {task_name} in {2 * (attempt + 1)}s... (Attempt {attempt + 1}/{max_retries})")
                    time.sleep(2 * (attempt + 1)) # Simple backoff
        return False

    # Telegram
    telegram_token = app.config.get('TELEGRAM_BOT_TOKEN')
    telegram_chat_id = app.config.get('TELEGRAM_CHAT_ID')
    if telegram_token and telegram_chat_id and not str(telegram_token).startswith('<') and not str(telegram_chat_id).startswith('<'):
        def send_telegram():
            url = f"https://api.telegram.org/bot{telegram_token}/sendMessage"
            requests.post(url, json={"chat_id": telegram_chat_id, "text": msg}, timeout=10)
        
        threading.Thread(target=retry_dispatch, args=("Telegram", send_telegram)).start()
            
    # Email
    smtp_user = app.config.get('SMTP_USER')
    smtp_pass = app.config.get('SMTP_PASS')
    alert_email = app.config.get('ALERT_EMAIL')
    if smtp_user and alert_email and not str(smtp_user).startswith('<') and not str(smtp_pass).startswith('<') and not str(alert_email).startswith('<'):
        def send_email():
            email_msg = MIMEText(msg)
            email_msg['Subject'] = subject
            email_msg['From'] = smtp_user
            email_msg['To'] = alert_email
            
            srv = app.config['SMTP_SERVER']
            port = app.config['SMTP_PORT']
            with smtplib.SMTP_SSL(srv, port, timeout=10) as server:
                server.login(smtp_user, smtp_pass)
                server.send_message(email_msg)
        
        threading.Thread(target=retry_dispatch, args=("Email", send_email)).start()

