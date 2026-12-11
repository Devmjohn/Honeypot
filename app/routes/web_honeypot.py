from flask import Blueprint, request, render_template, redirect, url_for, current_app
from werkzeug.security import check_password_hash
from app.utils.session import track_session, log_behavior, get_session_score
from app.utils.behavior import evaluate_risk
from app.database import get_db_connection
from app.utils.alerts import trigger_bruteforce_alert

web_bp = Blueprint('web_honeypot', __name__)

def record_attack(session_id, endpoint, username, password, req_type):
    conn = get_db_connection(current_app.config['DB_PATH'])
    cursor = conn.cursor()
    ua = request.headers.get('User-Agent', 'Unknown')
    cursor.execute('''
        INSERT INTO attack_logs (session_id, ip_address, endpoint, username, password, user_agent, request_type)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', (session_id, request.remote_addr, endpoint, username or '', password or '', ua, req_type))
    conn.commit()
    conn.close()

def get_credentials(req):
    """Extract credentials from either form data or JSON body."""
    username = req.form.get('username')
    password = req.form.get('password')
    
    if not username and req.is_json:
        try:
            data = req.get_json()
            username = data.get('username')
            password = data.get('password')
        except:
            pass
    return username or '', password or ''

@web_bp.route('/', methods=['GET', 'POST'])
def home():
    try:
        # A generic landing page for the decoy site
        session_id = track_session(request)
        if request.method == 'POST':
            # If someone targets the root with a POST login, handle it so Hydra gets a failure string
            return render_template('index.html', error="Invalid request. Please use the login page."), 401
        
        log_behavior(session_id, "page_visit", {"path": "/"})
        return render_template('index.html'), 200
    except Exception as e:
        current_app.logger.error(f"Home Error: {e}")
        # Always return the failure string to prevent false positives
        return render_template('index.html', error="Invalid request. Security system active."), 401

@web_bp.route('/admin', methods=['GET', 'POST'])
def admin_login():
    try:
        session_id = track_session(request)
        
        if request.method == 'POST':
            username, password = get_credentials(request)
            
            # Determine if it's likely a script (no common browser headers)
            user_agent = request.headers.get('User-Agent', '').lower()
            req_type = "script" if "python" in user_agent or "curl" in user_agent or user_agent == "" else "browser"
            
            record_attack(session_id, "admin_login", username, password, req_type)
            evaluate_risk(session_id, "login_attempt", request)
            log_behavior(session_id, "login_attempt", {"endpoint": "/admin", "user": username})
            
            # Check authentication against database
            conn = get_db_connection(current_app.config['DB_PATH'])
            try:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
                user_info = cursor.fetchone()
                
                # We need to know analyst usernames to block them here
                cursor.execute("SELECT username FROM real_users")
                analyst_users = [row['username'] for row in cursor.fetchall()]
                
                cursor.execute("SELECT COUNT(*) as failed_count FROM attack_logs WHERE session_id = ? AND timestamp >= datetime('now', '-2 minutes')", (session_id,))
                failed_count = cursor.fetchone()['failed_count']
            finally:
                conn.close()
            
            trigger_bruteforce_alert(
                session_id=session_id,
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent', ''),
                username=username,
                password=password,
                endpoint="/admin",
                failed_count=failed_count
            )
            
            if username in analyst_users:
                log_behavior(session_id, "user_at_admin_portal_blocked", {"user": username})
                return render_template('admin_login.html', error="Access Denied. Standard user accounts cannot access the administrative portal."), 403

            if user_info and user_info['role'] == 'admin' and check_password_hash(user_info['password_hash'], password):
                log_behavior(session_id, "admin_login_success", {"user": username})
                evaluate_risk(session_id, "admin_login_success", request)
                return redirect(url_for('deception.internal_dashboard'))
            
            # Always fail if credentials are wrong
            return render_template('admin_login.html', error="Invalid credentials. Please try again."), 401
        
        log_behavior(session_id, "page_visit", {"path": "/admin"})
        return render_template('admin_login.html')
    except Exception as e:
        current_app.logger.error(f"Admin Login Error: {e}")
        return render_template('admin_login.html', error="Invalid credentials. System busy."), 401

@web_bp.route('/login', methods=['GET', 'POST'])
def general_login():
    try:
        session_id = track_session(request)
        
        if request.method == 'POST':
            username, password = get_credentials(request)
            
            # Authenticaticate against database
            conn = get_db_connection(current_app.config['DB_PATH'])
            try:
                cursor = conn.cursor()
                
                # Admin restriction on /login (User Login)
                cursor.execute("SELECT username FROM users WHERE role = 'admin' LIMIT 1")
                admin_row = cursor.fetchone()
                admin_user = admin_row['username'] if admin_row else '<admin_username>'
                
                if username.lower() == admin_user.lower():
                    conn.close()
                    log_behavior(session_id, "admin_at_user_login_blocked", {"endpoint": "/login"})
                    return render_template('bank_login.html', error="Invalid login. Administrator access is not permitted on this portal."), 401

                # Analyst Login Check from real_users
                cursor.execute("SELECT * FROM real_users WHERE username = ? AND password = ?", (username, password))
                real_user = cursor.fetchone()
                
                if real_user:
                    conn.close()
                    log_behavior(session_id, "real_login_success", {"user": username})
                    return render_template('user_dashboard.html', 
                                           username=real_user['username'], 
                                           balance=real_user['balance'], 
                                           card_number=real_user['card_number'])
                
                # If it wasn't valid analyst credentials, it's a failure.
                log_behavior(session_id, "login_attempt_failed", {"user": username})
                
                # Record the attack
                user_agent = request.headers.get('User-Agent', '').lower()
                req_type = "script" if "python" in user_agent or "curl" in user_agent or user_agent == "" else "browser"
                
                # Check for recent failed attempts across all endpoints for this session before inserting
                cursor.execute("SELECT COUNT(*) as failed_count FROM attack_logs WHERE session_id = ? AND timestamp >= datetime('now', '-2 minutes')", (session_id,))
                failed_count = cursor.fetchone()['failed_count']
            finally:
                conn.close()
                
            record_attack(session_id, "general_login", username, password, req_type)
            evaluate_risk(session_id, "login_attempt", request)
            log_behavior(session_id, "login_attempt", {"endpoint": "/login", "user": username})
            
            trigger_bruteforce_alert(
                session_id=session_id,
                ip_address=request.remote_addr,
                user_agent=request.headers.get('User-Agent', ''),
                username=username,
                password=password,
                endpoint="/login",
                failed_count=failed_count
            )
            
            # Return failure with "Invalid" keyword for tool detection
            return render_template('bank_login.html', error="Invalid credentials. Authentication Failed."), 401
            
        log_behavior(session_id, "page_visit", {"path": "/login"})
        return render_template('bank_login.html')
    except Exception as e:
        current_app.logger.error(f"General Login Error: {e}")
        return render_template('bank_login.html', error="Invalid credentials. Please attempt again later."), 401

