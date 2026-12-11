from flask import Blueprint, render_template, current_app, request, session, redirect, url_for
from werkzeug.security import check_password_hash
from functools import wraps
from app.database import get_db_connection

dashboard_bp = Blueprint('dashboard', __name__)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not session.get('admin_logged_in'):
            return redirect(url_for('dashboard.defender_login'))
        return f(*args, **kwargs)
    return decorated_function

@dashboard_bp.route('/babukuttan/logout')
def logout():
    session.pop('admin_logged_in', None)
    return redirect(url_for('dashboard.defender_login'))

@dashboard_bp.route('/babukuttan/login', methods=['GET', 'POST'])
def defender_login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        # Validate against environment config directly
        admin_user = current_app.config.get('ADMIN_USERNAME')
        admin_pass = current_app.config.get('ADMIN_PASSWORD')
        analyst1_user = current_app.config.get('ANALYST1_USERNAME')
        analyst1_pass = current_app.config.get('ANALYST1_PASSWORD')
        
        if (username == admin_user and password == admin_pass) or \
           (username == analyst1_user and password == analyst1_pass):
            session['admin_logged_in'] = True
            return redirect(url_for('dashboard.real_dashboard'))
            
        return render_template('defender_login.html', error="Invalid administrative credentials")
        
    return render_template('defender_login.html')

@dashboard_bp.route('/babukuttan')
@login_required
def real_dashboard():
    """
    The actual intelligence dashboard for the defender.
    Shows the aggregated metrics of the honeypot.
    """
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        
        # 1. Overview
        cursor.execute("SELECT (SELECT COUNT(*) FROM attack_logs) + (SELECT COUNT(*) FROM behavior_logs) as total")
        total_attacks = cursor.fetchone()['total']
        
        cursor.execute("SELECT COUNT(*) as active FROM sessions WHERE last_activity >= datetime('now', '-1 hour')")
        active_attackers = cursor.fetchone()['active']
        
        # 2. Risk Distribution
        cursor.execute("SELECT threat_level, COUNT(*) as count FROM sessions GROUP BY threat_level")
        risk_distribution = {row['threat_level']: row['count'] for row in cursor.fetchall()}
        
        # 3. Top Attackers
        cursor.execute('''
            SELECT session_id, ip_address, risk_score, threat_level, last_activity, total_requests 
            FROM sessions 
            ORDER BY risk_score DESC LIMIT 10
        ''')
        top_attackers = cursor.fetchall()
        
        # 4. Password Intelligence
        cursor.execute('''
            SELECT password, COUNT(*) as freq 
            FROM attack_logs 
            WHERE password != '' 
            GROUP BY password 
            ORDER BY freq DESC LIMIT 5
        ''')
        top_passwords = cursor.fetchall()
        
        # 5. Endpoint Targeting
        cursor.execute('''
            SELECT 
                CASE 
                    WHEN endpoint LIKE '%admin%' THEN 'Admin Login'
                    ELSE 'User Login'
                END as mapped_endpoint,
                COUNT(*) as hit_count 
            FROM attack_logs 
            GROUP BY mapped_endpoint 
            ORDER BY hit_count DESC
        ''')
        endpoint_targeting = [{'endpoint': row['mapped_endpoint'], 'hit_count': row['hit_count']} for row in cursor.fetchall()]
        
        # 6. Recent Attack Events
        cursor.execute('''
            SELECT s.ip_address, COALESCE(json_extract(b.metadata, '$.path'), json_extract(b.metadata, '$.endpoint'), b.action) as endpoint, '' as username, '' as password, b.timestamp 
            FROM behavior_logs b
            JOIN sessions s ON b.session_id = s.session_id
            UNION ALL
            SELECT ip_address, endpoint, username, password, timestamp 
            FROM attack_logs 
            ORDER BY timestamp DESC LIMIT 20
        ''')
        recent_logs = cursor.fetchall()
    finally:
        conn.close()
    
    return render_template('intel_dashboard.html',
                           total_attacks=total_attacks,
                           active_attackers=active_attackers,
                           risk_distribution=risk_distribution,
                           top_attackers=top_attackers,
                           top_passwords=top_passwords,
                           endpoint_targeting=endpoint_targeting,
                           recent_logs=recent_logs)

@dashboard_bp.route('/babukuttan/session/<session_id>')
@login_required
def session_timeline(session_id):
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,))
        session_data = cursor.fetchone()
        
        # Unified timeline: Fetch from both behavior_logs and attack_logs
        cursor.execute("SELECT action, metadata, timestamp FROM behavior_logs WHERE session_id = ?", (session_id,))
        behavior = [{'type': 'behavior', 'action': r['action'], 'detail': r['metadata'], 'timestamp': r['timestamp']} for r in cursor.fetchall()]
        
        cursor.execute("SELECT endpoint, username, password, timestamp, request_type FROM attack_logs WHERE session_id = ?", (session_id,))
        attacks = []
        for r in cursor.fetchall():
            detail = f"User: {r['username']} | Pass: {r['password']} | Via: {r['request_type']}"
            attacks.append({'type': 'attack', 'action': f"Attack on {r['endpoint']}", 'detail': detail, 'timestamp': r['timestamp']})
            
        timeline = sorted(behavior + attacks, key=lambda x: x['timestamp'], reverse=True)
    finally:
        conn.close()
    
    return render_template('session_timeline.html', session=session_data, timeline=timeline)
