from flask import Blueprint, request, jsonify, current_app
from app.utils.session import track_session, log_behavior, get_session_score
from app.utils.behavior import evaluate_risk
from app.database import get_db_connection
from app.utils.alerts import trigger_bruteforce_alert

api_bp = Blueprint('api_honeypot', __name__)

def record_attack(session_id, endpoint, data):
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        cursor.execute('''
            INSERT INTO attack_logs (session_id, ip_address, endpoint, username, password, user_agent, request_type)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        ''', (session_id, request.remote_addr, endpoint, data.get('username', ''), data.get('password', ''), request.headers.get('User-Agent'), 'api_script'))
        conn.commit()
    finally:
        conn.close()

@api_bp.route('/auth', methods=['POST'])
def api_auth():
    try:
        session_id = track_session(request)
        
        if not request.is_json:
            # Non-JSON payload to an API endpoint is suspicious
            evaluate_risk(session_id, "api_abuse", request)
            log_behavior(session_id, "api_abuse", {"reason": "Non-JSON to API"})
            return jsonify({"error": "Invalid content type"}), 400
            
        data = request.get_json()
        username = data.get('username', '')
        password = data.get('password', '')
        
        record_attack(session_id, "/api/auth", data)
        evaluate_risk(session_id, "api_abuse", request) # API attacks inherently trigger higher risk
        log_behavior(session_id, "login_attempt", {"endpoint": "/api/auth", "payload": data})
        
        # Check for recent failed attempts
        conn = get_db_connection(current_app.config['DB_PATH'])
        try:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) as failed_count FROM attack_logs WHERE session_id = ? AND endpoint = '/api/auth' AND timestamp >= datetime('now', '-2 minutes')", (session_id,))
            failed_count = cursor.fetchone()['failed_count']
        finally:
            conn.close()
        
        trigger_bruteforce_alert(
            session_id=session_id,
            ip_address=request.remote_addr,
            user_agent=request.headers.get('User-Agent', ''),
            username=username,
            password=password,
            endpoint="/api/auth",
            failed_count=failed_count
        )
        
        score_data = get_session_score(session_id)
        if score_data['threat_level'] in ['Medium', 'High']:
            # Deception logic - return fake token
            log_behavior(session_id, "api_deception_triggered", {"endpoint": "/api/auth"})
            return jsonify({"token": "<fake_jwt_token>", "user": username}), 200

        return jsonify({"error": "Invalid credentials. Authentication failed"}), 401
    except Exception as e:
        # Fallback to failure message to prevent false positives during heavy load
        current_app.logger.error(f"API Error: {e}")
        return jsonify({"error": "Invalid request. Authentication failed"}), 401

@api_bp.route('/v1/data', methods=['GET', 'POST'])
def dummy_endpoint():
    try:
        session_id = track_session(request)
        log_behavior(session_id, "api_recon", {"endpoint": "/api/v1/data"})
        evaluate_risk(session_id, "api_abuse", request)
        return jsonify({"message": "Invalid request. Not Authorized"}), 403
    except:
        return jsonify({"message": "Invalid request. Access denied"}), 403
