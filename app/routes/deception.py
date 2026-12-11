from flask import Blueprint, request, render_template, redirect, url_for, current_app, jsonify
from app.utils.session import track_session, log_behavior, get_session_score
from app.utils.behavior import evaluate_risk
from app.database import get_db_connection

deception_bp = Blueprint('deception', __name__)

@deception_bp.route('/dashboard', methods=['GET'])
def internal_dashboard():
    """
    The fake inner sanctum. We redirect attackers here if they breach the threshold.
    """
    session_id = track_session(request)
    
    score_data = get_session_score(session_id)
    if score_data['threat_level'] == 'Low':
        return redirect(url_for('web_honeypot.home'))

    log_behavior(session_id, "dashboard_access", {"path": "/internal/dashboard"})
    evaluate_risk(session_id, "dashboard_access", request)
    
    return render_template('fake_dashboard.html')

@deception_bp.route('/api/users', methods=['GET', 'POST'])
def fake_users():
    session_id = track_session(request)
    if request.method == 'POST':
        # Create a new user (attacker trying to backdoor) or handle click tracking
        try:
            data = request.json
            if data.get('action') == 'click':
                log_behavior(session_id, "dashboard_click", {"target": data.get('target')})
                return jsonify({"status": "success"})
                
            username = data.get('username')
            if not username:
                return jsonify({"status": "error", "message": "Username is required"}), 400
                
            password = data.get('password', '<temp_password>')
            balance = float(data.get('balance', 0.0))
            
            conn = get_db_connection(current_app.config['DB_PATH'])
            try:
                cursor = conn.cursor()
                cursor.execute("INSERT INTO real_users (username, password, balance, card_number) VALUES (?, ?, ?, ?)", 
                               (username, password, balance, "**** **** **** 0000"))
                conn.commit()
            finally:
                conn.close()
            log_behavior(session_id, "backdoor_user_created", {"username": username})
            return jsonify({"status": "success"})
        except Exception as e:
            return jsonify({"status": "error", "message": str(e)}), 400

    log_behavior(session_id, "data_exfiltration_attempt", {"target": "real_users_dump"})
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, balance, card_number FROM real_users")
        users = [dict(row) for row in cursor.fetchall()]
    finally:
        conn.close()
    
    return jsonify({"data": users})
    
@deception_bp.route('/api/user/<int:user_id>', methods=['PUT', 'DELETE'])
def api_user_action(user_id):
    session_id = track_session(request)
    action = request.method
    log_behavior(session_id, "unauthorized_modification", {"target": "user", "user_id": user_id, "action": action})
    
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        
        if action == 'DELETE':
            cursor.execute("DELETE FROM real_users WHERE id = ?", (user_id,))
            msg = f"User {user_id} deleted."
        elif action == 'PUT':
            data = request.json or {}
            new_balance = data.get('balance')
            cursor.execute("UPDATE real_users SET balance = ? WHERE id = ?", (new_balance, user_id))
            msg = f"User {user_id} balance updated."
            
        conn.commit()
    finally:
        conn.close()
    
    return jsonify({"status": "success", "message": msg})

@deception_bp.route('/api/transfer', methods=['POST'])
def api_transfer():
    session_id = track_session(request)
    data = request.json or {}
    amount = float(data.get('amount', 0))
    to_account = data.get('to_account')
    from_user = data.get('from_user_id')
    
    log_behavior(session_id, "funds_transfer_attempt", {"amount": amount, "target_account": to_account, "from_user": from_user})
    
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        # Find active victim to deduct from (or just the first user we find)
        cursor.execute("SELECT id, balance FROM real_users LIMIT 1")
        user = cursor.fetchone()
        
        if user:
            if user['balance'] >= amount:
                new_balance = user['balance'] - amount
                cursor.execute("UPDATE real_users SET balance = ? WHERE id = ?", (new_balance, user['id']))
                conn.commit()
                status = "success"
            else:
                status = "failed_insufficient_funds"
        else:
            status = "failed_no_users"
    finally:
        conn.close()
    
    if status == 'success':
        return jsonify({"status": "success", "transaction_id": "TXN-" + session_id[:8]})
    else:
        return jsonify({"status": status, "message": "Transaction declined."}), 400

@deception_bp.route('/logs', methods=['GET'])
def fake_logs():
    session_id = track_session(request)
    log_behavior(session_id, "system_recon", {"target": "system_logs"})
    return render_template('fake_logs.html')
