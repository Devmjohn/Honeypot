from app.database import get_db_connection
from flask import current_app
from app.utils.alerts import trigger_alert
import time

def evaluate_risk(session_id, action_type, req):
    """
    Evaluates the risk score of an attacker's session based on simple heuristic rules.
    risk_score =
    * +2 per login attempt
    * +10 if >10 attempts in 2 min
    * +15 if API abuse detected
    * +20 if fake dashboard accessed
    """
    score_increment = 0
    threat_level = 'Low'
    
    if action_type == 'login_attempt':
        score_increment += 2
        
    elif action_type == 'api_abuse':
        score_increment += 15
        
    elif action_type == 'dashboard_access':
        score_increment += 20
        
    elif action_type == 'admin_login_success':
        score_increment += 50
        
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        
        # Brute force detection (> threshold attempts in 2 mins)
        user_agent = req.headers.get('User-Agent', '').lower()
        threshold = 50 if "hydra" in user_agent else 5

        cursor.execute('''
            SELECT COUNT(*) as recent_attempts FROM attack_logs 
            WHERE session_id = ? AND timestamp >= datetime('now', '-2 minutes')
        ''', (session_id,))
        recent = cursor.fetchone()
        if recent and recent['recent_attempts'] > threshold:
            # Avoid giving multiple +10 penalties, maybe do it only when exactly hitting the threshold + 1
            if recent['recent_attempts'] == (threshold + 1): 
                 score_increment += 10
                 
        # Calculate new score
        cursor.execute("SELECT risk_score FROM sessions WHERE session_id = ?", (session_id,))
        row = cursor.fetchone()
        current_score = row['risk_score'] if row else 0
        
        new_score = current_score + score_increment
        
        if new_score >= current_app.config['RISK_THRESHOLD_HIGH']:
            threat_level = 'High'
        elif new_score >= current_app.config['RISK_THRESHOLD_MEDIUM']:
            threat_level = 'Medium'
            
        cursor.execute('''
            UPDATE sessions 
            SET risk_score = ?, threat_level = ?
            WHERE session_id = ?
        ''', (new_score, threat_level, session_id))
        
        conn.commit()
    finally:
        conn.close()
    
    # Check for alerts
    if threat_level == 'High' and current_score < current_app.config['RISK_THRESHOLD_HIGH']:
        # They just crossed to High
        trigger_alert(session_id, new_score, req.remote_addr, "High Risk Threshold Reached")
