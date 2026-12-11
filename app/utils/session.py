import hashlib
import json
from flask import request
from app.database import get_db_connection
from flask import current_app

def generate_fingerprint(req):
    """Generate a unique fingerprint based on headers and IP."""
    elements = [
        str(req.remote_addr or ''),
        str(req.headers.get('User-Agent', '')),
        str(req.headers.get('Accept-Language', '')),
        str(req.headers.get('Accept-Encoding', ''))
    ]
    return hashlib.sha256('-'.join(elements).encode()).hexdigest()

def track_session(req):
    """
    Ensure the attacker has a session.
    If new, create it. Update last_activity if exists.
    Returns session_id.
    """
    ip_address = req.remote_addr
    fingerprint = generate_fingerprint(req)
    
    # We use fingerprint as a weak primary session ID to track across different basic requests
    # If a real session cookie exists we could use it, but for a honeypot, tracking by IP+Fingerprint is more robust
    session_id = hashlib.md5(f"{ip_address}-{fingerprint}".encode()).hexdigest()
    
    conn = get_db_connection(current_app.config['DB_PATH'])
    try:
        cursor = conn.cursor()
        
        # Use INSERT OR IGNORE to handle race conditions where two threads try to insert the same session
        cursor.execute('''
            INSERT OR IGNORE INTO sessions (session_id, ip_address, fingerprint)
            VALUES (?, ?, ?)
        ''', (session_id, ip_address, fingerprint))
        
        # Always update last_activity and total_requests
        cursor.execute('''
            UPDATE sessions 
            SET last_activity = CURRENT_TIMESTAMP, total_requests = total_requests + 1
            WHERE session_id = ?
        ''', (session_id,))
            
        conn.commit()
    finally:
        conn.close()
    
    return session_id

def log_behavior(session_id, action, metadata):
    conn = get_db_connection(current_app.config['DB_PATH'])
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO behavior_logs (session_id, action, metadata)
        VALUES (?, ?, ?)
    ''', (session_id, action, json.dumps(metadata)))
    conn.commit()
    conn.close()
    
def get_session_score(session_id):
    conn = get_db_connection(current_app.config['DB_PATH'])
    cursor = conn.cursor()
    cursor.execute("SELECT risk_score, threat_level FROM sessions WHERE session_id = ?", (session_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else {'risk_score': 0, 'threat_level': 'Low'}
