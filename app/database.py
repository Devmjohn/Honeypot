import sqlite3

def get_db_connection(db_path):
    conn = sqlite3.connect(db_path, timeout=30, check_same_thread=False)
    # Enable WAL mode for better concurrency during brute force attacks
    conn.execute('PRAGMA journal_mode=WAL')
    conn.row_factory = sqlite3.Row
    return conn

def init_db(db_path):
    conn = get_db_connection(db_path)
    cursor = conn.cursor()
    
    # Sessions table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS sessions (
        session_id TEXT PRIMARY KEY,
        ip_address TEXT,
        fingerprint TEXT,
        start_time DATETIME DEFAULT CURRENT_TIMESTAMP,
        last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
        total_requests INTEGER DEFAULT 0,
        risk_score INTEGER DEFAULT 0,
        threat_level TEXT DEFAULT 'Low'
    )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_sessions_ip ON sessions(ip_address)')
    
    # Attack Logs table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS attack_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT,
        ip_address TEXT,
        endpoint TEXT,
        username TEXT,
        password TEXT,
        user_agent TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        request_type TEXT,
        FOREIGN KEY(session_id) REFERENCES sessions(session_id)
    )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_attack_logs_session ON attack_logs(session_id)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_attack_logs_ip ON attack_logs(ip_address)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_attack_logs_timestamp ON attack_logs(timestamp)')
    
    # Behavior Logs table
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS behavior_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        session_id TEXT,
        action TEXT,
        metadata TEXT,
        timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(session_id) REFERENCES sessions(session_id)
    )
    ''')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_behavior_logs_session ON behavior_logs(session_id)')
    
    # Real Users table for administrative access
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT,
        role TEXT DEFAULT 'user'
    )
    ''')
    
    # Seed users if they don't exist
    cursor.execute('SELECT count(*) as count FROM users')
    if cursor.fetchone()['count'] == 0:
        import werkzeug.security as ws
        from flask import current_app
        # Handle cases where init_db is called outside of app context
        try:
            admin_u = current_app.config.get('ADMIN_USERNAME', '<admin_username>')
            admin_p = current_app.config.get('ADMIN_PASSWORD', '<admin_password>')
            a1_u = current_app.config.get('ANALYST1_USERNAME', '<analyst1_username>')
            a1_p = current_app.config.get('ANALYST1_PASSWORD', '<analyst1_password>')
            a2_u = current_app.config.get('ANALYST2_USERNAME', '<analyst2_username>')
            a2_p = current_app.config.get('ANALYST2_PASSWORD', '<analyst2_password>')
        except RuntimeError:
            # Fallbacks if run from a CLI script without context (though usually wrapped)
            import os
            admin_u = os.environ.get('ADMIN_USERNAME', '<admin_username>')
            admin_p = os.environ.get('ADMIN_PASSWORD', '<admin_password>')
            a1_u = os.environ.get('ANALYST1_USERNAME', '<analyst1_username>')
            a1_p = os.environ.get('ANALYST1_PASSWORD', '<analyst1_password>')
            a2_u = os.environ.get('ANALYST2_USERNAME', '<analyst2_username>')
            a2_p = os.environ.get('ANALYST2_PASSWORD', '<analyst2_password>')

        users_data = [
            (admin_u, ws.generate_password_hash(admin_p), "admin"),
            (a1_u, ws.generate_password_hash(a1_p), "user"),
            (a2_u, ws.generate_password_hash(a2_p), "user")
        ]
        cursor.executemany('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)', users_data)
    
    # Real Users table (Decoy Data)
    cursor.execute('''
    CREATE TABLE IF NOT EXISTS real_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        balance REAL,
        card_number TEXT
    )
    ''')
    
    # Insert initial user data from config if table is empty
    cursor.execute("SELECT COUNT(*) as count FROM real_users")
    if cursor.fetchone()['count'] == 0:
        try:
             u1 = current_app.config.get('ANALYST1_USERNAME', '<analyst1_username>')
             p1 = current_app.config.get('ANALYST1_PASSWORD', '<analyst1_password>')
             u2 = current_app.config.get('ANALYST2_USERNAME', '<analyst2_username>')
             p2 = current_app.config.get('ANALYST2_PASSWORD', '<analyst2_password>')
        except:
             import os
             u1 = os.environ.get('ANALYST1_USERNAME', '<analyst1_username>')
             p1 = os.environ.get('ANALYST1_PASSWORD', '<analyst1_password>')
             u2 = os.environ.get('ANALYST2_USERNAME', '<analyst2_username>')
             p2 = os.environ.get('ANALYST2_PASSWORD', '<analyst2_password>')
             
        cursor.execute("INSERT INTO real_users (username, password, balance, card_number) VALUES (?, ?, ?, ?)", 
                       (u1, p1, 42500.65, "4532 1098 4432 1234"))
        cursor.execute("INSERT INTO real_users (username, password, balance, card_number) VALUES (?, ?, ?, ?)", 
                       (u2, p2, 8920.10, "4532 8876 1123 5678"))
    
    conn.commit()
    conn.close()
