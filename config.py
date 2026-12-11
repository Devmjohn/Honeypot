import os
from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
# Load environment variables from .env file
load_dotenv(os.path.join(BASE_DIR, '.env'), override=True)

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY', '<secret_key>')
    DB_PATH = os.path.join(BASE_DIR, 'honeypot.db')
    
    # Credentials Configs
    ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME', '<admin_username>')
    ADMIN_PASSWORD = os.environ.get('ADMIN_PASSWORD', '<admin_password>')
    
    ANALYST1_USERNAME = os.environ.get('ANALYST1_USERNAME', '<analyst1_username>')
    ANALYST1_PASSWORD = os.environ.get('ANALYST1_PASSWORD', '<analyst1_password>')
    
    ANALYST2_USERNAME = os.environ.get('ANALYST2_USERNAME', '<analyst2_username>')
    ANALYST2_PASSWORD = os.environ.get('ANALYST2_PASSWORD', '<analyst2_password>')
    
    # Alerting configurations
    TELEGRAM_BOT_TOKEN = os.environ.get('TELEGRAM_BOT_TOKEN', '<telegram_bot_token>')
    TELEGRAM_CHAT_ID = os.environ.get('TELEGRAM_CHAT_ID', '<telegram_chat_id>')
    
    SMTP_SERVER = os.environ.get('SMTP_SERVER', 'smtp.gmail.com')
    # Defaulting to string first, then handle fallback inline if it fails
    _smtp_port_raw = os.environ.get('SMTP_PORT', '587')
    SMTP_PORT = int(_smtp_port_raw) if _smtp_port_raw.isdigit() else 587
    
    SMTP_USER = os.environ.get('SMTP_USER', '<smtp_user>')
    SMTP_PASS = os.environ.get('SMTP_PASS', '<smtp_pass>')
    ALERT_EMAIL = os.environ.get('ALERT_EMAIL', '<alert_email>')
    
    # Thresholds
    RISK_THRESHOLD_MEDIUM = 5
    RISK_THRESHOLD_HIGH = 15
