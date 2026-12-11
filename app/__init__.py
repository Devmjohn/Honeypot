from flask import Flask
from config import Config
from app.database import init_db

def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Initialize DB
    init_db(app.config['DB_PATH'])

    # Register Blueprints
    from app.routes.web_honeypot import web_bp
    from app.routes.api_honeypot import api_bp
    from app.routes.deception import deception_bp
    from app.routes.dashboard import dashboard_bp

    app.register_blueprint(web_bp)
    app.register_blueprint(api_bp, url_prefix='/api')
    app.register_blueprint(deception_bp, url_prefix='/internal')
    app.register_blueprint(dashboard_bp)

    @app.errorhandler(500)
    def internal_error(error):
        return "Internal Server Error - Invalid credentials. Analysis in progress.", 500

    @app.errorhandler(404)
    def not_found_error(error):
        return "Path not found - Invalid request. Security logs updated.", 404

    return app
