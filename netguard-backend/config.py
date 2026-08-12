"""
NetGuard AI - Configuration Module
Central configuration for Flask app, database, and services.
"""
import os
from datetime import timedelta


class Config:
    """Base configuration for NetGuard AI Backend."""
    
    # Flask Core
    SECRET_KEY = os.environ.get('SECRET_KEY', 'netguard-ai-dev-key-2025')
    
    # Database - Use absolute path to ensure SQLite can create the file
    BASEDIR = os.path.abspath(os.path.dirname(__file__))
    INSTANCE_DIR = os.path.join(BASEDIR, 'instance')
    os.makedirs(INSTANCE_DIR, exist_ok=True)  # Ensure instance directory exists
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL', 
        f'sqlite:///{os.path.join(INSTANCE_DIR, "netguard.db")}'
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO = False  # Set True for SQL query debugging
    
    # SocketIO
    SOCKETIO_ASYNC_MODE = os.environ.get('SOCKETIO_ASYNC_MODE', 'eventlet')
    SOCKETIO_CORS_ALLOWED_ORIGINS = "*"
    
    # CORS
    CORS_ORIGINS = os.environ.get(
        'CORS_ORIGINS', 
        'http://localhost:5173,http://localhost:3000,http://localhost:5000'
    ).split(',')
    
    # AI Model
    MODEL_PATH = os.environ.get('MODEL_PATH', 'models/trained/netguard_model.pkl')
    MODEL_CONFIDENCE_THRESHOLD = float(os.environ.get('MODEL_CONFIDENCE_THRESHOLD', '0.7'))
    
    # GeoIP
    GEOIP_DB_PATH = os.environ.get('GEOIP_DB_PATH', 'models/geoip/GeoLite2-City.mmdb')
    
    # Alert Thresholds
    CRITICAL_ALERT_THRESHOLD = float(os.environ.get('CRITICAL_ALERT_THRESHOLD', '0.9'))
    HIGH_ALERT_THRESHOLD = float(os.environ.get('HIGH_ALERT_THRESHOLD', '0.75'))
    MEDIUM_ALERT_THRESHOLD = float(os.environ.get('MEDIUM_ALERT_THRESHOLD', '0.5'))
    
    # Network
    NETWORK_INTERFACE = os.environ.get('NETWORK_INTERFACE', 'eth0')
    CAPTURE_TIMEOUT = int(os.environ.get('CAPTURE_TIMEOUT', '60'))
    
    # Dashboard
    DASHBOARD_UPDATE_INTERVAL = float(os.environ.get('DASHBOARD_UPDATE_INTERVAL', '1.0'))
    
    # Security
    JWT_EXPIRATION = timedelta(hours=24)
    RATE_LIMIT_DEFAULT = "100 per minute"
    
    # Logging
    LOG_FORMAT = '%(asctime)s [%(levelname)s] %(name)s: %(message)s'
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')


class DevelopmentConfig(Config):
    """Development configuration."""
    DEBUG = True
    SQLALCHEMY_ECHO = True


class ProductionConfig(Config):
    """Production configuration."""
    DEBUG = False
    
    # In production, use stronger security
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    # Stricter rate limiting
    RATE_LIMIT_DEFAULT = "60 per minute"


class TestingConfig(Config):
    """Testing configuration."""
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False


config_map = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}
