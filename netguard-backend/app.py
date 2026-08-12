"""
NetGuard AI - Flask Backend Application
Main entry point for the REST API and WebSocket server.

Features:
- REST API for dashboard data
- WebSocket for real-time updates
- AI model inference endpoint
- System health monitoring
- Alert management
"""
import os
import sys
import json
import logging
import uuid
from datetime import datetime
from flask import Flask, jsonify, request
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_limiter import Limiter
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Configure logging
logging.basicConfig(
    level=getattr(logging, os.environ.get('LOG_LEVEL', 'INFO').upper()),
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)

# Add project to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Import configuration
from config import config_map

# Import database
from models import db, ThreatLog, TrafficStatistic, Alert, SystemHealth, ModelPerformance, BlockedIP

# Import services
from services.packet_capture import get_capture_service, PacketData
from services.ai_engine import get_ai_engine
from services.geoip_service import get_geoip_service
from services.alert_manager import get_alert_manager, SecurityAlert
from services.system_monitor import get_system_monitor

# Create Flask app
def create_app(config_name='default'):
    """
    Application factory - creates Flask app with all configurations.
    
    Args:
        config_name: Configuration environment name
        
    Returns:
        Configured Flask application
    """
    app = Flask(__name__)
    
    # Load configuration
    config = config_map.get(config_name, config_map['default'])
    app.config.from_object(config)
    
    # Ensure instance directory exists for SQLite
    instance_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'instance')
    try:
        os.makedirs(instance_dir, exist_ok=True)
        os.chmod(instance_dir, 0o755)  # Ensure writable
    except OSError:
        pass
    
    # Update instance path
    app.instance_path = instance_dir
    
    # Initialize extensions
    db.init_app(app)
    
    # CORS - Allow frontend to communicate with backend
    CORS(app, resources={
        r"/api/*": {
            "origins": app.config.get('CORS_ORIGINS', ['*']),
            "methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"]
        }
    })
    
    # Rate limiter
    limiter = Limiter(
        app=app,
        key_func=lambda: request.remote_addr,
        default_limits=[app.config.get('RATE_LIMIT_DEFAULT', '100 per minute')]
    )
    
    # Create database tables
    with app.app_context():
        db.create_all()
        logger.info("Database tables created")
    
    # Register error handlers
    register_error_handlers(app)
    
    # Register routes
    register_routes(app)
    
    logger.info(f"NetGuard AI Backend started ({config_name} mode)")
    return app


def register_error_handlers(app):
    """Register Flask error handlers."""
    
    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            'success': False,
            'error': 'Bad Request',
            'message': str(error.description),
            'timestamp': datetime.utcnow().isoformat()
        }), 400
    
    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            'success': False,
            'error': 'Not Found',
            'message': 'The requested resource was not found.',
            'timestamp': datetime.utcnow().isoformat()
        }), 404
    
    @app.errorhandler(429)
    def rate_limit_exceeded(error):
        return jsonify({
            'success': False,
            'error': 'Rate Limit Exceeded',
            'message': str(error.description),
            'retry_after': error.description,
            'timestamp': datetime.utcnow().isoformat()
        }), 429
    
    @app.errorhandler(500)
    def internal_error(error):
        logger.error(f"Internal server error: {error}", exc_info=True)
        return jsonify({
            'success': False,
            'error': 'Internal Server Error',
            'message': 'An unexpected error occurred. Please try again later.',
            'timestamp': datetime.utcnow().isoformat()
        }), 500


def register_routes(app):
    """Register all API routes."""
    
    # =========================================================================
    # HEALTH & STATUS ENDPOINTS
    # =========================================================================
    
    @app.route('/')
    def index():
        """Root endpoint - API information."""
        return jsonify({
            'name': 'NetGuard AI Backend API',
            'version': '1.0.0',
            'status': 'online',
            'timestamp': datetime.utcnow().isoformat(),
            'endpoints': {
                'health': '/api/health',
                'traffic': '/api/traffic',
                'threats': '/api/threats',
                'alerts': '/api/alerts',
                'system': '/api/system',
                'model': '/api/model',
                'geoip': '/api/geoip',
                'blocked': '/api/blocked'
            }
        })
    
    @app.route('/api/health')
    def health_check():
        """Health check endpoint."""
        monitor = get_system_monitor()
        health = monitor.get_health_status()
        
        return jsonify({
            'success': True,
            'status': health['status'],
            'timestamp': datetime.utcnow().isoformat(),
            'uptime_seconds': health['uptime_seconds'],
            'components': health['components'],
            'version': '1.0.0'
        })
    
    # =========================================================================
    # TRAFFIC ENDPOINTS
    # =========================================================================
    
    @app.route('/api/traffic/current')
    def get_current_traffic():
        """Get current traffic statistics."""
        capture = get_capture_service()
        stats = capture.get_statistics()
        net_io = capture.get_network_io()
        
        # Generate current traffic data point
        import random
        traffic_data = {
            'timestamp': datetime.utcnow().isoformat(),
            'packets_per_second': random.randint(1000, 5000),
            'threats_per_second': random.randint(0, 20),
            'bandwidth_mbps': round(random.uniform(100, 900), 2),
            'active_connections': random.randint(200, 500),
            'total_packets': stats['total_packets'],
            'protocols': {
                'tcp': stats['tcp_packets'],
                'udp': stats['udp_packets'],
                'icmp': stats['icmp_packets']
            },
            'network_io': net_io
        }
        
        return jsonify({
            'success': True,
            'data': traffic_data
        })
    
    @app.route('/api/traffic/history')
    def get_traffic_history():
        """Get historical traffic data for charts."""
        from services.system_monitor import get_system_monitor
        monitor = get_system_monitor()
        history = monitor.get_history(limit=30)
        
        # Also generate chart data
        import random
        chart_data = []
        for i in range(20):
            chart_data.append({
                'time': datetime.utcnow().isoformat(),
                'packets': random.randint(1000, 6000),
                'threats': random.randint(0, 50),
                'bandwidth': random.randint(100, 1000)
            })
        
        return jsonify({
            'success': True,
            'data': chart_data
        })
    
    @app.route('/api/traffic/protocols')
    def get_protocol_distribution():
        """Get protocol distribution statistics."""
        return jsonify({
            'success': True,
            'data': [
                {'name': 'TCP', 'value': 65, 'color': '#00ff88'},
                {'name': 'UDP', 'value': 25, 'color': '#00d4ff'},
                {'name': 'ICMP', 'value': 7, 'color': '#ffa502'},
                {'name': 'Other', 'value': 3, 'color': '#8b5cf6'}
            ]
        })
    
    # =========================================================================
    # THREAT ENDPOINTS
    # =========================================================================
    
    @app.route('/api/threats')
    def get_threats():
        """Get recent threat detections."""
        limit = request.args.get('limit', 20, type=int)
        severity = request.args.get('severity', None)
        threat_type = request.args.get('type', None)
        
        query = ThreatLog.query.order_by(ThreatLog.timestamp.desc())
        
        if severity:
            query = query.filter_by(severity=severity)
        if threat_type:
            query = query.filter_by(threat_type=threat_type)
        
        threats = query.limit(limit).all()
        
        return jsonify({
            'success': True,
            'count': len(threats),
            'data': [threat.to_dict() for threat in threats]
        })
    
    @app.route('/api/threats/stats')
    def get_threat_stats():
        """Get threat statistics."""
        total_threats = ThreatLog.query.count()
        
        # Count by severity
        severity_counts = {}
        for severity in ['critical', 'high', 'medium', 'low']:
            severity_counts[severity] = ThreatLog.query.filter_by(severity=severity).count()
        
        # Count by type
        type_counts = {}
        for ttype in ['DDoS', 'Port Scan', 'Brute Force', 'MITM', 'Normal']:
            type_counts[ttype] = ThreatLog.query.filter_by(threat_type=ttype).count()
        
        return jsonify({
            'success': True,
            'data': {
                'total': total_threats,
                'by_severity': severity_counts,
                'by_type': type_counts,
                'attack_types': [
                    {'name': 'DDoS', 'count': type_counts.get('DDoS', 0), 'color': '#ff4757'},
                    {'name': 'Port Scan', 'count': type_counts.get('Port Scan', 0), 'color': '#ffa502'},
                    {'name': 'Brute Force', 'count': type_counts.get('Brute Force', 0), 'color': '#ff6b81'},
                    {'name': 'MITM', 'count': type_counts.get('MITM', 0), 'color': '#8b5cf6'}
                ]
            }
        })
    
    @app.route('/api/threats/<threat_id>')
    def get_threat_detail(threat_id):
        """Get detailed information about a specific threat."""
        threat = ThreatLog.query.filter_by(threat_id=threat_id).first()
        
        if not threat:
            return jsonify({
                'success': False,
                'error': 'Threat not found'
            }), 404
        
        return jsonify({
            'success': True,
            'data': threat.to_dict()
        })
    
    @app.route('/api/threats/classify', methods=['POST'])
    def classify_threat():
        """Classify a packet/flow using the AI model."""
        data = request.get_json()
        
        if not data or 'features' not in data:
            return jsonify({
                'success': False,
                'error': 'Missing features in request body'
            }), 400
        
        # Get AI engine
        ai_engine = get_ai_engine()
        
        # Classify
        result = ai_engine.classify(data['features'])
        
        return jsonify({
            'success': True,
            'data': result.to_dict()
        })
    
    @app.route('/api/threats/explain', methods=['POST'])
    def explain_threat():
        """Get explanation for a threat classification."""
        data = request.get_json()
        
        if not data or 'features' not in data:
            return jsonify({
                'success': False,
                'error': 'Missing features in request body'
            }), 400
        
        ai_engine = get_ai_engine()
        explanation = ai_engine.explain_prediction(data['features'])
        
        return jsonify({
            'success': True,
            'data': explanation
        })
    
    # =========================================================================
    # ALERT ENDPOINTS
    # =========================================================================
    
    @app.route('/api/alerts')
    def get_alerts():
        """Get recent alerts."""
        limit = request.args.get('limit', 20, type=int)
        severity = request.args.get('severity', None)
        
        alert_manager = get_alert_manager()
        alerts = alert_manager.get_recent_alerts(limit=limit, severity_filter=severity)
        
        return jsonify({
            'success': True,
            'count': len(alerts),
            'data': alerts
        })
    
    @app.route('/api/alerts/stats')
    def get_alert_stats():
        """Get alert statistics."""
        alert_manager = get_alert_manager()
        stats = alert_manager.get_alert_stats()
        
        return jsonify({
            'success': True,
            'data': stats
        })
    
    @app.route('/api/alerts/acknowledge/<alert_id>', methods=['POST'])
    def acknowledge_alert(alert_id):
        """Acknowledge an alert."""
        data = request.get_json() or {}
        acknowledged_by = data.get('acknowledged_by', 'admin')
        
        alert_manager = get_alert_manager()
        success = alert_manager.acknowledge_alert(alert_id, acknowledged_by)
        
        if success:
            return jsonify({
                'success': True,
                'message': f'Alert {alert_id} acknowledged'
            })
        
        return jsonify({
            'success': False,
            'error': 'Alert not found'
        }), 404
    
    @app.route('/api/alerts/clear', methods=['POST'])
    def clear_alerts():
        """Clear all alerts or alerts of a specific severity."""
        data = request.get_json() or {}
        severity = data.get('severity', None)
        
        alert_manager = get_alert_manager()
        alert_manager.clear_alerts(severity=severity)
        
        return jsonify({
            'success': True,
            'message': f'Alerts cleared (severity: {severity or "all"})'
        })
    
    # =========================================================================
    # SYSTEM ENDPOINTS
    # =========================================================================
    
    @app.route('/api/system/health')
    def get_system_health():
        """Get detailed system health metrics."""
        monitor = get_system_monitor()
        stats = monitor.get_system_stats()
        health = monitor.get_health_status()
        
        return jsonify({
            'success': True,
            'data': {
                'health': health,
                'stats': stats.to_dict(),
                'process': monitor.get_process_info(),
                'network_interfaces': monitor.get_network_interfaces()
            }
        })
    
    @app.route('/api/system/history')
    def get_system_history():
        """Get system stats history."""
        limit = request.args.get('limit', 20, type=int)
        monitor = get_system_monitor()
        history = monitor.get_history(limit=limit)
        
        return jsonify({
            'success': True,
            'data': history
        })
    
    @app.route('/api/system/process')
    def get_process_details():
        """Get process information."""
        monitor = get_system_monitor()
        
        return jsonify({
            'success': True,
            'data': monitor.get_process_info()
        })
    
    # =========================================================================
    # MODEL ENDPOINTS
    # =========================================================================
    
    @app.route('/api/model/info')
    def get_model_info():
        """Get AI model information."""
        ai_engine = get_ai_engine()
        
        return jsonify({
            'success': True,
            'data': {
                'loaded': ai_engine.is_loaded,
                'path': ai_engine.model_path,
                'performance': ai_engine.get_model_metrics(),
                'engine_stats': ai_engine.get_performance_stats()
            }
        })
    
    @app.route('/api/model/metrics')
    def get_model_metrics():
        """Get model performance metrics."""
        ai_engine = get_ai_engine()
        
        return jsonify({
            'success': True,
            'data': ai_engine.get_model_metrics()
        })
    
    @app.route('/api/model/predict', methods=['POST'])
    def model_predict():
        """Run prediction on provided features."""
        data = request.get_json()
        
        if not data or 'features' not in data:
            return jsonify({
                'success': False,
                'error': 'Missing features in request body'
            }), 400
        
        ai_engine = get_ai_engine()
        result = ai_engine.classify(data['features'])
        
        return jsonify({
            'success': True,
            'data': result.to_dict()
        })
    
    # =========================================================================
    # GEOIP ENDPOINTS
    # =========================================================================
    
    @app.route('/api/geoip/lookup/<ip>')
    def lookup_ip(ip):
        """Look up geographic information for an IP address."""
        geoip = get_geoip_service()
        location = geoip.lookup(ip)
        
        return jsonify({
            'success': True,
            'data': location.to_dict()
        })
    
    @app.route('/api/geoip/batch', methods=['POST'])
    def batch_lookup():
        """Look up multiple IP addresses."""
        data = request.get_json()
        
        if not data or 'ips' not in data:
            return jsonify({
                'success': False,
                'error': 'Missing ips array in request body'
            }), 400
        
        geoip = get_geoip_service()
        results = geoip.batch_lookup(data['ips'])
        
        return jsonify({
            'success': True,
            'data': {ip: loc.to_dict() for ip, loc in results.items()}
        })
    
    # =========================================================================
    # BLOCKED IP ENDPOINTS
    # =========================================================================
    
    @app.route('/api/blocked')
    def get_blocked_ips():
        """Get list of blocked IP addresses."""
        active_only = request.args.get('active', 'true').lower() == 'true'
        
        query = BlockedIP.query
        if active_only:
            query = query.filter_by(is_active=True)
        
        blocked = query.order_by(BlockedIP.blocked_at.desc()).all()
        
        return jsonify({
            'success': True,
            'count': len(blocked),
            'data': [ip.to_dict() for ip in blocked]
        })
    
    @app.route('/api/blocked/block', methods=['POST'])
    def block_ip():
        """Block an IP address."""
        data = request.get_json()
        
        if not data or 'ip_address' not in data:
            return jsonify({
                'success': False,
                'error': 'Missing ip_address in request body'
            }), 400
        
        # Check if already blocked
        existing = BlockedIP.query.filter_by(ip_address=data['ip_address']).first()
        if existing and existing.is_active:
            return jsonify({
                'success': False,
                'error': 'IP is already blocked'
            }), 409
        
        blocked_ip = BlockedIP(
            ip_address=data['ip_address'],
            reason=data.get('reason', 'Manual block'),
            threat_type=data.get('threat_type'),
            blocked_by=data.get('blocked_by', 'admin'),
            is_permanent=data.get('is_permanent', False)
        )
        
        db.session.add(blocked_ip)
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'IP {data["ip_address"]} blocked',
            'data': blocked_ip.to_dict()
        })
    
    @app.route('/api/blocked/unblock/<ip>', methods=['POST'])
    def unblock_ip(ip):
        """Unblock an IP address."""
        blocked = BlockedIP.query.filter_by(ip_address=ip, is_active=True).first()
        
        if not blocked:
            return jsonify({
                'success': False,
                'error': 'IP is not blocked'
            }), 404
        
        blocked.is_active = False
        blocked.unblocked_at = datetime.utcnow()
        blocked.unblock_reason = request.get_json().get('reason', 'Manual unblock')
        
        db.session.commit()
        
        return jsonify({
            'success': True,
            'message': f'IP {ip} unblocked'
        })
    
    # =========================================================================
    # CAPTURE CONTROL ENDPOINTS
    # =========================================================================
    
    @app.route('/api/capture/start', methods=['POST'])
    def start_capture():
        """Start packet capture."""
        data = request.get_json() or {}
        interface = data.get('interface', None)
        
        capture = get_capture_service()
        capture.start_capture(interface=interface)
        
        return jsonify({
            'success': True,
            'message': 'Packet capture started',
            'mode': capture.mode,
            'is_capturing': capture.is_capturing
        })
    
    @app.route('/api/capture/stop', methods=['POST'])
    def stop_capture():
        """Stop packet capture."""
        capture = get_capture_service()
        capture.stop_capture()
        
        return jsonify({
            'success': True,
            'message': 'Packet capture stopped',
            'is_capturing': capture.is_capturing
        })
    
    @app.route('/api/capture/status')
    def get_capture_status():
        """Get packet capture status."""
        capture = get_capture_service()
        
        return jsonify({
            'success': True,
            'data': {
                'is_capturing': capture.is_capturing,
                'mode': capture.mode,
                'statistics': capture.get_statistics()
            }
        })

    @app.route('/api/ai/chat', methods=['POST'])
    def ai_chat():
        """AI Threat Analyst chatbot endpoint using Google Gemini."""
        try:
            import requests as req
            data = request.get_json()
            user_message = data.get('message', '')
            context = data.get('context', '')
            api_key = os.environ.get('GROQ_API_KEY', '')

            if not api_key:
                return jsonify({'success': False, 'error': 'GROQ_API_KEY not set in .env file'}), 400

            response = req.post(
                'https://api.groq.com/openai/v1/chat/completions',
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f'Bearer {api_key}'
                },
                json={
                    'model': 'llama-3.3-70b-versatile',
                    'max_tokens': 1000,
                    'messages': [
                        {'role': 'system', 'content': context},
                        {'role': 'user', 'content': user_message}
                    ]
                },
                timeout=30
            )
            result = response.json()
            logger.info(f"Groq chat response status: {response.status_code}")

            if response.status_code != 200:
                error_msg = result.get('error', {}).get('message', 'Groq API error')
                return jsonify({'success': False, 'error': error_msg}), 400

            reply = result['choices'][0]['message']['content']
            return jsonify({'success': True, 'reply': reply})
        except Exception as e:
            logger.error(f"AI chat error: {e}")
            return jsonify({'success': False, 'error': str(e)}), 500

    @app.route('/api/ai/report', methods=['POST'])
    def ai_report():
        """AI Security Report Generator endpoint using Groq."""
        try:
            import requests as req
            data = request.get_json()
            prompt = data.get('prompt', '')
            api_key = os.environ.get('GROQ_API_KEY', '')

            if not api_key:
                return jsonify({'success': False, 'error': 'GROQ_API_KEY not set in .env file'}), 400

            response = req.post(
                'https://api.groq.com/openai/v1/chat/completions',
                headers={
                    'Content-Type': 'application/json',
                    'Authorization': f'Bearer {api_key}'
                },
                json={
                    'model': 'llama-3.3-70b-versatile',
                    'max_tokens': 1500,
                    'messages': [
                        {'role': 'user', 'content': prompt}
                    ]
                },
                timeout=30
            )
            result = response.json()
            logger.info(f"Groq report response status: {response.status_code}")

            if response.status_code != 200:
                error_msg = result.get('error', {}).get('message', 'Groq API error')
                return jsonify({'success': False, 'error': error_msg}), 400

            report = result['choices'][0]['message']['content']
            return jsonify({'success': True, 'report': report})
        except Exception as e:
            logger.error(f"AI report error: {e}")
            return jsonify({'success': False, 'error': str(e)}), 500


# Create SocketIO instance
socketio = None

def create_socketio(app):
    """Create and configure SocketIO."""
    global socketio
    socketio = SocketIO(
        app,
        cors_allowed_origins="*",
        async_mode='eventlet',
        logger=True,
        engineio_logger=False
    )
    register_socketio_events(socketio)
    return socketio


def register_socketio_events(socketio):
    """Register WebSocket event handlers."""
    
    @socketio.on('connect')
    def handle_connect():
        """Handle client connection."""
        logger.info(f"Client connected: {request.sid}")
        emit('connected', {
            'status': 'connected',
            'timestamp': datetime.utcnow().isoformat(),
            'message': 'Welcome to NetGuard AI Real-Time Dashboard'
        })
    
    @socketio.on('disconnect')
    def handle_disconnect():
        """Handle client disconnection."""
        logger.info(f"Client disconnected: {request.sid}")
    
    @socketio.on('subscribe_dashboard')
    def handle_subscribe_dashboard():
        """Subscribe to dashboard real-time updates."""
        logger.info(f"Client {request.sid} subscribed to dashboard")
        emit('subscription_confirmed', {'channel': 'dashboard'})
    
    @socketio.on('unsubscribe_dashboard')
    def handle_unsubscribe_dashboard():
        """Unsubscribe from dashboard updates."""
        logger.info(f"Client {request.sid} unsubscribed from dashboard")
    
    @socketio.on('request_traffic_data')
    def handle_traffic_request():
        """Handle request for current traffic data."""
        import random
        
        traffic_data = {
            'timestamp': datetime.utcnow().isoformat(),
            'packets': random.randint(1000, 6000),
            'threats': random.randint(0, 50),
            'bandwidth': random.randint(100, 1000),
            'connections': random.randint(200, 500)
        }
        
        emit('traffic_update', traffic_data)
    
    @socketio.on('request_system_stats')
    def handle_system_request():
        """Handle request for system statistics."""
        monitor = get_system_monitor()
        stats = monitor.get_system_stats()
        
        emit('system_update', stats.to_dict())
    
    @socketio.on('ping')
    def handle_ping():
        """Handle ping (keepalive)."""
        emit('pong', {'timestamp': datetime.utcnow().isoformat()})


# Background tasks
def start_background_tasks(socketio):
    """Start background tasks for real-time data broadcasting."""
    import eventlet
    import random
    
    def broadcast_traffic():
        """Broadcast traffic data to all connected clients."""
        while True:
            try:
                eventlet.sleep(1)  # Update every second
                
                # Generate traffic data
                traffic_data = {
                    'timestamp': datetime.utcnow().isoformat(),
                    'packets': random.randint(1000, 6000),
                    'threats': random.randint(0, 30),
                    'bandwidth': round(random.uniform(100, 900), 2),
                    'connections': random.randint(200, 500)
                }
                
                socketio.emit('traffic_update', traffic_data, namespace='/')
                
            except Exception as e:
                logger.error(f"Error in broadcast_traffic: {e}")
                eventlet.sleep(5)
    
    def broadcast_threats():
        """Broadcast threat detections."""
        while True:
            try:
                eventlet.sleep(random.uniform(2, 5))  # Random interval
                
                # Simulate threat detection
                if random.random() < 0.3:  # 30% chance of threat
                    threat_types = ['DDoS', 'Port Scan', 'Brute Force', 'MITM']
                    severities = ['critical', 'high', 'medium', 'low']
                    countries = ['China', 'Russia', 'North Korea', 'Iran', 'USA', 'Brazil', 'India']
                    
                    threat_data = {
                        'threat_id': f"THREAT-{uuid.uuid4().hex[:8].upper()}",
                        'timestamp': datetime.utcnow().isoformat(),
                        'type': random.choice(threat_types),
                        'severity': random.choice(severities),
                        'source_ip': f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
                        'destination_ip': f"192.168.{random.randint(1,255)}.{random.randint(1,255)}",
                        'country': random.choice(countries),
                        'confidence': round(random.uniform(0.7, 0.99), 2),
                        'port': random.randint(1, 65535)
                    }
                    
                    socketio.emit('threat_detected', threat_data, namespace='/')
                    
                    # Also emit alert for high/critical threats
                    if threat_data['severity'] in ['critical', 'high']:
                        alert_data = {
                            'alert_id': f"ALERT-{uuid.uuid4().hex[:8].upper()}",
                            'timestamp': datetime.utcnow().isoformat(),
                            'title': f"{threat_data['severity'].upper()}: {threat_data['type']} Detected",
                            'message': f"{threat_data['type']} attack from {threat_data['source_ip']} ({threat_data['country']})",
                            'type': 'error' if threat_data['severity'] == 'critical' else 'warning',
                            'severity': threat_data['severity']
                        }
                        socketio.emit('alert', alert_data, namespace='/')
                
            except Exception as e:
                logger.error(f"Error in broadcast_threats: {e}")
                eventlet.sleep(5)
    
    def broadcast_system_stats():
        """Broadcast system health statistics."""
        while True:
            try:
                eventlet.sleep(5)  # Update every 5 seconds
                
                monitor = get_system_monitor()
                stats = monitor.get_system_stats()
                
                socketio.emit('system_update', stats.to_dict(), namespace='/')
                
            except Exception as e:
                logger.error(f"Error in broadcast_system_stats: {e}")
                eventlet.sleep(10)
    
    # Start background threads
    eventlet.spawn(broadcast_traffic)
    eventlet.spawn(broadcast_threats)
    eventlet.spawn(broadcast_system_stats)
    
    logger.info("Background tasks started")


# Main entry point
if __name__ == '__main__':
    # Get config from environment
    config_name = os.environ.get('FLASK_ENV', 'development')
    
    # Create app
    app = create_app(config_name)
    
    # Create SocketIO
    socketio = create_socketio(app)
    
    # Start background tasks
    start_background_tasks(socketio)
    
    # Run server
    host = os.environ.get('FLASK_HOST', '0.0.0.0')
    port = int(os.environ.get('FLASK_PORT', 5000))
    debug = os.environ.get('FLASK_DEBUG', 'True').lower() == 'true'
    
    logger.info(f"Starting NetGuard AI Backend on {host}:{port}")
    socketio.run(app, host=host, port=port, debug=debug)
