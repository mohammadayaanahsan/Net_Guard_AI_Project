#!/usr/bin/env python3
"""
NetGuard AI - Backend Runner Script
Simplified startup script for the Flask backend server.

Usage:
    python run.py                          # Start in development mode
    python run.py --production             # Start in production mode
    python run.py --port 5000 --host 0.0.0.0  # Custom port/host
"""
import os
import sys
import argparse
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s'
)
logger = logging.getLogger(__name__)


def parse_arguments():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description='NetGuard AI Backend Server',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
    python run.py                          # Development mode (default)
    python run.py --production             # Production mode
    python run.py --port 8080             # Custom port
    python run.py --debug                 # Enable debug mode
    python run.py --no-bg-tasks           # Disable background tasks
        '''
    )
    
    parser.add_argument(
        '--production', 
        action='store_true',
        help='Run in production mode'
    )
    parser.add_argument(
        '--port', 
        type=int, 
        default=5000,
        help='Port to run the server on (default: 5000)'
    )
    parser.add_argument(
        '--host', 
        type=str, 
        default='0.0.0.0',
        help='Host to bind to (default: 0.0.0.0)'
    )
    parser.add_argument(
        '--debug', 
        action='store_true',
        help='Enable debug mode'
    )
    parser.add_argument(
        '--no-bg-tasks', 
        action='store_true',
        help='Disable background broadcasting tasks'
    )
    
    return parser.parse_args()


def main():
    """Main entry point."""
    args = parse_arguments()
    
    # Set environment variables based on arguments
    if args.production:
        os.environ['FLASK_ENV'] = 'production'
        os.environ['FLASK_DEBUG'] = 'False'
        logger.info("Starting in PRODUCTION mode")
    else:
        os.environ['FLASK_ENV'] = 'development'
        os.environ['FLASK_DEBUG'] = 'True' if args.debug else 'True'
        logger.info("Starting in DEVELOPMENT mode")
    
    os.environ['FLASK_PORT'] = str(args.port)
    os.environ['FLASK_HOST'] = args.host
    
    # Import and create app
    from app import create_app, create_socketio, start_background_tasks
    
    config_name = 'production' if args.production else 'development'
    app = create_app(config_name)
    socketio = create_socketio(app)
    
    # Start background tasks
    if not args.no_bg_tasks:
        try:
            start_background_tasks(socketio)
        except Exception as e:
            logger.warning(f"Could not start background tasks: {e}")
    
    # Print startup banner
    print("""
    ╔══════════════════════════════════════════════════════════╗
    ║                                                          ║
    ║   🛡️  NetGuard AI - Network Security Backend           ║
    ║                                                          ║
    ║   Real-Time Intrusion Detection System                   ║
    ║   Version: 1.0.0 | Academic Year: 2025-2026            ║
    ║                                                          ║
    ╚══════════════════════════════════════════════════════════╝
    """)
    
    logger.info(f"Server starting on http://{args.host}:{args.port}")
    logger.info(f"API Documentation: http://{args.host}:{args.port}/")
    logger.info(f"Health Check: http://{args.host}:{args.port}/api/health")
    logger.info("Press CTRL+C to stop the server")
    
    try:
        socketio.run(
            app,
            host=args.host,
            port=args.port,
            debug=args.debug or not args.production,
            use_reloader=False  # Prevent double startup
        )
    except KeyboardInterrupt:
        logger.info("Server stopped by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Server error: {e}", exc_info=True)
        sys.exit(1)


if __name__ == '__main__':
    main()
