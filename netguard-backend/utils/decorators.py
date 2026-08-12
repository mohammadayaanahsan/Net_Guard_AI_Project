"""
NetGuard AI - Decorators
Custom decorators for authentication, logging, and error handling.
"""
import functools
import logging
import time
from flask import request, jsonify

logger = logging.getLogger(__name__)


def require_api_key(f):
    """Decorator to require API key for endpoint access."""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        
        # In production, validate against database
        if not api_key:
            return jsonify({
                'success': False,
                'error': 'API key required',
                'message': 'Please provide a valid API key in the X-API-Key header'
            }), 401
        
        return f(*args, **kwargs)
    return decorated_function


def log_request(f):
    """Decorator to log API requests."""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        start_time = time.time()
        
        logger.info(f"Request: {request.method} {request.path} from {request.remote_addr}")
        
        response = f(*args, **kwargs)
        
        duration = (time.time() - start_time) * 1000
        logger.info(f"Response: {request.method} {request.path} completed in {duration:.2f}ms")
        
        return response
    return decorated_function


def handle_exceptions(f):
    """Decorator to handle exceptions gracefully."""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except Exception as e:
            logger.error(f"Error in {f.__name__}: {str(e)}", exc_info=True)
            return jsonify({
                'success': False,
                'error': 'Internal Server Error',
                'message': str(e)
            }), 500
    return decorated_function


def cache_response(timeout=60):
    """Decorator to cache API responses."""
    cache = {}
    
    def decorator(f):
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            cache_key = f"{request.path}?{request.query_string.decode()}"
            
            # Check cache
            if cache_key in cache:
                cached_response, timestamp = cache[cache_key]
                if time.time() - timestamp < timeout:
                    return cached_response
            
            # Generate response
            response = f(*args, **kwargs)
            cache[cache_key] = (response, time.time())
            
            return response
        return decorated_function
    return decorator


def require_json(f):
    """Decorator to require JSON content type."""
    @functools.wraps(f)
    def decorated_function(*args, **kwargs):
        if request.method in ['POST', 'PUT', 'PATCH']:
            if not request.is_json:
                return jsonify({
                    'success': False,
                    'error': 'Content-Type must be application/json'
                }), 400
        
        return f(*args, **kwargs)
    return decorated_function


def rate_limit_custom(max_requests=100, window=60):
    """Custom rate limiter decorator."""
    requests_log = {}
    
    def decorator(f):
        @functools.wraps(f)
        def decorated_function(*args, **kwargs):
            client_ip = request.remote_addr
            current_time = time.time()
            
            # Clean old entries
            if client_ip in requests_log:
                requests_log[client_ip] = [
                    req_time for req_time in requests_log[client_ip]
                    if current_time - req_time < window
                ]
            else:
                requests_log[client_ip] = []
            
            # Check limit
            if len(requests_log[client_ip]) >= max_requests:
                return jsonify({
                    'success': False,
                    'error': 'Rate limit exceeded',
                    'message': f'Maximum {max_requests} requests per {window} seconds',
                    'retry_after': window
                }), 429
            
            # Log request
            requests_log[client_ip].append(current_time)
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator
