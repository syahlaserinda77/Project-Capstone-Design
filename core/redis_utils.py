# core/redis_utils.py
# Redis helper functions for worker communication

import redis
import json
import time
import uuid
from django.conf import settings

def get_redis_client():
    """Get Redis client connection"""
    try:
        redis_url = getattr(settings, 'REDIS_URL', 'redis://redis:6379/0')
        client = redis.from_url(redis_url)
        client.ping()  # Test connection
        return client
    except Exception as e:
        print(f"❌ Redis connection failed: {e}")
        return None

def send_scan_signal(tool, target, scan_type, estimated_duration=120):
    """
    Send scan signal to worker containers
    
    Args:
        tool (str): 'nikto' or 'nmap'
        target (str): Target URL/IP
        scan_type (str): Type of scan
        estimated_duration (int): Expected scan duration in seconds
    
    Returns:
        bool: True if signal sent successfully, False otherwise
    """
    try:
        client = get_redis_client()
        if not client:
            print("❌ Cannot send signal - Redis not available")
            return False
        
        # Generate unique scan ID
        scan_id = str(uuid.uuid4())[:8]
        
        # Prepare signal data
        signal_data = {
            'scan_id': scan_id,
            'target': target,
            'scan_type': scan_type,
            'duration': estimated_duration,
            'timestamp': time.time(),
            'webapp_initiated': True
        }
        
        # Determine queue name
        queue_name = f"{tool}_scan_signal"
        
        # Send signal to worker
        client.lpush(queue_name, json.dumps(signal_data))
        
        print(f"✅ Signal sent to {tool} worker:")
        print(f"   📋 Scan ID: {scan_id}")
        print(f"   🎯 Target: {target}")
        print(f"   ⚙️  Type: {scan_type}")
        print(f"   ⏱️  Duration: {estimated_duration}s")
        print(f"   📡 Queue: {queue_name}")
        
        return True
        
    except Exception as e:
        print(f"❌ Error sending scan signal: {e}")
        return False

def estimate_scan_duration(tool, scan_type):
    """
    Estimate scan duration based on tool and scan type
    
    Returns:
        int: Estimated duration in seconds
    """
    
    if tool == 'nikto':
        duration_map = {
            'basic': 120,    # 2 minutes
            'full': 300,     # 5 minutes
            'ssl': 90,       # 1.5 minutes
            'custom': 180    # 3 minutes
        }
        return duration_map.get(scan_type, 120)
    
    elif tool == 'nmap':
        duration_map = {
            'port': 180,        # 3 minutes
            'vuln': 600,        # 10 minutes
            'os': 240,          # 4 minutes
            'script': 480,      # 8 minutes
            'aggressive': 720   # 12 minutes
        }
        return duration_map.get(scan_type, 180)
    
    return 120  # Default 2 minutes

def get_worker_status():
    """
    Get current status of all workers
    
    Returns:
        dict: Worker status information
    """
    try:
        client = get_redis_client()
        if not client:
            return {}
        
        status = {
            'nikto_workers': [],
            'nmap_workers': []
        }
        
        # Get nikto worker status
        for key in client.scan_iter(match="worker_status:nikto:*"):
            worker_data = client.get(key)
            if worker_data:
                status['nikto_workers'].append(json.loads(worker_data))
        
        # Get nmap worker status  
        for key in client.scan_iter(match="worker_status:nmap:*"):
            worker_data = client.get(key)
            if worker_data:
                status['nmap_workers'].append(json.loads(worker_data))
        
        return status
        
    except Exception as e:
        print(f"❌ Error getting worker status: {e}")
        return {}

def cleanup_old_signals():
    """Clean up old scan signals (housekeeping)"""
    try:
        client = get_redis_client()
        if not client:
            return False
        
        # Clean up old signals (just in case)
        signals_cleaned = 0
        for queue in ['nikto_scan_signal', 'nmap_scan_signal']:
            # Remove old signals (keep only recent ones)
            queue_length = client.llen(queue)
            if queue_length > 10:  # Keep max 10 signals
                removed = client.ltrim(queue, 0, 9)
                signals_cleaned += queue_length - 10
        
        if signals_cleaned > 0:
            print(f"🧹 Cleaned up {signals_cleaned} old signals")
        
        return True
        
    except Exception as e:
        print(f"❌ Error during cleanup: {e}")
        return False