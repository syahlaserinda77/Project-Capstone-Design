#!/usr/bin/env python3
# monitoring/nmap-worker/worker.py
# Enhanced Nmap Worker with CPU Load Simulation

import redis
import json
import time
import os
import threading
import psutil
from datetime import datetime

class EnhancedNmapWorker:
    def __init__(self):
        self.redis_url = os.environ.get('REDIS_URL', 'redis://redis:6379/0')
        self.worker_id = f"nmap-worker-{os.getpid()}"
        
        # Worker state
        self.status = 'STARTING'
        self.current_scan = None
        self.last_activity = datetime.now()
        self.cpu_load_thread = None
        self.stop_cpu_load = False
        
        # Connect to Redis
        try:
            self.redis_client = redis.Redis.from_url(self.redis_url)
            self.redis_client.ping()
            print("✅ Redis connection successful")
        except Exception as e:
            print(f"❌ Redis connection failed: {e}")
            exit(1)
        
        # Start status reporter thread
        self.status_thread = threading.Thread(target=self.report_status_loop, daemon=True)
        self.status_thread.start()
        
        print("🔄 Enhanced Nmap Worker initialized")
    
    def report_status_loop(self):
        """Background thread untuk report status dengan CPU monitoring"""
        while True:
            try:
                # Get current CPU and memory usage
                cpu_percent = psutil.cpu_percent(interval=1)
                memory_percent = psutil.virtual_memory().percent
                
                status_data = {
                    'worker_type': 'nmap',
                    'worker_id': self.worker_id,
                    'status': self.status,
                    'current_scan': self.current_scan,
                    'last_activity': self.last_activity.isoformat(),
                    'cpu_percent': cpu_percent,
                    'memory_percent': memory_percent,
                    'timestamp': datetime.now().isoformat()
                }
                
                # Store status in Redis with TTL
                self.redis_client.setex(
                    f'worker_status:nmap:{self.worker_id}',
                    30,  # 30 second TTL
                    json.dumps(status_data)
                )
                
                print(f"📊 Status: {self.status} | CPU: {cpu_percent:.1f}% | Memory: {memory_percent:.1f}%")
                time.sleep(10)
                
            except Exception as e:
                print(f"❌ Status report error: {e}")
                time.sleep(5)
    
    def simulate_cpu_load(self, duration):
        """Simulate CPU intensive work for monitoring visibility"""
        print(f"🔥 Starting CPU simulation for {duration} seconds...")
        
        def cpu_intensive_work():
            end_time = time.time() + duration
            iteration = 0
            
            while time.time() < end_time and not self.stop_cpu_load:
                # CPU intensive calculations (slightly different from nikto)
                result = sum(i * i * i * i for i in range(800))
                
                # Network-like operations simulation
                temp_data = [f"scan_{i}_{i*2}" for i in range(300)]
                processed_data = {item: len(item) for item in temp_data[:50]}
                
                iteration += 1
                if iteration % 1000 == 0:
                    print(f"🔥 CPU simulation running... ({iteration} iterations)")
                
                # Small delay to prevent 100% CPU
                time.sleep(0.002)  # Slightly different timing than nikto
            
            print(f"🔥 CPU simulation completed after {duration} seconds")
        
        # Run CPU work in background thread
        self.cpu_load_thread = threading.Thread(target=cpu_intensive_work, daemon=True)
        self.stop_cpu_load = False
        self.cpu_load_thread.start()
    
    def stop_cpu_simulation(self):
        """Stop CPU simulation"""
        self.stop_cpu_load = True
        if self.cpu_load_thread and self.cpu_load_thread.is_alive():
            print("🛑 Stopping CPU simulation...")
            self.cpu_load_thread.join(timeout=2)
    
    def handle_scan_signal(self, scan_data):
        """Handle scan signal from webapp"""
        scan_id = scan_data.get('scan_id', 'unknown')
        target = scan_data.get('target', 'unknown')
        scan_type = scan_data.get('scan_type', 'port')
        estimated_duration = scan_data.get('duration', 180)  # Default 3 minutes for nmap
        
        print(f"🚨 SCAN SIGNAL RECEIVED!")
        print(f"   📋 Scan ID: {scan_id}")
        print(f"   🎯 Target: {target}")
        print(f"   ⚙️  Type: {scan_type}")
        print(f"   ⏱️  Duration: {estimated_duration}s")
        
        # Update worker status
        self.status = 'SCANNING'
        self.current_scan = {
            'scan_id': scan_id,
            'target': target,
            'scan_type': scan_type,
            'started_at': datetime.now().isoformat(),
            'estimated_duration': estimated_duration
        }
        self.last_activity = datetime.now()
        
        print(f"📊 Status: IDLE → SCANNING")
        
        # Start CPU simulation
        self.simulate_cpu_load(estimated_duration)
        
        # Wait for scan completion or timeout
        time.sleep(estimated_duration)
        
        # Reset to idle
        self.stop_cpu_simulation()
        self.status = 'IDLE'
        self.current_scan = None
        self.last_activity = datetime.now()
        
        print(f"📊 Status: SCANNING → IDLE")
        print(f"✅ Nmap monitoring completed for scan {scan_id}")
    
    def listen_for_scan_signals(self):
        """Listen for scan signals from webapp"""
        print("🎧 NMAP WORKER READY - Monitoring for webapp scan signals")
        print(f"📡 Redis: {self.redis_url}")
        print(f"🔍 Listening on: nmap_scan_signal")
        
        self.status = 'IDLE'
        self.last_activity = datetime.now()
        
        while True:
            try:
                print("⏳ Waiting for scan signals... (standby)")
                
                # Listen for scan signals (30s timeout)
                signal_data = self.redis_client.blpop(['nmap_scan_signal'], timeout=30)
                
                if signal_data:
                    queue_name, signal_json = signal_data
                    scan_data = json.loads(signal_json.decode('utf-8'))
                    
                    print(f"📨 SCAN SIGNAL RECEIVED: {scan_data}")
                    
                    # Handle the scan signal
                    self.handle_scan_signal(scan_data)
                    
                    print("🎯 Signal handled, back to standby...")
                    
                else:
                    self.last_activity = datetime.now()
                    # Don't print "No signals" too often
                    
            except KeyboardInterrupt:
                print("🛑 Worker shutting down...")
                self.stop_cpu_simulation()
                self.status = 'STOPPED'
                break
                
            except Exception as e:
                print(f"❌ Worker error: {e}")
                self.status = 'ERROR'
                time.sleep(10)
                self.status = 'IDLE'

if __name__ == "__main__":
    print("🚀 Starting Enhanced Nmap Worker...")
    worker = EnhancedNmapWorker()
    worker.listen_for_scan_signals()