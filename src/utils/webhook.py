import threading
import queue
import time
import json
import urllib.request
import sys
from src.utils.common import SHUTDOWN_EVENT

class WebhookManager:
    _instance = None
    _queue = queue.Queue()
    _worker_thread = None

    @classmethod
    def start(cls, url):
        if not url or cls._worker_thread: return
        cls._url = url
        cls._worker_thread = threading.Thread(target=cls._process_queue, daemon=True)
        cls._worker_thread.start()

    @classmethod
    def send(cls, msg):
        if cls._worker_thread:
            cls._queue.put(msg)
    
    @classmethod
    def stop(cls):
        if cls._worker_thread and cls._worker_thread.is_alive():
            cls._queue.join()

    @classmethod
    def _process_queue(cls):
        while not SHUTDOWN_EVENT.is_set():
            try:
                msg = cls._queue.get(timeout=1)
                while not cls._queue.empty() and len(msg) < 1800:
                    try:
                        next_msg = cls._queue.get_nowait()
                        msg += f"\n{next_msg}"
                    except: break
                
                cls._dispatch_http(msg)
                cls._queue.task_done()
                time.sleep(1.2) 
            except queue.Empty: continue
            except: pass

    @classmethod
    def _dispatch_http(cls, content):
        try:
            payload = json.dumps({"content": content, "username": "Crypto-Breaker Bot"}).encode()
            req = urllib.request.Request(
                cls._url, 
                data=payload, 
                headers={'Content-Type': 'application/json', 'User-Agent': 'CryptoBreaker/1.0'}
            )
            urllib.request.urlopen(req, timeout=10)
        except Exception as e:
            sys.stderr.write(f"\n[!] WEBHOOK FAILED: {e}\n")