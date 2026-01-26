import sys
import os
import json
import tempfile
import urllib.request
import time
from src.utils.common import PRINT_LOCK
from src.utils.webhook import WebhookManager
from src.config import HELP_DATA

MAX_RETRIES = 5

def safe_print(msg, is_error=False):
    with PRINT_LOCK:
        dest = sys.stderr if is_error else sys.stdout
        dest.write(msg + '\n')
        dest.flush()

def smart_input(prompt, default, allowed_options=None, help_key=None):
    attempts = 0
    valid_set = set(x.lower() for x in allowed_options) if allowed_options else None
    while attempts < MAX_RETRIES:
        try:
            user_in = input(f"{prompt} [{default}] (? help): ").strip()
        except EOFError:
            safe_print(f"\n[!] Input stream closed. Defaulting to: {default}", True)
            return default
        if user_in in ['?', 'help', 'list']:
            print(f"\n[?] Options for: {prompt}")
            if help_key and help_key in HELP_DATA:
                for k, v in HELP_DATA[help_key].items():
                    print(f"    {k.ljust(10)} : {v}")
            elif allowed_options:
                print(f"    Available: {', '.join(allowed_options)}")
            print()
            continue
        if not user_in: return default
        if valid_set:
            if user_in.lower() not in valid_set:
                attempts += 1
                continue
        return user_in
    sys.exit(1)

class UI:
    @staticmethod
    def banner():
        print(r"""
      ______                  __           ____                  __            
     / ____/______  ______  / /_____     / __ )________  ____ _/ /_____  _____
    / /   / ___/ / / / __ \/ __/ __ \   / __  / ___/ _ \/ __ `/ //_/ _ \/ ___/
   / /___/ /  / /_/ / /_/ / /_/ /_/ /  / /_/ / /  /  __/ /_/ / ,< /  __/ /    
   \____/_/   \__, / .___/\__/\____/  /_____/_/   \___/\__,_/_/|_|\___/_/     
             /____/_/                                             v1.0-MODULAR
        """)
        print("    [!] SYSTEM: Queue-based Throttling Active.")
    @staticmethod
    def progress(current, speed, found):
        sys.stderr.write(f"\r[>] Bytes/Lines: {current} | Speed: {speed:.0f} k/s | Found: {found}")
        sys.stderr.flush()
    @staticmethod
    def success(res, webhook_manager=None):
        tid, key, desc, pt, saved = res
        if tid == 'SYSTEM':
            safe_print(f"\n{desc}", True)
            return
        msg_log = f"CRACKED: {tid} | Key: {key} | Type: {desc}"
        with PRINT_LOCK:
            print(f"\n\n[+] {msg_log}")
            if saved: print(f"    Status: Saved to disk (Auto-Save Active)")
        if webhook_manager:
            webhook_manager.send(f"🚨 **{msg_log}**")