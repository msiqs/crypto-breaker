#!/usr/bin/env python3
import argparse
import base64
import binascii
import hashlib
import concurrent.futures
import string
import sys
import time
import os
import urllib.request
import itertools
import json
import importlib.util
import logging
import signal
import threading
import queue
import tempfile
import math
import csv
import multiprocessing
import gzip
import zlib
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Optional, List, Tuple

try:
    from Crypto.Cipher import AES, ChaCha20
    from Crypto.Util.Padding import unpad
except ImportError:
    sys.exit("[!] Critical Error: 'pycryptodome' not found. Run: pip install pycryptodome")

"""
Crypto-Breaker v1.0 (Public Release)
Author: Matheus Siqueira
Description: A modular, high-performance cryptographic offensive tool.
             Features: 
             - Smart Throttled Webhooks
             - O(1) Resume & Byte-Seeking
             - ChaCha20/Poly1305 & AES Support
             - Matryoshka Recursive Unpacking
             - Plugin System for Custom KDFs
"""

DOC_LINK = "https://github.com/msiqs/crypto-breaker/blob/main/README.md"
MAX_RETRIES = 5
MAX_UNPACK_SIZE = 100 * 1024 * 1024
SHUTDOWN_EVENT = threading.Event()
PLUGIN_FUNC = None
PRINT_LOCK = multiprocessing.Lock()
SENTINEL = object()

MAGIC_SIGS = { 
    b'SQLite': 'DB', b'\x89PNG': 'PNG', b'\xff\xd8\xff': 'JPG', 
    b'%PDF': 'PDF', b'PK': 'ZIP', b'{\n': 'JSON', b'<?xml': 'XML',
    b'\x7fELF': 'ELF', b'MZ': 'PE', b'\xca\xfe\xba\xbe': 'JAVA CLASS'
}

HELP_DATA = {
    'MODES': {'A': 'AES Decryption', 'H': 'Hash Cracking', 'B': 'Batch Processing', 'C': 'ChaCha20'},
    'FORMATS': {'base64': 'Standard Base64', 'hex': 'Hexadecimal string', 'raw': 'Raw binary'},
    'AES_MODES': {'CBC': 'Cipher Block Chaining', 'GCM': 'Galois/Counter Mode', 'ECB': 'Electronic Codebook', 'CTR': 'Counter Mode'},
    'STRATEGIES': {'custom': 'Plugin Required', 'legacy': 'SHA1 -> MD5', 'plain': 'Pass as Key', 'md5': 'MD5(Pass)', 'pbkdf2_sha1': 'Standard KDF'}
}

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
        """Blocks shutdown until all messages are dispatched."""
        if cls._worker_thread and cls._worker_thread.is_alive():
            cls._queue.join()

    @classmethod
    def _process_queue(cls):
        while not SHUTDOWN_EVENT.is_set():
            try:
                msg = cls._queue.get(timeout=1)
                # Smart batching to avoid flooding the API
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

@dataclass
class TargetConfig:
    id: str
    ciphertext: bytes
    iv: Optional[bytes] = None
    tag: Optional[bytes] = None
    salt: bytes = b''
    output_path: Optional[str] = None 
    target_hash: str = '' 

@dataclass
class CryptoConfig:
    cipher_type: str = 'AES'
    mode: str = ''
    strategy: str = ''
    key_size: int = 32
    iter_count: int = 1000
    ignore_heuristics: bool = False
    smart_encoding: bool = True
    mangle_level: int = 0
    throttle: float = 0.0
    disable_slice: bool = False
    webhook_url: Optional[str] = None

def safe_print(msg, is_error=False):
    with PRINT_LOCK:
        dest = sys.stderr if is_error else sys.stdout
        dest.write(msg + '\n')
        dest.flush()

def safe_decompress(data, method='gzip'):
    try:
        if method == 'gzip':
            if len(data) * 100 > MAX_UNPACK_SIZE: return None 
            res = gzip.decompress(data)
            if len(res) > MAX_UNPACK_SIZE: return None
            return res
        elif method == 'zlib':
            dobj = zlib.decompressobj()
            res = dobj.decompress(data, MAX_UNPACK_SIZE)
            if dobj.unconsumed_tail: return None 
            return res
    except: return None
    return None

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

def init_worker(plugin_path):
    global PLUGIN_FUNC
    if plugin_path:
        try:
            spec = importlib.util.spec_from_file_location("c", plugin_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, 'derive'): PLUGIN_FUNC = mod.derive
        except: pass

def key_derive(cand, cfg, salt) -> Tuple[Optional[bytes], Optional[str]]:
    s = cfg.strategy
    k = None
    err = None
    
    if s == 'plain': k = cand
    elif s == 'md5': k = hashlib.md5(cand).hexdigest().encode()
    elif s == 'sha1': k = hashlib.sha1(cand).hexdigest().encode()
    elif s == 'sha256': k = hashlib.sha256(cand).digest()
    elif s.startswith('pbkdf2_'): 
        eff_salt = salt if salt else b''
        k = hashlib.pbkdf2_hmac(s.split('_')[1], cand, eff_salt, cfg.iter_count, 32)
    elif s == 'custom':
        if PLUGIN_FUNC:
            try: 
                res = PLUGIN_FUNC(cand.decode('utf-8','ignore'), salt)
                if isinstance(res, bytes): k = res
            except Exception as e:
                return None, f"Custom Plugin Error: {e}"
        else:
            return None, "Strategy 'custom' selected but no plugin loaded."
    else: 
        s1 = hashlib.sha1(cand).hexdigest()
        k = hashlib.md5(s1.encode()).hexdigest().encode()
        
    if k:
        return k[:cfg.key_size].ljust(cfg.key_size, b'\0'), None
    return None, err

def recursive_analyze(data: bytes, depth=0) -> Tuple[bool, Optional[str], bytes]:
    if not data or depth > 3: return False, None, data
    for s, d in MAGIC_SIGS.items(): 
        if data.startswith(s): return True, f"[MAGIC] {d}", data
    
    if data.startswith(b'\x1f\x8b'):
        unpacked = safe_decompress(data, 'gzip')
        if unpacked:
            ok, desc, final_data = recursive_analyze(unpacked, depth + 1)
            if ok: return True, f"{desc} (via GZIP)", final_data
            return True, "[MAGIC] GZIP Archive", unpacked
    
    if len(data) > 2 and data.startswith(b'\x78') and data[1] in [0x01, 0x9C, 0xDA]:
        unpacked = safe_decompress(data, 'zlib')
        if unpacked:
            ok, desc, final_data = recursive_analyze(unpacked, depth + 1)
            if ok: return True, f"{desc} (via ZLIB)", final_data
            return True, "[MAGIC] ZLIB Data", unpacked

    if depth < 2 and len(data) > 16 and b' ' not in data[:20]:
        if all(c in b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_\n\r' for c in data[:64]):
            try:
                try: unpacked = base64.b64decode(data, validate=True)
                except: unpacked = base64.urlsafe_b64decode(data)
                ok, desc, final_data = recursive_analyze(unpacked, depth + 1)
                if ok: return True, f"{desc} (via B64)", final_data
            except: pass

    try:
        s = data[:512].decode('utf-8')
        if len(s) > 0:
            printable_ratio = sum(1 for c in s if c in string.printable) / len(s)
            if printable_ratio > 0.85: 
                if s.strip().startswith('{') and s.strip().endswith('}'):
                    return True, "[TEXT] JSON", data
                return True, "[TEXT]", data
    except: pass
    
    if len(data) > 64:
        c = Counter(data[:1024]); l = len(data[:1024])
        e = -sum((n/l)*math.log2(n/l) for n in c.values())
        if e < 6.0: return True, f"[ENTROPY] Low ({e:.2f})", data
    return False, None, data

def mangle_candidate(word: str, level: int):
    yield word
    if level >= 1:
        yield word.capitalize(); yield word.upper(); yield word.lower()
        yield word+"123"; yield word+"!"; yield word+"2024"
    if level >= 2:
        leet_map = str.maketrans({'a': '@', 'A': '@', 'e': '3', 'E': '3', 'i': '1', 'I': '1', 'o': '0', 'O': '0', 's': '$', 'S': '$'})
        leet_word = word.translate(leet_map)
        if leet_word != word:
            yield leet_word; yield leet_word + "123"

def process_crypto_batch(candidates, targets: List[TargetConfig], cfg: CryptoConfig):
    if SHUTDOWN_EVENT.is_set(): return None
    res = []
    local_plugin_error_shown = False
    if cfg.throttle > 0: time.sleep(cfg.throttle)

    for base_word in candidates:
        if SHUTDOWN_EVENT.is_set(): break
        prepared_candidates = []
        variants = set(mangle_candidate(base_word, cfg.mangle_level))
        for mut in variants:
            if cfg.smart_encoding:
                prepared_candidates.append(mut.encode('utf-8'))
                if not mut.isascii():
                    try: prepared_candidates.append(mut.encode('latin-1'))
                    except: pass
            else:
                prepared_candidates.append(mut.encode('utf-8'))

        for b_cand in prepared_candidates:
            last_salt = SENTINEL
            last_key = None
            
            for tgt in targets:
                if tgt.salt != last_salt:
                    last_key, err = key_derive(b_cand, cfg, tgt.salt)
                    if err:
                        if not local_plugin_error_shown:
                            res.append(('SYSTEM', '', f"[ERROR] {err}", None, False))
                            local_plugin_error_shown = True
                        last_key = None
                    last_salt = tgt.salt
                
                if last_key is None: continue

                eff_iv, eff_ct, eff_tag = tgt.iv, tgt.ciphertext, tgt.tag
                pt = None; desc = ""

                if cfg.cipher_type == 'CHACHA20':
                    try:
                        if not eff_iv or len(eff_iv) not in [8, 12, 24]:
                            if len(eff_ct) > 12: eff_iv = eff_ct[:8]; eff_ct = eff_ct[8:]
                        cipher = ChaCha20.new(key=last_key, nonce=eff_iv)
                        temp_pt = cipher.decrypt(eff_ct)
                        ok, d, unpacked = recursive_analyze(temp_pt)
                        if ok: pt = unpacked; desc = f"[HEURISTIC] ChaCha20: {d}"
                    except: pass
                else: 
                    if not cfg.disable_slice:
                        try:
                            if cfg.mode == 'GCM':
                                if not eff_iv and len(eff_ct) >= 29: eff_iv = eff_ct[:12]; eff_ct = eff_ct[12:]
                                if not eff_tag and len(eff_ct) > 16: eff_tag = eff_ct[-16:]; eff_ct = eff_ct[:-16]
                            elif cfg.mode == 'CBC' and not eff_iv and len(eff_ct) >= 32:
                                eff_iv = eff_ct[:16]; eff_ct = eff_ct[16:]
                        except: pass
                    try:
                        if cfg.mode == 'GCM':
                            try:
                                if eff_iv and eff_tag:
                                    cipher = AES.new(last_key, AES.MODE_GCM, nonce=eff_iv)
                                    pt = cipher.decrypt_and_verify(eff_ct, eff_tag)
                                    desc = "[AUTH] GCM Verified"
                            except ValueError:
                                cipher_loose = AES.new(last_key, AES.MODE_GCM, nonce=eff_iv)
                                temp_pt = cipher_loose.decrypt(eff_ct)
                                ok, d, unpacked = recursive_analyze(temp_pt)
                                if ok: pt = unpacked; desc = f"[WARN] Tag Mismatch but: {d}"
                        else:
                            if cfg.mode in ['CBC', 'CTR'] and not eff_iv: continue 
                            chk_sz = 128 if not cfg.ignore_heuristics else 32
                            check = b''
                            try:
                                if cfg.mode=='CTR': check = AES.new(last_key, AES.MODE_CTR, nonce=eff_iv).decrypt(eff_ct[:chk_sz])
                                elif cfg.mode=='CBC': check = AES.new(last_key, AES.MODE_CBC, eff_iv).decrypt(eff_ct[:chk_sz])
                                elif cfg.mode=='ECB': check = AES.new(last_key, AES.MODE_ECB).decrypt(eff_ct[:chk_sz])
                            except ValueError: continue 
                            
                            if cfg.ignore_heuristics: desc = "RAW"
                            else:
                                ok, d, _ = recursive_analyze(check)
                                if ok: desc = d
                    except: pass

                    if desc and not pt and cfg.mode != 'GCM':
                        try:
                            if cfg.mode=='CTR': raw_pt = AES.new(last_key, AES.MODE_CTR, nonce=eff_iv).decrypt(eff_ct)
                            else: 
                                raw_pt = unpad(AES.new(last_key, getattr(AES, f'MODE_{cfg.mode}'), eff_iv).decrypt(eff_ct), AES.block_size)
                            _, d_full, pt = recursive_analyze(raw_pt)
                            if d_full: desc = d_full
                        except: pass

                if desc:
                    saved = False
                    final_output_path = tgt.output_path or "recovered_data"
                    
                    if pt:
                        try:
                            unique_id = str(uuid.uuid4())[:8]
                            if len(targets) == 1 and tgt.output_path:
                                base_fname = tgt.output_path
                            else:
                                base_fname = f"{final_output_path}_{tgt.id}_{unique_id}"
                                
                            with open(base_fname + ".extracted", 'wb') as f: f.write(pt)
                            saved = True
                        except Exception as e:
                            desc += f" [DISK ERROR: {e}]"
                            saved = False
                    try: decoded_cand = b_cand.decode('utf-8')
                    except: decoded_cand = b_cand.hex()
                    res.append((tgt.id, decoded_cand, desc, pt, saved))
    return res if res else None

def process_hash_batch(candidates, targets, algo, cfg):
    if SHUTDOWN_EVENT.is_set(): return None
    res = []
    t_map = defaultdict(list)
    for t in targets: t_map[t.target_hash.lower()].append(t.id)
    for word in candidates:
        if SHUTDOWN_EVENT.is_set(): break
        variants = set(mangle_candidate(word, cfg.mangle_level))
        for mut in variants:
            try:
                b = mut.encode('utf-8')
                d = hashlib.new(algo, b).hexdigest()
                if d in t_map:
                    for found_id in t_map[d]:
                        res.append((found_id, mut, f"{algo.upper()} Match", None, False))
                    del t_map[d]
            except: pass
    return res if res else None

class UI:
    @staticmethod
    def banner():
        print(r"""
      ______                  __           ____                  __            
     / ____/______  ______  / /_____     / __ )________  ____ _/ /_____  _____
    / /   / ___/ / / / __ \/ __/ __ \   / __  / ___/ _ \/ __ `/ //_/ _ \/ ___/
   / /___/ /  / /_/ / /_/ / /_/ /_/ /  / /_/ / /  /  __/ /_/ / ,< /  __/ /    
   \____/_/   \__, / .___/\__/\____/  /_____/_/   \___/\__,_/_/|_|\___/_/     
             /____/_/                                             v1.0-PUBLIC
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

class BaseEngine:
    def __init__(self, args):
        self.args = args
        self.sess_file = None if args.ephemeral or args.wordlist=='-' else args.session_file
        self.found = 0
        self.start_t = time.time()
        
    def load_session(self):
        if self.sess_file and os.path.exists(self.sess_file):
            try: return json.load(open(self.sess_file)).get('offset', 0)
            except: pass
        return 0

    def save_session(self, offset):
        if self.sess_file:
            try:
                fd, tmp = tempfile.mkstemp(dir='.')
                with os.fdopen(fd, 'w') as f: json.dump({'offset': offset}, f)
                os.replace(tmp, self.sess_file)
            except: pass

    def get_gen_with_offset(self, start_offset):
        src = self.args.wordlist
        if src == '-': 
            for line in sys.stdin: yield line.strip()
            return
        if src.startswith('http'):
            for l in urllib.request.urlopen(src, timeout=10):
                yield l.decode('utf-8','ignore').strip()
            return
        with open(src, 'r', encoding='utf-8', errors='ignore') as f:
            if start_offset > 0:
                f.seek(start_offset)
                print(f"[*] Instant Resume: Jumped to byte offset {start_offset}")
            while True:
                line = f.readline()
                if not line: break
                yield line.strip()

    def execute(self, func, targets, conf, batch_size=1000):
        UI.banner()
        if self.args.webhook:
            WebhookManager.start(self.args.webhook)
        offset = self.load_session()
        gen = self.get_gen_with_offset(offset)
        max_w = self.args.processes or os.cpu_count()
        print(f"[*] Engine: {max_w} Workers | Targets: {len(targets)} | Batch: {batch_size}")

        with concurrent.futures.ProcessPoolExecutor(max_w, initializer=init_worker, initargs=(self.args.plugin,)) as exe:
            futures = []
            batch = []
            processed_count = 0
            try:
                for w in gen:
                    if SHUTDOWN_EVENT.is_set(): break
                    batch.append(w)
                    if len(batch) >= batch_size:
                        futures.append(exe.submit(func, batch, targets, conf))
                        batch = []
                    if len(futures) > max_w * 5:
                        done, _ = concurrent.futures.wait(futures, return_when=concurrent.futures.FIRST_COMPLETED)
                        for f in done:
                            futures.remove(f)
                            res = f.result()
                            processed_count += batch_size
                            if processed_count % 50000 == 0: pass 
                            if res: 
                                for r in res: 
                                    self.found += 1
                                    UI.success(r, WebhookManager)
                            if processed_count % 2000 == 0 and not self.args.json:
                                UI.progress(processed_count, processed_count/(time.time()-self.start_t), self.found)
                if batch: futures.append(exe.submit(func, batch, targets, conf))
                for f in concurrent.futures.as_completed(futures):
                    res = f.result()
                    if res: 
                        for r in res: UI.success(r, WebhookManager)
            except KeyboardInterrupt: pass
        if self.sess_file and os.path.exists(self.sess_file): os.remove(self.sess_file)
        print("\n[*] Operation Complete.")

class CryptoEngine(BaseEngine):
    def run(self):
        targets = []
        if self.args.batch:
            try:
                with open(self.args.batch, 'r') as f:
                    first_char = f.read(1); f.seek(0)
                    if first_char in ('{', '['):
                        try:
                            data = json.load(f)
                            iter_rows = data if isinstance(data, list) else [data]
                        except json.JSONDecodeError:
                            f.seek(0)
                            iter_rows = (json.loads(line) for line in f if line.strip())
                    else:
                        iter_rows = csv.DictReader(f)

                    for d in iter_rows:
                        targets.append(TargetConfig(
                            id=d.get('id', 'unk'), ciphertext=self._dec(d['ciphertext']),
                            iv=self._dec(d.get('iv')), tag=self._dec(d.get('tag')),
                            salt=self._dec(d.get('salt')), output_path=self.args.output))
            except Exception as e: sys.exit(f"[!] Batch Error: {e}")
        else:
            if self.args.file:
                try:
                    with open(self.args.file, 'r', errors='ignore') as f:
                        header = f.read(4)
                        if header.startswith('[') or (header.strip().startswith('{') and '"id"' in f.read(100)):
                            print("\n" + "!"*60)
                            print("[!] DETECTED BATCH FILE IN SINGLE MODE!")
                            print(f"[!] You are trying to crack '{self.args.file}' using (A)ES Single Mode.")
                            print("[!] This file seems to be a JSON batch file.")
                            print("[!] Please restart and select (B)atch mode.")
                            print("!"*60 + "\n")
                            sys.exit(1)
                except: pass

            raw = b''
            if self.args.file: 
                try:
                    with open(self.args.file, 'rb') as f: raw = f.read()
                    if self.args.format != 'raw': raw = self._dec(raw.decode().strip())
                except Exception as e: sys.exit(f"[!] File Load Error: {e}")
            else: raw = self._dec(self.args.ciphertext)
            salt = b''
            if raw and raw.startswith(b'Salted__'): salt = raw[8:16]; raw = raw[16:]
            elif self.args.salt: salt = self._dec(self.args.salt)
            t = TargetConfig(id='single', ciphertext=raw, salt=salt, output_path=self.args.output)
            if self.args.iv: t.iv = self._dec(self.args.iv)
            if self.args.tag: t.tag = self._dec(self.args.tag)
            targets.append(t)
        c_conf = CryptoConfig(
            cipher_type='CHACHA20' if self.args.chacha else 'AES',
            mode=self.args.mode, strategy=self.args.strategy, key_size=self.args.key_size//8, 
            iter_count=self.args.iter, ignore_heuristics=self.args.ignore_heuristics, 
            smart_encoding=self.args.smart_encoding, mangle_level=self.args.mangle, 
            throttle=self.args.throttle, disable_slice=self.args.no_slice,
            webhook_url=self.args.webhook
        )
        self.execute(process_crypto_batch, targets, c_conf, batch_size=500)
    def _dec(self, s):
        if not s: return None
        try:
            if self.args.format=='base64': return base64.b64decode(s.strip())
            elif self.args.format=='hex': return binascii.unhexlify(s.strip())
            return s.encode()
        except: return b''

class HashEngine(BaseEngine):
    def run(self):
        targets = []
        if self.args.batch:
            try:
                for row in csv.DictReader(open(self.args.batch)): 
                    targets.append(TargetConfig(id=row['id'], target_hash=row['hash']))
            except Exception as e: sys.exit(f"[!] Batch Error: {e}")
        else: targets.append(TargetConfig(id='single', target_hash=self.args.target_hash))
        c_conf = CryptoConfig(mangle_level=self.args.mangle)
        self.execute(process_hash_batch, targets, c_conf, batch_size=5000)

def run_wizard():
    if not sys.stdin.isatty(): sys.exit("[!] Use arguments for non-interactive mode.")
    UI.banner()
    args = []
    op = smart_input("\n[1] Mode (A)ES / (C)haCha / (H)ash / (B)atch", "A", ['A', 'C', 'H', 'B'], "MODES").lower()
    if op == 'b':
        args.append('aes')
        args.extend(["--batch", input("    Batch File: ").strip().replace('"','')])
    elif op == 'c':
        args.append('aes')
        args.append('--chacha')
        print("    [!] ChaCha20 selected. IV arg will be used as Nonce.")
        if smart_input("    Input from File? (Y/N)", "Y", ['Y', 'N']).lower() == 'y': 
            args.extend(["-f", input("    Path: ").strip().strip('"')])
        else: 
            args.extend(["-c", input("    Ciphertext: ").strip()])
        args.extend(["--iv", input("    Nonce (8/12 bytes): ").strip()])
    elif op == 'h':
        args.append('hash')
        args.extend(["-a", input("    Algo (md5/sha1/..): ").strip()])
        args.append(input("    Hash: ").strip())
    else:
        args.append('aes')
        if smart_input("    Input from File? (Y/N)", "Y", ['Y', 'N']).lower() == 'y': 
            args.extend(["-f", input("    Path: ").strip().strip('"')])
        else: 
            args.extend(["-c", input("    Ciphertext: ").strip()])
        args.extend(["-m", smart_input("    Mode", "CBC", ['CBC', 'GCM', 'ECB', 'CTR'], "AES_MODES").upper()])
        iv = input("    IV (Enter for Auto-Slice): ").strip()
        if iv: args.extend(["--iv", iv])
    wl = input("    Wordlist: ").strip().strip('"')
    if wl: args.extend(["-w", wl])
    if op != 'h':
        strat = smart_input("    Strategy", "legacy", ['custom', 'legacy', 'plain', 'md5', 'pbkdf2_sha1'], "STRATEGIES")
        args.extend(["-s", strat])
    return args

def main():
    if len(sys.argv) == 1: sys.argv.extend(run_wizard())
    
    parent_p = argparse.ArgumentParser(add_help=False)
    parent_p.add_argument("--json", action="store_true")
    parent_p.add_argument("--ephemeral", action="store_true")
    parent_p.add_argument("-p", dest="processes", type=int)
    parent_p.add_argument("--session-file", default="resume.dat")
    parent_p.add_argument("--throttle", type=float, default=0.0)
    parent_p.add_argument("--webhook")

    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest='cmd')
    
    crypt = sub.add_parser('aes', parents=[parent_p])
    crypt.add_argument("-c", dest="ciphertext")
    crypt.add_argument("-f", dest="file")
    crypt.add_argument("--batch")
    crypt.add_argument("-o", dest="output")
    crypt.add_argument("-w", dest="wordlist")
    crypt.add_argument("--format", default='base64')
    crypt.add_argument("-m", dest="mode", default='CBC'); crypt.add_argument("-s", dest="strategy", default='legacy')
    crypt.add_argument("--iv"); crypt.add_argument("--salt"); crypt.add_argument("--tag")
    crypt.add_argument("--iter", type=int, default=1000); crypt.add_argument("-k", dest="key_size", type=int, default=256)
    crypt.add_argument("--ignore-heuristics", action="store_true"); crypt.add_argument("--no-smart-encoding", action="store_false", dest="smart_encoding")
    crypt.add_argument("--mangle", type=int, default=0); crypt.add_argument("--plugin")
    crypt.add_argument("--no-slice", action="store_true")
    crypt.add_argument("--chacha", action="store_true", help="Use ChaCha20 instead of AES")
    
    hsh = sub.add_parser('hash', parents=[parent_p])
    hsh.add_argument("target_hash", nargs="?"); hsh.add_argument("--batch")
    hsh.add_argument("-a", "--algo")
    hsh.add_argument("-w", dest="wordlist")
    hsh.add_argument("--mangle", type=int, default=0)
    
    args = p.parse_args()
    if args.cmd == 'aes': CryptoEngine(args).run()
    elif args.cmd == 'hash': HashEngine(args).run()
    else: p.print_help()

    if args.webhook:
        print("[*] Waiting for Webhook dispatch...")
        WebhookManager.stop()

if __name__ == "__main__":
    signal.signal(signal.SIGINT, lambda s,f: SHUTDOWN_EVENT.set())
    multiprocessing.freeze_support()
    main()