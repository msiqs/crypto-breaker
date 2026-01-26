import os
import sys
import time
import json
import csv
import base64
import binascii
import tempfile
import concurrent.futures
import urllib.request
from src.utils.common import SHUTDOWN_EVENT
from src.utils.webhook import WebhookManager
from src.utils.io import UI
from src.utils.kdf import init_worker
from src.config import TargetConfig, CryptoConfig
from src.attacks.crypto import process_crypto_batch
from src.attacks.hashing import process_hash_batch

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