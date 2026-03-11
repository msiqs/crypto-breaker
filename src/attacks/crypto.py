import time
import uuid
from typing import List
from Crypto.Cipher import AES, ChaCha20
from Crypto.Util.Padding import unpad
from src.utils.common import SHUTDOWN_EVENT, SENTINEL
from src.utils.kdf import key_derive, mangle_candidate
from src.utils.heuristics import recursive_analyze
from src.config import TargetConfig, CryptoConfig

def process_crypto_batch(candidates, targets: List[TargetConfig], cfg: CryptoConfig):
    if SHUTDOWN_EVENT.is_set(): return None
    res = []
    local_plugin_error_shown = False
    if cfg.throttle > 0: time.sleep(cfg.throttle)
    targets = sorted(targets, key=lambda t: t.salt or b'')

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
                            if len(eff_ct) > 12: eff_iv = eff_ct[:12]; eff_ct = eff_ct[12:]
                        cipher = ChaCha20.new(key=last_key, nonce=eff_iv)
                        temp_pt = cipher.decrypt(eff_ct)
                        ok, d, unpacked = recursive_analyze(temp_pt)
                        if ok: pt = unpacked; desc = f"[HEURISTIC] ChaCha20: {d}"
                    except: pass
                else: 
                    # AES Logic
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