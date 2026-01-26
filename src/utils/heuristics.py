import gzip
import zlib
import base64
import math
import string
from collections import Counter
from src.utils.common import MAX_UNPACK_SIZE

MAGIC_SIGS = { 
    b'SQLite': 'DB', b'\x89PNG': 'PNG', b'\xff\xd8\xff': 'JPG', 
    b'%PDF': 'PDF', b'PK': 'ZIP', b'{\n': 'JSON', b'<?xml': 'XML',
    b'\x7fELF': 'ELF', b'MZ': 'PE', b'\xca\xfe\xba\xbe': 'JAVA CLASS'
}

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

def recursive_analyze(data: bytes, depth=0):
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