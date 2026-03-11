import hashlib
import importlib.util
from typing import Tuple, Optional

PLUGIN_FUNC = None
_PLUGIN_LOAD_ERROR: Optional[str] = None

def init_worker(plugin_path):
    global PLUGIN_FUNC, _PLUGIN_LOAD_ERROR
    if plugin_path:
        try:
            spec = importlib.util.spec_from_file_location("c", plugin_path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if hasattr(mod, 'derive'):
                PLUGIN_FUNC = mod.derive
            else:
                _PLUGIN_LOAD_ERROR = f"Plugin '{plugin_path}' has no 'derive' function"
        except Exception as e:
            _PLUGIN_LOAD_ERROR = f"Plugin load failed: {type(e).__name__}: {e}"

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
            return None, _PLUGIN_LOAD_ERROR or "Strategy 'custom' selected but no plugin loaded."
    else: 
        s1 = hashlib.sha1(cand).hexdigest()
        k = hashlib.md5(s1.encode()).hexdigest().encode()
        
    if k:
        return k[:cfg.key_size].ljust(cfg.key_size, b'\0'), None
    return None, err