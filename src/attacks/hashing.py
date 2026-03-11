import hashlib
from collections import defaultdict
from src.utils.common import SHUTDOWN_EVENT
from src.utils.kdf import mangle_candidate

def process_hash_batch(candidates, targets, cfg):
    if SHUTDOWN_EVENT.is_set(): return None
    algo = cfg.hash_algo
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