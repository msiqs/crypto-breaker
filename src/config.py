from dataclasses import dataclass
from typing import Optional

HELP_DATA = {
    'MODES': {'A': 'AES Decryption', 'H': 'Hash Cracking', 'B': 'Batch Processing', 'C': 'ChaCha20'},
    'FORMATS': {'base64': 'Standard Base64', 'hex': 'Hexadecimal string', 'raw': 'Raw binary'},
    'AES_MODES': {'CBC': 'Cipher Block Chaining', 'GCM': 'Galois/Counter Mode', 'ECB': 'Electronic Codebook', 'CTR': 'Counter Mode'},
    'STRATEGIES': {'custom': 'Plugin Required', 'legacy': 'SHA1 -> MD5', 'plain': 'Pass as Key', 'md5': 'MD5(Pass)', 'pbkdf2_sha1': 'Standard KDF'}
}

@dataclass
class TargetConfig:
    id: str
    ciphertext: bytes = b''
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
    hash_algo: str = 'md5'