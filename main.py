#!/usr/bin/env python3
import sys
import signal
import multiprocessing
import argparse
from src.core.engine import CryptoEngine, HashEngine
from src.utils.webhook import WebhookManager
from src.utils.common import SHUTDOWN_EVENT
from src.utils.io import smart_input, UI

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
    engine = None
    if args.cmd == 'aes':
        engine = CryptoEngine(args)
        engine.run()
    elif args.cmd == 'hash':
        engine = HashEngine(args)
        engine.run()
    else:
        p.print_help()
        sys.exit(2)

    if args.webhook:
        print("[*] Waiting for Webhook dispatch...")
        WebhookManager.stop()

    if engine is not None:
        sys.exit(0 if engine.found > 0 else 1)

if __name__ == "__main__":
    signal.signal(signal.SIGINT, lambda s,f: SHUTDOWN_EVENT.set())
    multiprocessing.freeze_support()
    main()