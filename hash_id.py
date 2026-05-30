#!/usr/bin/env python3
"""
Hash Identifier v2.0
Identifies ~30+ hash formats, returns colored table with confidence,
supports command line / pipe, exit codes.
"""

import sys
import re
import base64

# Try to import colorama for colored output; if not installed, fallback to no color
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False
    # Define dummy Fore and Style
    class Fore:
        GREEN = YELLOW = RED = RESET = ''
    class Style:
        BRIGHT = RESET_ALL = ''

def is_hex(s: str) -> bool:
    """Return True if string is lowercase hex 0-9a-f."""
    s = s.lower()
    return all(c in "0123456789abcdef" for c in s)

def is_base64(s: str) -> bool:
    """Detect if string is likely base64 (non‑hash) using regex and decode attempt."""
    # Base64 pattern: A-Z a-z 0-9 + / = (no spaces, length multiple of 4)
    if re.fullmatch(r'^[A-Za-z0-9+/]+=*$', s) and len(s) % 4 == 0 and len(s) >= 4:
        try:
            base64.b64decode(s, validate=True)
            return True
        except Exception:
            pass
    return False

def detect_candidates(hash_str: str):
    """Return list of (name, confidence, reason) for the given hash."""
    candidates = []
    h = hash_str.strip()

    # --- Prefix-based high confidence (unique identifiers) ---
    if h.startswith("$2b$") or h.startswith("$2a$") or h.startswith("$2y$"):
        candidates.append(("bcrypt", "High", "prefix $2b$/2a$/2y$ — standard bcrypt"))
    elif h.startswith("$argon2id$"):
        candidates.append(("Argon2id", "High", "prefix $argon2id$ — modern PHC string"))
    elif h.startswith("$apr1$"):
        candidates.append(("Apache MD5-crypt", "High", "prefix $apr1$ — Apache htpasswd variant"))
    elif h.startswith("$pbkdf2-sha256$") or h.startswith("pbkdf2_sha256$"):
        candidates.append(("PBKDF2-SHA256", "High", "prefix $pbkdf2-sha256$ or pbkdf2_sha256$"))
    elif h.startswith("{SSHA}"):
        candidates.append(("SSHA", "High", "prefix {SSHA} — salted SHA-1"))
    elif h.startswith("{SHA}"):
        candidates.append(("SHA (Base64)", "High", "prefix {SHA} — SHA-1 base64 encoded"))

    # --- JWT detection (not a hash) ---
    if not candidates and h.startswith("eyJ") and h.count(".") == 2:
        candidates.append(("JWT token", "High", "not a hash — starts with eyJ, two dots"))

    # --- MySQL5 detection ---
    if not candidates and h.startswith("*") and len(h) == 41:
        rest = h[1:]
        if rest.isupper() and all(c in "0123456789ABCDEF" for c in rest):
            candidates.append(("MySQL5", "High", "starts with * + 40 uppercase hex"))

    # --- NetNTLMv1/v2 detection (shape: colon-separated, often starts with u4-netntlm:: or has double colon) ---
    if not candidates and (h.startswith("u4-netntlm::") or "::" in h) and ":" in h:
        parts = h.split(":")
        if 3 <= len(parts) <= 5:
            candidates.append(("NetNTLMv1/v2", "Medium", "colon-separated structure, likely NetNTLM"))

    # --- Traditional DES crypt (13 chars, salt+hash from ./0-9A-Za-z) ---
    if not candidates and len(h) == 13 and re.fullmatch(r'^[./0-9A-Za-z]{13}$', h):
        candidates.append(("DES crypt", "High", "13 characters, traditional Unix DES crypt"))

    # --- Base64 blob (non-hash, but could contain hash) ---
    if not candidates and is_base64(h):
        candidates.append(("Base64 encoded data", "Medium", "not a raw hash — likely base64 blob"))

    # --- Hex-length based hashes ---
    if not candidates and is_hex(h):
        length = len(h)
        if length == 32:
            candidates.append(("MD5", "High", "32 hex chars — most common"))
            candidates.append(("NTLM", "Medium", "32 hex chars — also used for NTLM"))
            candidates.append(("MD4", "Low", "32 hex chars — possible MD4"))
        elif length == 40:
            candidates.append(("SHA-1", "High", "40 hex chars — most common"))
            candidates.append(("RIPEMD-160", "Medium", "40 hex chars — possible RIPEMD-160"))
        elif length == 64:
            candidates.append(("SHA-256", "High", "64 hex chars — most common"))
            candidates.append(("SHA3-256", "Medium", "64 hex chars — possible SHA-3"))
            candidates.append(("BLAKE2b (256)", "Low", "64 hex chars — BLAKE2b 256-bit"))
        elif length == 96:
            candidates.append(("SHA-384", "High", "96 hex chars — most common"))
        elif length == 128:
            candidates.append(("SHA-512", "High", "128 hex chars — most common"))
            candidates.append(("SHA3-512", "Medium", "128 hex chars — possible SHA-3"))
        else:
            candidates.append(("Unknown hash", "Low", f"{length} hex chars — no common match"))

    # --- Fallback: none of the above ---
    if not candidates:
        if is_base64(h):
            candidates.append(("Base64 encoded data", "Low", "looks like base64, but not recognized as hash"))
        else:
            candidates.append(("Unknown", "Low", "not a hash, not base64, no known pattern"))

    return candidates

def print_table(candidates):
    """Print colored table (if colorama available) or plain."""
    print("\nPossible hash types (ranked by confidence):")
    print("-" * 70)
    for name, conf, reason in candidates:
        if HAS_COLOR:
            if conf == "High":
                color = Fore.GREEN
            elif conf == "Medium":
                color = Fore.YELLOW
            else:
                color = Fore.RED
            print(f"{color}{name:20} | {conf:8} | {reason}{Style.RESET_ALL}")
        else:
            print(f"{name:20} | {conf:8} | {reason}")
    print("-" * 70)

def main():
    # Read input from command line argument, then pipe, then interactive prompt
    if len(sys.argv) > 1:
        hash_input = sys.argv[1]
    elif not sys.stdin.isatty():
        # Data coming from pipe (e.g., echo "hash" | ./hash_id.py)
        hash_input = sys.stdin.read().strip()
    else:
        hash_input = input("Paste your hash: ").strip()

    candidates = detect_candidates(hash_input)
    print_table(candidates)

    # Exit code: 0 if at least one High confidence match, else 1
    if any(conf == "High" for _, conf, _ in candidates):
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
