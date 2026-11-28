"""
Hash Analyzer - Identify potential hashing algorithms and formats.
Author: faypap
License: MIT
"""

import argparse
import os
import re
import sys
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Pattern, Tuple


class Confidence(Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

@dataclass(frozen=True)
class HashSignature:
    algorithm: str
    confidence: Confidence
    details: str

class HashEngine:
    """Core analysis engine for detecting hash formats."""

    # Explicit prefix patterns mapped to algorithm names and contexts
    PREFIX_MAP: List[Tuple[str, str, str]] = [
        ("$argon2id$", "Argon2id", "PHC standard string format"),
        ("$argon2i$", "Argon2i", "PHC string (side-channel resistant)"),
        ("$2b$", "bcrypt", "bcrypt standard string"),
        ("$2a$", "bcrypt", "bcrypt legacy string"),
        ("$2y$", "bcrypt", "bcrypt PHP variant"),
        ("$6$", "SHA-512 Crypt", "Linux shadow password hash"),
        ("$5$", "SHA-256 Crypt", "Linux shadow password hash"),
        ("$1$", "MD5 Crypt", "Legacy Unix password hash"),
        ("$apr1$", "Apache MD5", "Apache htpasswd format"),
        ("$y$", "yescrypt", "Modern Linux crypt format"),
        ("$P$", "phpass", "WordPress / phpBB hash"),
        ("{SSHA}", "LDAP SSHA", "Salted SHA-1 (Base64)"),
        ("{SHA}", "LDAP SHA", "SHA-1 (Base64)"),
        ("pbkdf2_sha256$", "Django PBKDF2-SHA256", "Django default framework hash"),
    ]

    # Full-structure patterns, keyed by algorithm name. A string that has the
    # right prefix but fails its pattern is reported with MEDIUM confidence
    # (likely truncated, corrupted or hand-edited).
    _B64 = "[./0-9A-Za-z]"          # crypt(3) base64 alphabet
    _STD64 = "[A-Za-z0-9+/]"        # standard base64 alphabet
    FORMAT_PATTERNS: Dict[str, Pattern[str]] = {
        "Argon2id": re.compile(
            rf"^\$argon2id\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\${_STD64}+\${_STD64}+$"
        ),
        "Argon2i": re.compile(
            rf"^\$argon2i\$(?:v=\d+\$)?m=\d+,t=\d+,p=\d+\${_STD64}+\${_STD64}+$"
        ),
        "bcrypt": re.compile(rf"^\$2[aby]\$\d{{2}}\${_B64}{{53}}$"),
        "SHA-512 Crypt": re.compile(rf"^\$6\$(?:rounds=\d+\$)?[^$]{{0,16}}\${_B64}{{86}}$"),
        "SHA-256 Crypt": re.compile(rf"^\$5\$(?:rounds=\d+\$)?[^$]{{0,16}}\${_B64}{{43}}$"),
        "MD5 Crypt": re.compile(rf"^\$1\$[^$]{{0,8}}\${_B64}{{22}}$"),
        "Apache MD5": re.compile(rf"^\$apr1\$[^$]{{0,8}}\${_B64}{{22}}$"),
        "yescrypt": re.compile(rf"^\$y\${_B64}+\${_B64}*\${_B64}{{43}}$"),
        "phpass": re.compile(rf"^\$P\${_B64}{{31}}$"),
        # 20-byte SHA-1 digest plus at least one byte of salt
        "LDAP SSHA": re.compile(
            rf"^\{{SSHA\}}(?:{_STD64}{{4}}){{7,}}(?:{_STD64}{{2}}==|{_STD64}{{3}}=)?$"
        ),
        # exactly 20 bytes -> 28 base64 characters
        "LDAP SHA": re.compile(rf"^\{{SHA\}}{_STD64}{{27}}=$"),
        # 32-byte digest -> 44 base64 characters
        "Django PBKDF2-SHA256": re.compile(
            rf"^pbkdf2_sha256\$\d+\$[A-Za-z0-9]+\${_STD64}{{43}}=$"
        ),
    }

    # Hex length rules mapped to potential candidates (Ordered by popularity)
    HEX_LENGTH_MAP = {
        16: ["MySQL323", "CRC-64"],
        32: ["MD5", "NTLM", "MD4"],
        40: ["SHA-1", "RIPEMD-160"],
        48: ["Tiger-192"],
        56: ["SHA-224", "SHA3-224"],
        64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
        96: ["SHA-384", "SHA3-384"],
        128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
    }

    HEX_CHARS = set("0123456789abcdefABCDEF")
    HEX_UPPER = set("0123456789ABCDEF")

    @classmethod
    def analyze(cls, hash_string: str) -> List[HashSignature]:
        """Runs candidate string through the signature detection pipeline."""
        target = hash_string.strip()
        if not target:
            return []

        # 1.Direct Prefix Matching
        prefix_matches = cls._check_prefixes(target)
        if prefix_matches:
            return prefix_matches

        # 2.Structural & Format-Specific Check
        special_matches = cls._check_special_cases(target)
        if special_matches:
            return special_matches

        # 3.Fixed-length Hex Check
        if all(c in cls.HEX_CHARS for c in target):
            return cls._check_hex_lengths(len(target))

        # 4.Fallback checks (e.g. general PHC structure, token indicators)
        return cls._check_fallbacks(target)

    @classmethod
    def _check_prefixes(cls, target: str) -> List[HashSignature]:
        for prefix, name, info in cls.PREFIX_MAP:
            if not target.startswith(prefix):
                continue
            pattern = cls.FORMAT_PATTERNS.get(name)
            if pattern is None or pattern.match(target):
                return [
                    HashSignature(
                        algorithm=name,
                        confidence=Confidence.HIGH,
                        details=f"Matched explicit prefix '{prefix}' ({info})",
                    )
                ]
            return [
                HashSignature(
                    algorithm=name,
                    confidence=Confidence.MEDIUM,
                    details=(
                        f"Prefix '{prefix}' matches, but the rest of the string "
                        "does not have the expected structure (truncated or malformed?)"
                    ),
                )
            ]
        return []

    @classmethod
    def _check_special_cases(cls, target: str) -> List[HashSignature]:
        # MySQL5 checking: Starts with '*' followed by 40 hex uppercase chars
        if len(target) == 41 and target.startswith("*"):
            if all(c in cls.HEX_UPPER for c in target[1:]):
                return [
                    HashSignature(
                        algorithm="MySQL5",
                        confidence=Confidence.HIGH,
                        details="Format matches '*<40 UPPERCASE HEX>'",
                    )
                ]

        # NetNTLMv2: user::domain:server_challenge:NTProofStr:blob
        parts = target.split(":")
        if len(parts) == 6 and parts[0] and parts[1] == "":
            challenge, proof, blob = parts[3], parts[4], parts[5]
            if (
                len(challenge) == 16
                and len(proof) == 32
                and blob
                and all(c in cls.HEX_CHARS for c in challenge + proof + blob)
            ):
                return [
                    HashSignature(
                        algorithm="NetNTLMv2",
                        confidence=Confidence.HIGH,
                        details="Active Directory Challenge-Response structure",
                    )
                ]

        return []

    @classmethod
    def _check_hex_lengths(cls, length: int) -> List[HashSignature]:
        matches = cls.HEX_LENGTH_MAP.get(length, [])
        results = []

        for idx, algo in enumerate(matches):
            conf = Confidence.MEDIUM if idx == 0 else Confidence.LOW
            note = (
                "Primary candidate for this digest length"
                if idx == 0
                else "Possible candidate based on output size"
            )
            results.append(
                HashSignature(
                    algorithm=algo,
                    confidence=conf,
                    details=f"{length} hex characters — {note}",
                )
            )

        return results

    @classmethod
    def _check_fallbacks(cls, target: str) -> List[HashSignature]:
        # Generic PHC pattern check ($identifier$...)
        if target.startswith("$") and target.count("$") >= 2:
            algo_id = target.split("$")[1]
            if algo_id.isalnum():
                return [
                    HashSignature(
                        algorithm=f"Generic PHC ({algo_id})",
                        confidence=Confidence.LOW,
                        details="Generic PHC layout detected, specific signature unlisted",
                    )
                ]

        # Non-hash indicators
        if target.startswith("eyJ"):
            return [
                HashSignature(
                    algorithm="JWT (JSON Web Token)",
                    confidence=Confidence.LOW,
                    details="Header starts with Base64 JSON indicator 'eyJ' (Not a hash)",
                )
            ]

        return []

# Terminal Formatting & File Utilities

def display_results(hash_str: str, results: List[HashSignature], max_display: int):
    """Outputs structured table for a single target string."""
    print(f"\n[+] Analysis Results for: {hash_str.strip()}")
    print("=" * 75)
    print(f"{'ALGORITHM':<22} | {'CONFIDENCE':<10} | {'REASON / DETAILS'}")
    print("-" * 75)

    if not results:
        print(f"{'UNKNOWN':<22} | {'N/A':<10} | No matching signatures found.")
    else:
        for item in results[:max_display]:
            print(f"{item.algorithm:<22} | {item.confidence.value:<10} | {item.details}")

    print("=" * 75)


def process_file(file_path: str, max_display: int):
    """Reads hashes line by line from a text file and runs analysis."""
    if not os.path.exists(file_path):
        print(f"\n[-] Error: File not found at '{file_path}'\n", file=sys.stderr)
        sys.exit(1)

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = [line.strip() for line in f if line.strip()]
    except Exception as e:
        print(f"\n[-] Error reading file: {e}\n", file=sys.stderr)
        sys.exit(1)

    if not lines:
        print(f"\n[-] Warning: File '{file_path}' is empty or contains only blank lines.\n")
        return

    print(f"\n[*] Processing {len(lines)} hash(es) from file: {file_path}")
    for idx, line in enumerate(lines, 1):
        print(f"\n--- [Entry {idx}/{len(lines)}] ---")
        matches = HashEngine.analyze(line)
        display_results(line, matches, max_display)
    print()


def positive_int(value: str) -> int:
    """argparse type: accept only integers >= 1."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"'{value}' is not an integer")
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or greater")
    return number


def main():
    parser = argparse.ArgumentParser(
        description="Identify unknown hashes using structural and length signatures."
    )
    
    # Mutually exclusive group: provide either a single hash or a file path
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("hash", nargs="?", help="A single hash string to analyze")
    group.add_argument(
        "-f",
        "--file",
        type=str,
        help="Path to a text file containing one hash per line",
    )

    parser.add_argument(
        "-n",
        "--top",
        type=positive_int,
        default=5,
        help="Limit number of candidates printed per hash (default: 5)",
    )

    args = parser.parse_args()

    # Mode 1:File Batch Processing
    if args.file:
        process_file(args.file, args.top)
    
    # Mode 2:Single Hash Processing
    else:
        matches = HashEngine.analyze(args.hash)
        if not matches:
            print(
                "\n[-] Unknown Hash: No signatures matched the provided string.\n",
                file=sys.stderr,
            )
            sys.exit(1)
        display_results(args.hash, matches, args.top)
        print()


if __name__ == "__main__":
    main()