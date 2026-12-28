#!/usr/bin/env python3
"""
hash-verifier.py — Compute SHA-256 of a file and optionally compare with a reference hash.
For educational and defensive use only.
"""

import sys
import hashlib
import os

def compute_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()

def main():
    if len(sys.argv) < 2:
        print("Usage: python hash-verifier.py <file> [expected_sha256]")
        sys.exit(1)

    path = sys.argv[1]
    if not os.path.isfile(path):
        print(f"File not found: {path}")
        sys.exit(1)

    actual = compute_sha256(path)
    print(f"File: {path}")
    print(f"SHA-256: {actual}")

    if len(sys.argv) >= 3:
        expected = sys.argv[2].lower().strip()
        if actual == expected:
            print("MATCH: hash is correct.")
        else:
            print("MISMATCH: hash does not match!")

if __name__ == "__main__":
    main()
