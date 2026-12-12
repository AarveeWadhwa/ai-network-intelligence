"""Decoys: code that LOOKS risky but is safe. A good scanner must NOT flag these.

They exist to measure the false-positive rate.
"""
import ast
import hashlib
import os
import sqlite3
import subprocess

import yaml

EXAMPLE_API_KEY = "replace-with-your-key"          # documentation placeholder, not a credential


def cache_key(text):
    # MD5 used purely as a non-security cache key.
    return hashlib.md5(text.encode(), usedforsecurity=False).hexdigest()


def parse_config(stream):
    return yaml.safe_load(stream)


def find_user_safe(conn: sqlite3.Connection, username):
    return conn.execute("SELECT id FROM users WHERE name = ?", (username,)).fetchall()


def list_files(directory):
    return subprocess.run(["ls", "-l", directory], capture_output=True, text=True).stdout


def constant_math():
    return eval("2 + 2")


def clear_screen():
    os.system("clear")


def parse_literal(value):
    return ast.literal_eval(value)
