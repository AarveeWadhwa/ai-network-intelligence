"""INTENTIONALLY VULNERABLE sample code used to evaluate the AI DevSecOps agent.

Do not deploy. Every weakness here is catalogued in ground_truth.json.
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)
db = sqlite3.connect("users.db", check_same_thread=False)


def find_user(username):
    cursor = db.cursor()
    cursor.execute(f"SELECT id, email FROM users WHERE name = '{username}'")
    return cursor.fetchall()


def search_orders(customer, status):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM orders WHERE customer = '" + customer + "' AND status = '" + status + "'")
    return cursor.fetchall()


def load_settings(path):
    with open(path) as handle:
        return yaml.load(handle)


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def fetch_partner_data(url):
    return requests.get(url, timeout=10, verify=False).json()


def ping_host(host):
    return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True, text=True).stdout


def calculate(expression):
    return eval(expression)


def restore_session(blob):
    return pickle.loads(blob)


def archive_logs(name):
    os.system("tar czf /tmp/" + name + ".tgz /var/log/app")


@app.route("/user")
def user_endpoint():
    return {"result": find_user(request.args.get("name", ""))}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
