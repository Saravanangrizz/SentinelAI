import hashlib
import os
import pickle
import sqlite3
import subprocess

from flask import Flask, request, render_template_string

app = Flask(__name__)
API_KEY = "sk-sample-hardcoded-secret-key"


@app.route("/user")
def user_lookup():
    user_id = request.args.get("id", "1")
    connection = sqlite3.connect("users.db")
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return str(connection.execute(query).fetchall())


@app.route("/hello")
def hello():
    name = request.args.get("name", "developer")
    return render_template_string(f"<h1>Hello {name}</h1>")


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    return subprocess.check_output(f"ping -c 1 {host}", shell=True).decode()


@app.route("/token")
def token():
    value = request.args.get("value", "")
    return hashlib.md5(value.encode()).hexdigest()


@app.route("/load", methods=["POST"])
def load_blob():
    return str(pickle.loads(request.data))


if __name__ == "__main__":
    app.run(debug=True)
