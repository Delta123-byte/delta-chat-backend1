from flask import Flask, request, session, redirect, url_for, jsonify
import sqlite3
import secrets
import hashlib
import smtplib
from email.message import EmailMessage
from urllib.parse import urlencode
from datetime import datetime, timedelta, timezone
import os
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash
import uuid

app = Flask(__name__)

app.secret_key = os.environ.get(
    "FLASK_SECRET_KEY",
    "delta-development-key-change-before-deployment"
)

if not app.config["SECRET_KEY"]:
    raise RuntimeError("FLASK_SECRET_KEY environment variable is missing.")

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "None"
app.config["SESSION_COOKIE_SECURE"] = True

CORS(
    app,
    supports_credentials=True
)

DB_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "deltachat.db"
)

def create_tables():
    connection = sqlite3.connect(DB_PATH)

    connection.execute("PRAGMA foreign_keys = ON")

    connection.execute("""
        CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            qr_id TEXT UNIQUE
        )
    """)

    columns = [
      row[1] for row in connection.execute(
            "PRAGMA table_info(accounts)"
      ).fetchall()
    ]
    
    if "reset_token_hash" not in columns:
        connection.execute("""
        ALTER TABLE accounts
        ADD COLUMN reset_token_hash TEXT
    """)

    if "reset_token_expires" not in columns:
        connection.execute("""
        ALTER TABLE accounts
        ADD COLUMN reset_token_expires TEXT
    """)

    if "email" not in columns:
        connection.execute("""
        ALTER TABLE accounts
        ADD COLUMN email TEXT
    """)

    if "qr_id" not in columns:
        connection.execute("""
        ALTER TABLE accounts
        ADD COLUMN qr_id TEXT
    """)

    existing_users = connection.execute(
        """
        SELECT id FROM accounts
        WHERE qr_id IS NULL OR qr_id = ''
        """
    ).fetchall()

    for user in existing_users:
        qr_id = str(uuid.uuid4())

        connection.execute(
            """
            UPDATE accounts
            SET qr_id = ?
            WHERE id = ?
            """,
            (qr_id, user[0])
        )

    connection.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            sender_id INTEGER NOT NULL,
            receiver_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS contacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            contact_id INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(user_id, contact_id),
            FOREIGN KEY(user_id) REFERENCES accounts(id),
            FOREIGN KEY(contact_id) REFERENCES accounts(id)
        )
    """)

    connection.commit()
    connection.close()

create_tables()
def send_reset_email(email, reset_link):

    message = EmailMessage()

    message["Subject"] = "DELTA Password Reset"
    message["From"] = os.environ["SMTP_EMAIL"]
    message["To"] = email

    message.set_content(f"""
Hello,

We received a request to reset your DELTA password.

Use the link below to create a new password:

{reset_link}

This link expires in 15 minutes.

If you did not request this reset, you can ignore this email.

DELTA Team
""")

    with smtplib.SMTP_SSL(
        "smtp.gmail.com", 465
    ) as server:

        server.login(
            os.environ["SMTP_EMAIL"],
            os.environ["SMTP_APP_PASSWORD"]
        )

        server.send_message(message)
@app.route("/api/forgot-password", methods=["POST"])
def forgot_password():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid request."
        }), 400

    email = data.get("email")

    if not isinstance(email, str) or not email.strip():
        return jsonify({
            "success": False,
            "message": "Email is required."
        }), 400

    email = email.strip().lower()

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            "SELECT id FROM accounts WHERE email = ?",
            (email,)
        ).fetchone()

        if user is None:
            return jsonify({
                "success": True,
                "message": "If the account exists, a reset link will be sent."
            }), 200

        token = secrets.token_urlsafe(32)

        token_hash = hashlib.sha256(
            token.encode()
        ).hexdigest()

        expires = (
            datetime.now(timezone.utc) +
            timedelta(minutes=15)
        ).isoformat()

        connection.execute(
            """
            UPDATE accounts
            SET reset_token_hash = ?,
                reset_token_expires = ?
            WHERE id = ?
            """,
            (token_hash, expires, user[0])
        )

        connection.commit()

    finally:
        connection.close()

    reset_url = os.environ["FRONTEND_RESET_URL"]

    reset_link = (
        reset_url + "?" + urlencode({"token": token})
    )

    try:
        send_reset_email(email, reset_link)

    except Exception:
        app.logger.exception("Password reset email failed")

        return jsonify({
            "success": False,
            "message": "Unable to send reset email."
        }), 500

    return jsonify({
        "success": True,
        "message": "If the account exists, a reset link will be sent."
    }), 200
@app.route("/api/verify-reset-token", methods=["POST"])
def verify_reset_token():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid request."
        }), 400

    token = data.get("token")

    if not isinstance(token, str) or not token:
        return jsonify({
            "success": False,
            "message": "Reset token is required."
        }), 400

    token_hash = hashlib.sha256(
        token.encode()
    ).hexdigest()

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            """
            SELECT reset_token_expires
            FROM accounts
            WHERE reset_token_hash = ?
            """,
            (token_hash,)
        ).fetchone()

    finally:
        connection.close()

    if user is None:
        return jsonify({
            "success": False,
            "message": "Invalid or expired reset link."
        }), 400

    try:
        expires = datetime.fromisoformat(user[0])

        if expires.tzinfo is None:
            expires = expires.replace(
                tzinfo=timezone.utc
            )

    except (ValueError, TypeError):
        return jsonify({
            "success": False,
            "message": "Invalid or expired reset link."
        }), 400

    if datetime.now(timezone.utc) >= expires:
        return jsonify({
            "success": False,
            "message": "Invalid or expired reset link."
        }), 400

    return jsonify({
        "success": True,
        "message": "Reset link is valid."
    }), 200
@app.route("/api/reset-password", methods=["POST"])
def reset_password():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid request."
        }), 400

    token = data.get("token")
    new_password = data.get("new_password")

    if not isinstance(token, str) or not isinstance(new_password, str):
        return jsonify({
            "success": False,
            "message": "Token and new password are required."
        }), 400

    if len(new_password) < 8:
        return jsonify({
            "success": False,
            "message": "Password must have at least 8 characters."
        }), 400

    token_hash = hashlib.sha256(
        token.encode()
    ).hexdigest()

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            """
            SELECT id, reset_token_expires
            FROM accounts
            WHERE reset_token_hash = ?
            """,
            (token_hash,)
        ).fetchone()

        if user is None:
            return jsonify({
                "success": False,
                "message": "Invalid or expired reset link."
            }), 400

        try:
            expires = datetime.fromisoformat(
                user[1]
            )

            if expires.tzinfo is None:
                expires = expires.replace(
                    tzinfo=timezone.utc
                )

        except (ValueError, TypeError):
            return jsonify({
                "success": False,
                "message": "Invalid or expired reset link."
            }), 400

        if datetime.now(timezone.utc) >= expires:
            return jsonify({
                "success": False,
                "message": "Invalid or expired reset link."
            }), 400

        password_hash = generate_password_hash(
            new_password
        )

        connection.execute(
            """
            UPDATE accounts
            SET password_hash = ?,
                reset_token_hash = NULL,
                reset_token_expires = NULL
            WHERE id = ?
            """,
            (password_hash, user[0])
        )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Password reset successfully!"
        }), 200

    finally:
        connection.close()
@app.route("/register", methods=["POST"])
def register():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid JSON data."
        }), 400

    username = data.get("username")
    email = data.get("email")
    password = data.get("password")

    if not all(isinstance(x, str) for x in [username, email, password]):
        return jsonify({
            "success": False,
            "message": "All fields are required."
        }), 400

    username = username.strip()
    email = email.strip().lower()

    if not username or not email or not password:
        return jsonify({
            "success": False,
            "message": "All fields are required."
        }), 400

    if len(username) < 4:
        return jsonify({
            "success": False,
            "message": "Username must have at least 4 characters."
        }), 400

    if len(password) < 8:
        return jsonify({
            "success": False,
            "message": "Password must have at least 8 characters."
        }), 400

    password_hash = generate_password_hash(password)
    qr_id = str(uuid.uuid4())
    
    connection = sqlite3.connect(DB_PATH)

    try:
        connection.execute(
    """
    INSERT INTO accounts (username, email, password_hash, qr_id)
    VALUES (?, ?, ?, ?)
    """,
    (username, email, password_hash, qr_id)
)

        connection.commit()

        return jsonify({
            "success": True,
            "message": "DELTA account created successfully!"
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "success": False,
            "message": "Username or email already exists."
        }), 409

    finally:
        connection.close()
@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid JSON data."
        }), 400

    email = data.get("email")
    password = data.get("password")

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({
            "success": False,
            "message": "Email and password are required."
        }), 400

    email = email.strip().lower()

    if not email or not password:
        return jsonify({
            "success": False,
            "message": "Email and password are required."
        }), 400

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            """
            SELECT id, username, email, password_hash, qr_id
            FROM accounts
            WHERE email = ?
            """,
            (email,)
        ).fetchone()
    finally:
        connection.close()

    if user and check_password_hash(user[3], password):
        session.clear()
        session["user_id"] = user[0]
        session["username"] = user[1]

        return jsonify({
            "success": True,
            "message": "Login successful!",
            "user": {
                    "id": user[4],
                    "username": user[1],
                    "email": user[2],
                    "user_id": user[0]
       }

        }), 200

    return jsonify({
        "success": False,
        "message": "Invalid email or password."
    }), 401
    
@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("login"))

    username = session["username"]

    return f"""
    <h2>Welcome to Delta Chat, {username}!</h2>

    <p>You are logged in.</p>

    <p><a href="/inbox">Open inbox</a></p>
    <p><a href="/send">Send a message</a></p>
    <p><a href="/logout">Log out</a></p>
    """
    
@app.route("/logout")
def logout():

    session.clear()

    return redirect(url_for("login"))
    
@app.route("/send", methods=["GET", "POST"])
def send_message():

    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        receiver_username = request.form.get(
            "receiver",
            ""
        ).strip()

        message = request.form.get("message", "").strip()

        if not receiver_username or not message:
            return "Enter a receiver and a message."

        connection = sqlite3.connect(DB_PATH)

        receiver = connection.execute(
            "SELECT id FROM accounts WHERE username = ?",
            (receiver_username,)
        ).fetchone()

        if receiver is None:
            connection.close()
            return "That receiver does not exist."

        connection.execute(
            """
            INSERT INTO messages (sender_id, receiver_id, message)
            VALUES (?, ?, ?)
            """,
            (session["user_id"], receiver[0], message)
        )

        connection.commit()
        connection.close()

        return "Message sent successfully! <a href='/inbox'>Open inbox</a>"

    return """
    <h2>Send a Message</h2>

    <form method="POST">
        <input name="receiver" placeholder="Receiver username" required>
        <br><br>

        <textarea name="message" placeholder="Type your message" required></textarea>
        <br><br>

        <button type="submit">Send</button>
    </form>

    <p><a href="/dashboard">Back to dashboard</a></p>
    """
@app.route("/api/logout", methods=["POST"])
def api_logout():

    session.clear()

    return jsonify({
        "success": True,
        "message": "Logged out successfully."
    }), 200
    
@app.route("/inbox")
def inbox():

    if "user_id" not in session:
        return redirect(url_for("login"))

    connection = sqlite3.connect(DB_PATH)

    messages = connection.execute(
        """
        SELECT accounts.username, messages.message, messages.created_at
        FROM messages
        JOIN accounts ON messages.sender_id = accounts.id
        WHERE messages.receiver_id = ?
        ORDER BY messages.id DESC
        """,
        (session["user_id"],)
    ).fetchall()

    connection.close()

    html = "<h2>Your Inbox</h2>"

    if not messages:
        html += "<p>You have no messages yet.</p>"

    for sender, message, created_at in messages:
        html += f"""
        <div>
            <p><strong>From:</strong> {sender}</p>
            <p><strong>Message:</strong> {message}</p>
            <p><small>{created_at}</small></p>
            <hr>
        </div>
        """

    html += '<p><a href="/send">Send a message</a></p>'
    html += '<p><a href="/dashboard">Dashboard</a></p>'

    return html

@app.route("/api/inbox", methods=["GET"])
def api_inbox():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    connection = sqlite3.connect(DB_PATH)

    messages = connection.execute(
        """
        SELECT accounts.username, messages.message, messages.created_at
        FROM messages
        JOIN accounts ON messages.sender_id = accounts.id
        WHERE messages.receiver_id = ?
        ORDER BY messages.id DESC
        """,
        (session["user_id"],)
    ).fetchall()

    connection.close()

    return jsonify({
        "success": True,
        "messages": [
            {
                "sender": sender,
                "message": message,
                "created_at": created_at
            }
            for sender, message, created_at in messages
        ]
    }), 200  
@app.route("/api/conversations/<int:contact_id>", methods=["GET"])
def api_conversation(contact_id):

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    user_id = session["user_id"]

    connection = sqlite3.connect(DB_PATH)

    try:
        contact = connection.execute(
            """
            SELECT 1 FROM contacts
            WHERE user_id = ? AND contact_id = ?
            """,
            (user_id, contact_id)
        ).fetchone()

        if contact is None:
            return jsonify({
                "success": False,
                "message": "Contact not found."
            }), 404

        messages = connection.execute(
            """
            SELECT
                id,
                sender_id,
                receiver_id,
                message,
                created_at
            FROM messages
            WHERE
                (sender_id = ? AND receiver_id = ?)
                OR
                (sender_id = ? AND receiver_id = ?)
            ORDER BY id ASC
            """,
            (user_id, contact_id, contact_id, user_id)
        ).fetchall()

        return jsonify({
            "success": True,
            "messages": [
                {
                    "id": row[0],
                    "sender_id": row[1],
                    "receiver_id": row[2],
                    "message": row[3],
                    "created_at": row[4],
                    "is_mine": row[1] == user_id
                }
                for row in messages
            ]
        }), 200

    finally:
        connection.close() 
@app.route("/api/users", methods=["GET"])
def api_users():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    connection = sqlite3.connect(DB_PATH)

    users = connection.execute(
        """
        SELECT id, username, qr_id
        FROM accounts
        WHERE id != ?
        ORDER BY username ASC
        """,
        (session["user_id"],)
    ).fetchall()

    connection.close()

    return jsonify({
        "success": True,
        "users": [
    {
        "id": user[0],
        "username": user[1],
        "qr_id": user[2]
    }
    for user in users
]
    }), 200 
@app.route("/api/qr/<qr_id>", methods=["GET"])
def api_qr_lookup(qr_id):

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            """
            SELECT id, username, qr_id
            FROM accounts
            WHERE qr_id = ?
            """,
            (qr_id,)
        ).fetchone()

    finally:
        connection.close()

    if user is None:
        return jsonify({
            "success": False,
            "message": "User not found."
        }), 404

    if user[0] == session["user_id"]:
        return jsonify({
            "success": False,
            "message": "This is your own QR code."
        }), 400

    return jsonify({
        "success": True,
        "user": {
            "id": user[0],
            "username": user[1],
            "qr_id": user[2]
        }
    }), 200 

@app.route("/api/my-qr", methods=["GET"])
def api_my_qr():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            """
            SELECT username, qr_id
            FROM accounts
            WHERE id = ?
            """,
            (session["user_id"],)
        ).fetchone()

    finally:
        connection.close()

    if user is None:
        return jsonify({
            "success": False,
            "message": "Account not found."
        }), 404

    return jsonify({
        "success": True,
        "user": {
            "username": user[0],
            "qr_id": user[1]
        }
    }), 200
@app.route("/api/contacts", methods=["GET"])
def api_contacts():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    connection = sqlite3.connect(DB_PATH)

    try:
        contacts = connection.execute(
            """
            SELECT accounts.id, accounts.username, accounts.qr_id
            FROM contacts
            JOIN accounts
                ON contacts.contact_id = accounts.id
            WHERE contacts.user_id = ?
            ORDER BY accounts.username
            """,
            (session["user_id"],)
        ).fetchall()

    finally:
        connection.close()

    return jsonify({
        "success": True,
        "contacts": [
            {
                 "id": user[0],
                 "username": user[1],
                 "qr_id": qr_id
            }
            for contact in contacts
        ]
    }), 200
@app.route("/api/contacts", methods=["POST"])
def api_add_contact():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid JSON data."
        }), 400

    qr_id = data.get("qr_id")

    if not isinstance(qr_id, str) or not qr_id.strip():
        return jsonify({
            "success": False,
            "message": "QR ID is required."
        }), 400

    qr_id = qr_id.strip()

    connection = sqlite3.connect(DB_PATH)

    try:
        user = connection.execute(
            "SELECT id, username FROM accounts WHERE qr_id = ?",
            (qr_id,)
        ).fetchone()

        if user is None:
            return jsonify({
                "success": False,
                "message": "DELTA user not found."
            }), 404

        if user[0] == session["user_id"]:
            return jsonify({
                "success": False,
                "message": "You cannot add yourself."
            }), 400

        connection.execute(
            """
            INSERT INTO contacts (user_id, contact_id)
            VALUES (?, ?)
            """,
            (session["user_id"], user[0])
        )

        connection.commit()

        return jsonify({
            "success": True,
            "message": "Contact added successfully!",
            "contact": {
                "id": user[0],
                "username": user[1]
            }
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "success": False,
            "message": "This contact is already saved."
        }), 409

    finally:
        connection.close()
@app.route("/api/contacts/<int:contact_id>", methods=["DELETE"])
def api_remove_contact(contact_id):

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    connection = sqlite3.connect(DB_PATH)

    try:
        cursor = connection.execute(
            """
            DELETE FROM contacts
            WHERE user_id = ? AND contact_id = ?
            """,
            (session["user_id"], contact_id)
        )

        connection.commit()

        if cursor.rowcount == 0:
            return jsonify({
                "success": False,
                "message": "Contact not found."
            }), 404

        return jsonify({
            "success": True,
            "message": "Contact removed successfully."
        }), 200

    finally:
        connection.close()
                
@app.route("/api/send", methods=["POST"])
def api_send_message():

    if "user_id" not in session:
        return jsonify({
            "success": False,
            "message": "Please login first."
        }), 401

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "success": False,
            "message": "Invalid JSON data."
        }), 400

    receiver_username = data.get("receiver")
    message = data.get("message")

    if not isinstance(receiver_username, str) or not isinstance(message, str):
        return jsonify({
            "success": False,
            "message": "Receiver and message must be text."
        }), 400

    receiver_username = receiver_username.strip()
    message = message.strip()

    if not receiver_username or not message:
        return jsonify({
            "success": False,
            "message": "Receiver and message are required."
        }), 400

    connection = sqlite3.connect(DB_PATH)

    receiver = connection.execute(
        "SELECT id FROM accounts WHERE username = ?",
        (receiver_username,)
    ).fetchone()

    if receiver is None:
        connection.close()

        return jsonify({
            "success": False,
            "message": "Receiver does not exist."
        }), 404

    connection.execute(
        """
        INSERT INTO messages (sender_id, receiver_id, message)
        VALUES (?, ?, ?)
        """,
        (session["user_id"], receiver[0], message)
    )

    connection.commit()
    connection.close()

    return jsonify({
        "success": True,
        "message": "Message sent successfully!"
    }), 201
    
@app.route("/")
def home():
    return redirect(url_for("register"))
    
if __name__ == "__main__":
    print("SERVER HOST:", "0.0.0.0")
    app.run(host="0.0.0.0", port=5000, debug=False)                                                            