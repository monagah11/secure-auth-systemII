from flask import Flask, request, render_template, send_file, jsonify
from flask_sqlalchemy import SQLAlchemy
import bcrypt
import pyotp
import qrcode
import jwt
import datetime
import io
import os
from functools import wraps

app = Flask(__name__)

# =====================
# Config
# =====================
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
SECRET_KEY = "CHANGE_THIS_IN_PRODUCTION_SUPER_SECRET"

db = SQLAlchemy(app)

# =====================
# User Model
# =====================
class User(db.Model):
    id         = db.Column(db.Integer, primary_key=True)
    name       = db.Column(db.String(100))
    email      = db.Column(db.String(100), unique=True)
    password   = db.Column(db.LargeBinary(200))
    role       = db.Column(db.String(20))
    secret_2fa = db.Column(db.String(100))


# =====================
# Middleware
# =====================
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = request.headers.get("Authorization")
        if not token:
            return jsonify({"error": "Token missing"}), 401
        try:
            data = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except Exception:
            return jsonify({"error": "Invalid token"}), 401
        return f(data, *args, **kwargs)
    return decorated


def role_required(*roles):
    def wrapper(f):
        @wraps(f)
        def decorated(user, *args, **kwargs):
            if user.get('role') not in roles:
                return jsonify({"error": "Unauthorized – insufficient role"}), 403
            return f(user, *args, **kwargs)
        return decorated
    return wrapper


# =====================
# UI Page Routes
# =====================
@app.route('/')
def home():
    return render_template("login.html")

@app.route('/ui/register')
def ui_register():
    return render_template("register.html")

@app.route('/ui/login')
def ui_login():
    return render_template("login.html")

@app.route('/ui/qrcode')
def ui_qrcode():
    return render_template("qrcode.html")

@app.route('/ui/verify')
def ui_verify():
    return render_template("verify.html")

@app.route('/ui/dashboard')
def ui_dashboard():
    return render_template("dashboard.html")

# Legacy route
@app.route('/ui')
def ui_legacy():
    return render_template("login.html")


# =====================
# QR Code Image Endpoint
# =====================
@app.route('/qrcode-image')
def qrcode_image():
    email = request.args.get('email', '')
    user  = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"error": "User not found"}), 404

    uri = pyotp.totp.TOTP(user.secret_2fa).provisioning_uri(
        name=email, issuer_name="SecureAuth"
    )
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    return send_file(buf, mimetype='image/png')


# =====================
# API: Register
# =====================
@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()

    name     = (data.get('name') or '').strip()
    email    = (data.get('email') or '').strip().lower()
    password = data.get('password', '')
    role     = data.get('role', 'User')

    # Validation
    if len(name) < 2:
        return jsonify({"error": "Name must be at least 2 characters"}), 400
    if '@' not in email or '.' not in email:
        return jsonify({"error": "Invalid email address"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password too short"}), 400
    if role not in ('Admin', 'Manager', 'User'):
        return jsonify({"error": "Invalid role"}), 400

    existing = User.query.filter_by(email=email).first()
    if existing:
        return jsonify({"error": "Email already registered"}), 400

    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
    secret = pyotp.random_base32()

    new_user = User(name=name, email=email, password=hashed, role=role, secret_2fa=secret)
    db.session.add(new_user)
    db.session.commit()

    return jsonify({"message": "User registered successfully"}), 201


# =====================
# API: Login
# =====================
@app.route('/login', methods=['POST'])
def login():
    data     = request.get_json()
    email    = (data.get('email') or '').strip().lower()
    password = data.get('password', '')

    if not email or not password:
        return jsonify({"error": "Email and password are required"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"error": "Invalid credentials"}), 401

    if not bcrypt.checkpw(password.encode(), user.password):
        return jsonify({"error": "Invalid credentials"}), 401

    return jsonify({"message": "Password correct, please enter your 2FA code"}), 200


# =====================
# API: Verify 2FA
# =====================
@app.route('/verify-2fa', methods=['POST'])
def verify_2fa():
    data  = request.get_json()
    email = (data.get('email') or '').strip().lower()
    code  = (data.get('code') or '').strip()

    if not email or not code:
        return jsonify({"error": "Email and code are required"}), 400

    user = User.query.filter_by(email=email).first()
    if not user:
        return jsonify({"error": "User not found"}), 404

    totp = pyotp.TOTP(user.secret_2fa)
    if not totp.verify(code):
        return jsonify({"error": "Invalid or expired code"}), 401

    token = jwt.encode({
        "user_id": user.id,
        "email":   user.email,
        "role":    user.role,
        "exp":     datetime.datetime.utcnow() + datetime.timedelta(hours=1)
    }, SECRET_KEY, algorithm="HS256")

    return jsonify({"token": token, "role": user.role}), 200


# =====================
# Protected API Routes
# =====================
@app.route('/admin')
@token_required
@role_required("Admin")
def admin(user):
    return jsonify({
        "message": "Welcome Admin 🔥",
        "role":    user['role'],
        "access":  ["user_management", "roles", "audit_log", "system_settings", "reports"]
    })


@app.route('/manager')
@token_required
@role_required("Admin", "Manager")
def manager(user):
    return jsonify({
        "message": "Welcome Manager 👔",
        "role":    user['role'],
        "access":  ["reports", "team_management", "settings"]
    })


@app.route('/profile')
@token_required
@role_required("Admin", "Manager", "User")
def profile(user):
    return jsonify({
        "message": "Welcome 😎",
        "role":    user['role'],
        "access":  ["my_profile", "my_activity"]
    })


# =====================
# Run
# =====================
if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True)