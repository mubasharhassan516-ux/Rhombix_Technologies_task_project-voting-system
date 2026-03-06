"""
app.py – Secure Online Voting App
=====================================
Features:
  • User registration / login (bcrypt passwords, Flask-Login sessions)
  • One-vote-per-poll enforcement stored in SQLite via SQLAlchemy
  • Admin panel: create polls, view live results, monitor activity
  • Vote timing: polls have optional open/close timestamps
  • Result visibility control (admin toggles when results are public)
  • Real-time vote count via SSE (Server-Sent Events)
  • Audit log for every vote cast

Run:
    pip install -r requirements.txt
    python app.py
    → http://localhost:5000

Default admin account created on first run:
    username: admin
    password: admin123   ← change this in production!
"""

import os
import json
import queue
import threading
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect, url_for,
    flash, jsonify, Response, abort
)
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from werkzeug.security import generate_password_hash, check_password_hash
from sqlalchemy import inspect

# ── App setup ────────────────────────────────────────────────────────────────
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "dev-secret-change-in-prod")
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get("DATABASE_URL", "sqlite:///votes.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to continue."

# SSE broadcast queue (per-poll listeners)
_sse_listeners = {}
_sse_lock = threading.Lock()


# ── Models ────────────────────────────────────────────────────────────────────

class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    votes = db.relationship("Vote", backref="user", lazy=True)

    def set_password(self, pw):
        self.password_hash = generate_password_hash(pw)

    def check_password(self, pw):
        return check_password_hash(self.password_hash, pw)


class Poll(db.Model):
    __tablename__ = "polls"
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, default="")
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    opens_at = db.Column(db.DateTime, nullable=True)
    closes_at = db.Column(db.DateTime, nullable=True)
    results_public = db.Column(db.Boolean, default=False)
    is_active = db.Column(db.Boolean, default=True)
    options = db.relationship("PollOption", backref="poll",
                             cascade="all,delete-orphan", lazy=True)
    votes = db.relationship("Vote", backref="poll",
                           cascade="all,delete-orphan", lazy=True)

    @property
    def is_open(self):
        now = datetime.now(timezone.utc)
        if not self.is_active:
            return False
        if self.opens_at and now < self.opens_at.replace(tzinfo=timezone.utc):
            return False
        if self.closes_at and now > self.closes_at.replace(tzinfo=timezone.utc):
            return False
        return True

    @property
    def status_label(self):
        if not self.is_active:
            return "closed"
        now = datetime.now(timezone.utc)
        if self.opens_at and now < self.opens_at.replace(tzinfo=timezone.utc):
            return "scheduled"
        if self.closes_at and now > self.closes_at.replace(tzinfo=timezone.utc):
            return "ended"
        return "live"

    @property
    def total_votes(self):
        return len(self.votes)


class PollOption(db.Model):
    __tablename__ = "poll_options"
    id = db.Column(db.Integer, primary_key=True)
    poll_id = db.Column(db.Integer, db.ForeignKey("polls.id"), nullable=False)
    text = db.Column(db.String(300), nullable=False)
    votes = db.relationship("Vote", backref="option",
                           cascade="all,delete-orphan", lazy=True)

    @property
    def vote_count(self):
        return len(self.votes)


class Vote(db.Model):
    __tablename__ = "votes"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    poll_id = db.Column(db.Integer, db.ForeignKey("polls.id"), nullable=False)
    option_id = db.Column(db.Integer, db.ForeignKey("poll_options.id"), nullable=False)
    cast_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    ip_addr = db.Column(db.String(45), default="")
    __table_args__ = (db.UniqueConstraint("user_id", "poll_id", name="one_vote_per_poll"),)


class AuditLog(db.Model):
    __tablename__ = "audit_log"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, nullable=True)
    username = db.Column(db.String(64), default="")
    action = db.Column(db.String(100), nullable=False)
    detail = db.Column(db.Text, default="")
    ip_addr = db.Column(db.String(45), default="")
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))


# ── Helpers ───────────────────────────────────────────────────────────────────

@login_manager.user_loader
def load_user(uid):
    return db.session.get(User, int(uid))


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not current_user.is_authenticated or not current_user.is_admin:
            abort(403)
        return f(*args, **kwargs)
    return decorated


def log_action(action, detail=""):
    uid = current_user.id if current_user.is_authenticated else None
    uname = current_user.username if current_user.is_authenticated else "anon"
    entry = AuditLog(
        user_id=uid, username=uname, action=action,
        detail=detail, ip_addr=request.remote_addr or ""
    )
    db.session.add(entry)
    db.session.commit()


def broadcast_update(poll_id, data):
    """Push a JSON update to all SSE listeners on a poll."""
    with _sse_lock:
        listeners = _sse_listeners.get(poll_id, [])
        for q in listeners[:]:  # Create a copy to iterate safely
            try:
                q.put_nowait(data)
            except queue.Full:
                pass


def add_admin_column():
    """Add is_admin column to users table if it doesn't exist"""
    inspector = inspect(db.engine)
    columns = [col['name'] for col in inspector.get_columns('users')]
    if 'is_admin' not in columns:
        db.engine.execute('ALTER TABLE users ADD COLUMN is_admin BOOLEAN DEFAULT 0')
        print("✅ Added is_admin column to users table")


# ── Auth routes ───────────────────────────────────────────────────────────────

@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form["username"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        
        if len(password) < 6:
            flash("Password must be at least 6 characters.", "error")
            return redirect(url_for("register"))
        if User.query.filter_by(username=username).first():
            flash("Username already taken.", "error")
            return redirect(url_for("register"))
        if User.query.filter_by(email=email).first():
            flash("Email already registered.", "error")
            return redirect(url_for("register"))
        
        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        log_action("register", f"new user: {username}")
        login_user(user)
        flash(f"Welcome, {username}! 🎉", "success")
        return redirect(url_for("index"))
    return render_template("auth.html", mode="register")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        user = User.query.filter_by(username=username).first()
        if not user or not user.check_password(password):
            flash("Invalid username or password.", "error")
            return redirect(url_for("login"))
        login_user(user, remember=True)
        log_action("login")
        flash(f"Welcome back, {user.username}!", "success")
        return redirect(request.args.get("next") or url_for("index"))
    return render_template("auth.html", mode="login")


@app.route("/logout")
@login_required
def logout():
    log_action("logout")
    logout_user()
    flash("You've been signed out.", "info")
    return redirect(url_for("login"))


# ── Public routes ─────────────────────────────────────────────────────────────

@app.route("/")
def index():
    polls = Poll.query.order_by(Poll.created_at.desc()).all()
    return render_template("index.html", polls=polls)


@app.route("/poll/<int:poll_id>")
@login_required
def poll_detail(poll_id):
    poll = Poll.query.get_or_404(poll_id)
    user_vote = Vote.query.filter_by(
        user_id=current_user.id, poll_id=poll_id
    ).first()
    show_results = (
        poll.results_public or
        current_user.is_admin or
        user_vote is not None
    )
    return render_template(
        "poll.html",
        poll=poll,
        user_vote=user_vote,
        show_results=show_results
    )


@app.route("/poll/<int:poll_id>/vote", methods=["POST"])
@login_required
def cast_vote(poll_id):
    poll = Poll.query.get_or_404(poll_id)

    if not poll.is_open:
        flash("This poll is not currently accepting votes.", "error")
        return redirect(url_for("poll_detail", poll_id=poll_id))

    existing = Vote.query.filter_by(
        user_id=current_user.id, poll_id=poll_id
    ).first()
    if existing:
        flash("You have already voted on this poll.", "error")
        return redirect(url_for("poll_detail", poll_id=poll_id))

    option_id = request.form.get("option_id", type=int)
    option = PollOption.query.filter_by(id=option_id, poll_id=poll_id).first()
    if not option:
        flash("Invalid option selected.", "error")
        return redirect(url_for("poll_detail", poll_id=poll_id))

    vote = Vote(
        user_id=current_user.id,
        poll_id=poll_id,
        option_id=option_id,
        ip_addr=request.remote_addr or ""
    )
    db.session.add(vote)
    db.session.commit()
    log_action("vote", f"poll={poll_id} option={option_id}")

    # Build live results and broadcast
    results = {
        "poll_id": poll_id,
        "total": poll.total_votes,
        "options": [
            {"id": o.id, "text": o.text, "count": o.vote_count}
            for o in poll.options
        ]
    }
    broadcast_update(poll_id, results)

    flash("✅ Your vote has been cast securely!", "success")
    return redirect(url_for("poll_detail", poll_id=poll_id))


# ── SSE endpoint ──────────────────────────────────────────────────────────────

@app.route("/stream/<int:poll_id>")
@login_required
def stream(poll_id):
    def event_stream():
        q = queue.Queue(maxsize=20)
        with _sse_lock:
            if poll_id not in _sse_listeners:
                _sse_listeners[poll_id] = []
            _sse_listeners[poll_id].append(q)
        
        try:
            while True:
                try:
                    data = q.get(timeout=25)
                    yield f"data: {json.dumps(data)}\n\n"
                except queue.Empty:
                    yield ": ping\n\n"
        except GeneratorExit:
            with _sse_lock:
                if poll_id in _sse_listeners and q in _sse_listeners[poll_id]:
                    _sse_listeners[poll_id].remove(q)
    
    return Response(
        event_stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
            "Connection": "keep-alive"
        }
    )


# ── API: poll results JSON ────────────────────────────────────────────────────

@app.route("/api/poll/<int:poll_id>/results")
@login_required
def api_results(poll_id):
    poll = Poll.query.get_or_404(poll_id)
    return jsonify({
        "poll_id": poll.id,
        "title": poll.title,
        "total": poll.total_votes,
        "options": [
            {"id": o.id, "text": o.text, "count": o.vote_count}
            for o in poll.options
        ]
    })


# ── Admin routes ──────────────────────────────────────────────────────────────

@app.route("/admin")
@login_required
@admin_required
def admin_dashboard():
    polls = Poll.query.order_by(Poll.created_at.desc()).all()
    users = User.query.order_by(User.created_at.desc()).all()
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(50).all()
    return render_template("admin.html", polls=polls, users=users, logs=logs)


@app.route("/admin/poll/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_poll():
    if request.method == "POST":
        title = request.form["title"].strip()
        description = request.form.get("description", "").strip()
        options_raw = request.form.getlist("options")
        options = [o.strip() for o in options_raw if o.strip()]
        results_pub = "results_public" in request.form

        opens_str = request.form.get("opens_at", "").strip()
        closes_str = request.form.get("closes_at", "").strip()

        if not title:
            flash("Poll title is required.", "error")
            return redirect(url_for("create_poll"))
        if len(options) < 2:
            flash("At least 2 options required.", "error")
            return redirect(url_for("create_poll"))

        poll = Poll(
            title=title,
            description=description,
            created_by=current_user.id,
            results_public=results_pub
        )
        
        if opens_str:
            try:
                poll.opens_at = datetime.fromisoformat(opens_str)
            except ValueError:
                flash("Invalid opening date format.", "error")
                return redirect(url_for("create_poll"))
        if closes_str:
            try:
                poll.closes_at = datetime.fromisoformat(closes_str)
            except ValueError:
                flash("Invalid closing date format.", "error")
                return redirect(url_for("create_poll"))

        db.session.add(poll)
        db.session.flush()

        for text in options:
            db.session.add(PollOption(poll_id=poll.id, text=text))

        db.session.commit()
        log_action("create_poll", f"poll={poll.id} title={title}")
        flash(f"Poll '{title}' created successfully!", "success")
        return redirect(url_for("admin_dashboard"))

    return render_template("create_poll.html")


@app.route("/admin/poll/<int:poll_id>/toggle_results", methods=["POST"])
@login_required
@admin_required
def toggle_results(poll_id):
    poll = Poll.query.get_or_404(poll_id)
    poll.results_public = not poll.results_public
    db.session.commit()
    log_action("toggle_results", f"poll={poll_id} public={poll.results_public}")
    return jsonify({"results_public": poll.results_public})


@app.route("/admin/poll/<int:poll_id>/toggle_active", methods=["POST"])
@login_required
@admin_required
def toggle_active(poll_id):
    poll = Poll.query.get_or_404(poll_id)
    poll.is_active = not poll.is_active
    db.session.commit()
    log_action("toggle_active", f"poll={poll_id} active={poll.is_active}")
    return jsonify({"is_active": poll.is_active})


@app.route("/admin/poll/<int:poll_id>/delete", methods=["POST"])
@login_required
@admin_required
def delete_poll(poll_id):
    poll = Poll.query.get_or_404(poll_id)
    title = poll.title
    db.session.delete(poll)
    db.session.commit()
    log_action("delete_poll", f"poll={poll_id} title={title}")
    flash(f"Poll '{title}' deleted.", "info")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/user/<int:user_id>/toggle-admin", methods=["POST"])
@login_required
@admin_required
def toggle_admin(user_id):
    user = User.query.get_or_404(user_id)
    if user.id != current_user.id:  # Prevent self-demotion
        user.is_admin = not user.is_admin
        db.session.commit()
        log_action("toggle_admin", f"user={user_id} admin={user.is_admin}")
        flash(f"Admin status for {user.username} updated.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/admin/audit-logs")
@login_required
@admin_required
def audit_logs():
    page = request.args.get('page', 1, type=int)
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).paginate(page=page, per_page=50)
    return render_template("audit_logs.html", logs=logs)


# ── Error handlers ────────────────────────────────────────────────────────────

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403,
                           message="Access denied. Admins only."), 403

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404,
                           message="Page not found."), 404


# ── DB init & seed ────────────────────────────────────────────────────────────

def seed_db():
    """Create tables and ensure admin exists"""
    db.create_all()
    
    # Add is_admin column if it doesn't exist
    try:
        inspector = inspect(db.engine)
        columns = [col['name'] for col in inspector.get_columns('users')]
        if 'is_admin' not in columns:
            db.engine.execute('ALTER TABLE users ADD COLUMN is_admin BOOLEAN DEFAULT 0')
            print("✅ Added is_admin column to users table")
    except:
        pass
    
    # Check if any user exists
    if User.query.count() == 0:
        # Create admin user
        admin = User(
            username="admin",
            email="admin@example.com",
            is_admin=True
        )
        admin.set_password("admin123")
        db.session.add(admin)
        db.session.flush()

        # Demo poll
        poll = Poll(
            title="Which programming language do you prefer?",
            description="Cast your vote for your favourite language in 2025!",
            created_by=admin.id,
            results_public=True,
            is_active=True
        )
        db.session.add(poll)
        db.session.flush()
        
        for lang in ["Python 🐍", "JavaScript ⚡", "Rust 🦀", "Go 🔵"]:
            db.session.add(PollOption(poll_id=poll.id, text=lang))

        db.session.commit()
        print("✅ Default admin created (username: admin / password: admin123)")
        print("✅ Demo poll seeded.")
    else:
        # Make sure at least one user is admin
        admin_exists = User.query.filter_by(is_admin=True).first()
        if not admin_exists:
            first_user = User.query.first()
            if first_user:
                first_user.is_admin = True
                db.session.commit()
                print(f"✅ Made '{first_user.username}' an admin")