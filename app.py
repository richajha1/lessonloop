import os
import secrets
import sqlite3
from datetime import datetime
from functools import wraps
from pathlib import Path

import click
from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = Path(__file__).resolve().parent
DATABASE = BASE_DIR / "classride.db"

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY", secrets.token_hex(32)),
    DATABASE=str(DATABASE),
)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def init_db():
    get_db().executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('student', 'teacher', 'admin')),
            subject TEXT NOT NULL DEFAULT '',
            bio TEXT NOT NULL DEFAULT '',
            approved INTEGER NOT NULL DEFAULT 1,
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS lessons (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL REFERENCES users(id),
            teacher_id INTEGER NOT NULL REFERENCES users(id),
            subject TEXT NOT NULL,
            scheduled_for TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'accepted', 'declined', 'completed')),
            created_at TEXT NOT NULL
        );
        """
    )
    get_db().commit()


@app.before_request
def prepare_request():
    init_db()
    g.user = None
    user_id = session.get("user_id")
    if user_id:
        g.user = get_db().execute(
            "SELECT * FROM users WHERE id = ? AND active = 1", (user_id,)
        ).fetchone()
        if g.user is None:
            session.clear()
    if request.method == "POST":
        token = session.get("csrf_token")
        if not token or not secrets.compare_digest(
            token, request.form.get("csrf_token", "")
        ):
            abort(400, description="Your session token expired. Please try again.")


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


@app.context_processor
def template_context():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return {"current_user": g.get("user"), "csrf_token": session["csrf_token"]}


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def role_required(*roles):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user["role"] not in roles:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


@app.route("/")
def home():
    teachers = get_db().execute(
        """SELECT id, name, subject, bio FROM users
           WHERE role = 'teacher' AND approved = 1 AND active = 1
           ORDER BY id DESC LIMIT 3"""
    ).fetchall()
    return render_template("home.html", teachers=teachers)


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        subject = request.form.get("subject", "").strip()
        bio = request.form.get("bio", "").strip()
        if not name or not email or len(password) < 8 or role not in ("student", "teacher"):
            flash("Add your name and email, choose a role, and use a password with at least 8 characters.", "error")
        elif role == "teacher" and not subject:
            flash("Teachers need to add their main subject.", "error")
        else:
            try:
                cursor = get_db().execute(
                    """INSERT INTO users
                       (name, email, password_hash, role, subject, bio, approved, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        name,
                        email,
                        generate_password_hash(password),
                        role,
                        subject if role == "teacher" else "",
                        bio if role == "teacher" else "",
                        0 if role == "teacher" else 1,
                        datetime.utcnow().isoformat(timespec="seconds"),
                    ),
                )
                get_db().commit()
                if role == "teacher":
                    flash("Your teacher profile is submitted. An admin will review it shortly.", "success")
                    return redirect(url_for("login"))
                session.clear()
                session["user_id"] = cursor.lastrowid
                flash("Welcome to LessonLoop! Find your first lesson.", "success")
                return redirect(url_for("dashboard"))
            except sqlite3.IntegrityError:
                flash("That email is already registered. Try signing in instead.", "error")
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()
        if user and user["active"] and check_password_hash(user["password_hash"], password):
            if user["role"] == "teacher" and not user["approved"]:
                flash("Your teacher account is awaiting admin approval.", "info")
            else:
                session.clear()
                session["user_id"] = user["id"]
                flash(f"Welcome back, {user['name'].split()[0]}.", "success")
                return redirect(url_for("dashboard"))
        else:
            flash("Email or password is incorrect.", "error")
    return render_template("login.html")


@app.post("/logout")
@login_required
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    if g.user["role"] == "admin":
        return redirect(url_for("admin_dashboard"))
    db = get_db()
    if g.user["role"] == "student":
        teachers = db.execute(
            """SELECT * FROM users WHERE role = 'teacher' AND approved = 1
               AND active = 1 ORDER BY name"""
        ).fetchall()
        lessons = db.execute(
            """SELECT l.*, u.name AS teacher_name FROM lessons l
               JOIN users u ON u.id = l.teacher_id
               WHERE l.student_id = ? ORDER BY l.created_at DESC""",
            (g.user["id"],),
        ).fetchall()
        return render_template("student_dashboard.html", teachers=teachers, lessons=lessons)
    lessons = db.execute(
        """SELECT l.*, u.name AS student_name FROM lessons l
           JOIN users u ON u.id = l.student_id
           WHERE l.teacher_id = ? ORDER BY
           CASE l.status WHEN 'pending' THEN 0 ELSE 1 END, l.scheduled_for""",
        (g.user["id"],),
    ).fetchall()
    return render_template("teacher_dashboard.html", lessons=lessons)


@app.post("/lessons")
@role_required("student")
def create_lesson():
    teacher_id = request.form.get("teacher_id", type=int)
    subject = request.form.get("subject", "").strip()
    scheduled_for = request.form.get("scheduled_for", "").strip()
    note = request.form.get("note", "").strip()
    teacher = get_db().execute(
        """SELECT * FROM users WHERE id = ? AND role = 'teacher'
           AND approved = 1 AND active = 1""",
        (teacher_id,),
    ).fetchone()
    if not teacher or not subject or not scheduled_for:
        flash("Choose an available teacher, subject, and lesson time.", "error")
    else:
        get_db().execute(
            """INSERT INTO lessons
               (student_id, teacher_id, subject, scheduled_for, note, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                g.user["id"],
                teacher_id,
                subject,
                scheduled_for,
                note,
                datetime.utcnow().isoformat(timespec="seconds"),
            ),
        )
        get_db().commit()
        flash(f"Request sent to {teacher['name']}. You'll see their response here.", "success")
    return redirect(url_for("dashboard"))


@app.post("/lessons/<int:lesson_id>/<action>")
@role_required("teacher")
def update_lesson(lesson_id, action):
    if action not in ("accept", "decline", "complete"):
        abort(404)
    statuses = {"accept": ("pending", "accepted"), "decline": ("pending", "declined"), "complete": ("accepted", "completed")}
    current_status, next_status = statuses[action]
    cursor = get_db().execute(
        """UPDATE lessons SET status = ? WHERE id = ? AND teacher_id = ? AND status = ?""",
        (next_status, lesson_id, g.user["id"], current_status),
    )
    get_db().commit()
    if cursor.rowcount:
        flash(f"Lesson marked {next_status}.", "success")
    else:
        flash("That lesson could not be updated.", "error")
    return redirect(url_for("dashboard"))


@app.route("/admin")
@role_required("admin")
def admin_dashboard():
    db = get_db()
    users = db.execute(
        """SELECT * FROM users WHERE role != 'admin'
           ORDER BY CASE WHEN role = 'teacher' AND approved = 0 THEN 0 ELSE 1 END,
           created_at DESC"""
    ).fetchall()
    lessons = db.execute(
        """SELECT l.*, s.name AS student_name, t.name AS teacher_name
           FROM lessons l JOIN users s ON s.id = l.student_id
           JOIN users t ON t.id = l.teacher_id ORDER BY l.created_at DESC LIMIT 12"""
    ).fetchall()
    stats = {
        "students": db.execute("SELECT COUNT(*) FROM users WHERE role='student' AND active=1").fetchone()[0],
        "teachers": db.execute("SELECT COUNT(*) FROM users WHERE role='teacher' AND approved=1 AND active=1").fetchone()[0],
        "pending": db.execute("SELECT COUNT(*) FROM users WHERE role='teacher' AND approved=0 AND active=1").fetchone()[0],
        "lessons": db.execute("SELECT COUNT(*) FROM lessons").fetchone()[0],
    }
    return render_template("admin_dashboard.html", users=users, lessons=lessons, stats=stats)


@app.post("/admin/users/<int:user_id>/<action>")
@role_required("admin")
def manage_user(user_id, action):
    if action not in ("approve", "activate", "deactivate"):
        abort(404)
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user or user["role"] == "admin":
        abort(404)
    if action == "approve":
        if user["role"] != "teacher":
            abort(404)
        get_db().execute("UPDATE users SET approved = 1 WHERE id = ?", (user_id,))
        message = f"{user['name']} is approved to teach."
    else:
        active = 1 if action == "activate" else 0
        get_db().execute("UPDATE users SET active = ? WHERE id = ?", (active, user_id))
        message = f"{user['name']}'s account is now {'active' if active else 'paused'}."
    get_db().commit()
    flash(message, "success")
    return redirect(url_for("admin_dashboard"))


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def handle_http_error(error):
    messages = {
        400: "That request could not be completed. Refresh the page and try again.",
        403: "You don’t have access to that page.",
        404: "We couldn’t find the page you were looking for.",
    }
    return render_template("error.html", code=error.code, message=messages[error.code]), error.code


@app.cli.command("create-admin")
@click.option("--email", prompt=True)
@click.option("--name", prompt="Admin name", default="LessonLoop Admin")
def create_admin(email, name):
    """Create an admin account using a hidden password prompt."""
    init_db()
    password = click.prompt("Password (at least 8 characters)", hide_input=True, confirmation_prompt=True)
    if len(password) < 8:
        raise click.ClickException("Password must contain at least 8 characters.")
    try:
        get_db().execute(
            """INSERT INTO users (name, email, password_hash, role, approved, created_at)
               VALUES (?, ?, ?, 'admin', 1, ?)""",
            (name, email.strip().lower(), generate_password_hash(password), datetime.utcnow().isoformat(timespec="seconds")),
        )
        get_db().commit()
        click.echo(f"Admin account created for {email}.")
    except sqlite3.IntegrityError:
        raise click.ClickException("An account with that email already exists.")


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
