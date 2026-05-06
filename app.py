"""
app.py  –  Code Review & Bug Tracking System
Flask backend with MS SQL Server (Windows Auth on LAPTOP-OUADV042)
"""
import os
import hashlib
import secrets
from datetime import datetime
from functools import wraps

from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, jsonify)

from db import execute_query
from analyzer import detect_bugs, analyze_complexity, generate_suggestions, get_mentor_tip

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
UPLOAD_FOLDER = os.path.join(os.path.dirname(__file__), "static", "uploads")
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
ALLOWED_EXTENSIONS = {"py", "cpp", "java", "js", "txt"}


# ─────────────────────────── HELPERS ─────────────────────────

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def log_activity(user_id, action, details=""):
    ip = request.remote_addr
    execute_query(
        "INSERT INTO activity_log(user_id,action,details,ip_address) VALUES(?,?,?,?)",
        (user_id, action, details, ip), commit=True
    )


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") != "admin":
            flash("Admin access required.", "danger")
            return redirect(url_for("dashboard"))
        return f(*args, **kwargs)
    return decorated


def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def ext_to_language(filename):
    ext_map = {"py": "python", "cpp": "cpp", "java": "java", "js": "javascript"}
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    return ext_map.get(ext, "python")


# ─────────────────────────── AUTH ────────────────────────────

@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not all([username, email, password, confirm]):
            flash("All fields are required.", "danger")
            return render_template("register.html")
        if password != confirm:
            flash("Passwords do not match.", "danger")
            return render_template("register.html")
        if len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
            return render_template("register.html")

        # Check existing
        existing = execute_query(
            "SELECT user_id FROM users WHERE username=? OR email=?",
            (username, email), fetchone=True
        )
        if existing:
            flash("Username or email already registered.", "danger")
            return render_template("register.html")

        pw_hash = hash_password(password)
        # First user gets admin role
        count = execute_query("SELECT COUNT(*) as cnt FROM users", fetchone=True)
        role = "admin" if count and count["cnt"] == 0 else "developer"

        execute_query(
            "INSERT INTO users(username,email,password_hash,role) VALUES(?,?,?,?)",
            (username, email, pw_hash, role), commit=True
        )
        flash("Registration successful! Please log in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        pw_hash = hash_password(password)

        user = execute_query(
            "SELECT * FROM users WHERE username=? AND password_hash=?",
            (username, pw_hash), fetchone=True
        )
        if not user:
            flash("Invalid username or password.", "danger")
            return render_template("login.html")

        session["user_id"] = user["user_id"]
        session["username"] = user["username"]
        session["role"] = user["role"]

        execute_query(
            "UPDATE users SET last_login=GETDATE() WHERE user_id=?",
            (user["user_id"],), commit=True
        )
        log_activity(user["user_id"], "login", f"User {username} logged in")
        flash(f"Welcome back, {username}!", "success")
        return redirect(url_for("admin_dashboard") if user["role"] == "admin" else url_for("dashboard"))

    return render_template("login.html")


@app.route("/logout")
def logout():
    uid = session.get("user_id")
    if uid:
        log_activity(uid, "logout", f"User {session.get('username')} logged out")
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


# ─────────────────────────── DASHBOARD ───────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    submissions = execute_query(
        "SELECT TOP 5 * FROM code_submissions WHERE user_id=? ORDER BY submitted_at DESC",
        (uid,), fetchall=True
    ) or []
    total_subs = execute_query(
        "SELECT COUNT(*) as cnt FROM code_submissions WHERE user_id=?", (uid,), fetchone=True
    )
    total_bugs = execute_query(
        """SELECT COUNT(*) as cnt FROM bugs b
           JOIN code_submissions cs ON b.submission_id=cs.submission_id
           WHERE cs.user_id=?""", (uid,), fetchone=True
    )
    open_bugs = execute_query(
        """SELECT COUNT(*) as cnt FROM bugs b
           JOIN code_submissions cs ON b.submission_id=cs.submission_id
           WHERE cs.user_id=? AND b.status='open'""", (uid,), fetchone=True
    )
    teams = execute_query(
        """SELECT t.team_name FROM teams t
           JOIN team_members tm ON t.team_id=tm.team_id
           WHERE tm.user_id=?""", (uid,), fetchall=True
    ) or []

    return render_template("dashboard.html",
        submissions=submissions,
        total_subs=total_subs["cnt"] if total_subs else 0,
        total_bugs=total_bugs["cnt"] if total_bugs else 0,
        open_bugs=open_bugs["cnt"] if open_bugs else 0,
        teams=teams
    )


# ─────────────────────── CODE SUBMISSION ─────────────────────

@app.route("/submit", methods=["GET", "POST"])
@login_required
def submit_code():
    uid = session["user_id"]
    teams = execute_query(
        """SELECT t.team_id, t.team_name FROM teams t
           JOIN team_members tm ON t.team_id=tm.team_id
           WHERE tm.user_id=?""", (uid,), fetchall=True
    ) or []

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        language = request.form.get("language", "python")
        code_content = request.form.get("code_content", "").strip()
        team_id = request.form.get("team_id") or None
        file_name = None

        # Handle file upload
        if "code_file" in request.files:
            f = request.files["code_file"]
            if f and f.filename and allowed_file(f.filename):
                file_name = f.filename
                code_content = f.read().decode("utf-8", errors="replace")
                language = ext_to_language(file_name)

        if not title or not code_content:
            flash("Title and code are required.", "danger")
            return render_template("submit.html", teams=teams)

        sub_id = execute_query(
            """INSERT INTO code_submissions(user_id,team_id,title,language,code_content,file_name,status)
               VALUES(?,?,?,?,?,?,'pending')""",
            (uid, team_id, title, language, code_content, file_name), commit=True
        )

        # Run analysis
        bugs = detect_bugs(code_content, language)
        complexity = analyze_complexity(code_content, language)
        suggestions = generate_suggestions(code_content, language, bugs)

        # Save bugs
        for bug in bugs:
            execute_query(
                """INSERT INTO bugs(submission_id,bug_type,severity,line_number,description,suggestion)
                   VALUES(?,?,?,?,?,?)""",
                (sub_id, bug["bug_type"], bug["severity"],
                 bug.get("line_number"), bug["description"], bug["suggestion"]), commit=True
            )
            # Update mentor insights
            insight = execute_query(
                "SELECT insight_id, occurrence_count FROM mentor_insights WHERE user_id=? AND bug_type=?",
                (uid, bug["bug_type"]), fetchone=True
            )
            tip = get_mentor_tip(bug["bug_type"])
            if insight:
                execute_query(
                    "UPDATE mentor_insights SET occurrence_count=occurrence_count+1, last_seen=GETDATE(), mentor_tip=? WHERE insight_id=?",
                    (tip, insight["insight_id"]), commit=True
                )
            else:
                execute_query(
                    "INSERT INTO mentor_insights(user_id,bug_type,occurrence_count,mentor_tip) VALUES(?,?,1,?)",
                    (uid, bug["bug_type"], tip), commit=True
                )

        # Save complexity
        execute_query(
            """INSERT INTO complexity_analysis(submission_id,time_complexity,space_complexity,explanation,loop_depth,nested_count)
               VALUES(?,?,?,?,?,?)""",
            (sub_id, complexity["time_complexity"], complexity["space_complexity"],
             complexity["explanation"], complexity["loop_depth"], complexity["nested_count"]), commit=True
        )

        # Save suggestions
        for sg in suggestions:
            execute_query(
                """INSERT INTO code_suggestions(submission_id,category,title,description,priority)
                   VALUES(?,?,?,?,?)""",
                (sub_id, sg["category"], sg["title"], sg["description"], sg["priority"]), commit=True
            )

        # Update submission status
        execute_query(
            "UPDATE code_submissions SET status='analyzed' WHERE submission_id=?",
            (sub_id,), commit=True
        )

        log_activity(uid, "code_submitted", f"Submission ID {sub_id}: {title}")
        flash("Code submitted and analysed successfully!", "success")
        return redirect(url_for("view_submission", sub_id=sub_id))

    return render_template("submit.html", teams=teams)


@app.route("/submission/<int:sub_id>")
@login_required
def view_submission(sub_id):
    uid = session["user_id"]
    submission = execute_query(
        """SELECT cs.*, u.username FROM code_submissions cs
           JOIN users u ON cs.user_id=u.user_id
           WHERE cs.submission_id=?""", (sub_id,), fetchone=True
    )
    if not submission:
        flash("Submission not found.", "danger")
        return redirect(url_for("dashboard"))

    # Only owner, team member, or admin can view
    if submission["user_id"] != uid and session.get("role") != "admin":
        if submission["team_id"]:
            member = execute_query(
                "SELECT id FROM team_members WHERE team_id=? AND user_id=?",
                (submission["team_id"], uid), fetchone=True
            )
            if not member:
                flash("Access denied.", "danger")
                return redirect(url_for("dashboard"))
        else:
            flash("Access denied.", "danger")
            return redirect(url_for("dashboard"))

    bugs = execute_query(
        """SELECT b.*, u.username as assigned_username
           FROM bugs b LEFT JOIN users u ON b.assigned_to=u.user_id
           WHERE b.submission_id=? ORDER BY b.severity DESC""",
        (sub_id,), fetchall=True
    ) or []
    complexity = execute_query(
        "SELECT * FROM complexity_analysis WHERE submission_id=?", (sub_id,), fetchone=True
    )
    suggestions = execute_query(
        "SELECT * FROM code_suggestions WHERE submission_id=? ORDER BY priority DESC",
        (sub_id,), fetchall=True
    ) or []
    comments = execute_query(
        """SELECT bc.*, u.username FROM bug_comments bc
           JOIN users u ON bc.user_id=u.user_id
           WHERE bc.bug_id IN (SELECT bug_id FROM bugs WHERE submission_id=?)
           ORDER BY bc.created_at""", (sub_id,), fetchall=True
    ) or []

    team_members_list = []
    if submission["team_id"]:
        team_members_list = execute_query(
            """SELECT u.user_id, u.username FROM users u
               JOIN team_members tm ON u.user_id=tm.user_id
               WHERE tm.team_id=?""", (submission["team_id"],), fetchall=True
        ) or []

    return render_template("submission.html",
        submission=submission, bugs=bugs,
        complexity=complexity, suggestions=suggestions,
        comments=comments, team_members=team_members_list
    )


# ─────────────────────────── BUGS ────────────────────────────

@app.route("/bug/<int:bug_id>/update", methods=["POST"])
@login_required
def update_bug(bug_id):
    status = request.form.get("status")
    assigned_to = request.form.get("assigned_to") or None
    execute_query(
        "UPDATE bugs SET status=?, assigned_to=? WHERE bug_id=?",
        (status, assigned_to, bug_id), commit=True
    )
    sub_id = request.form.get("submission_id")
    flash("Bug updated.", "success")
    return redirect(url_for("view_submission", sub_id=sub_id))


@app.route("/bug/<int:bug_id>/comment", methods=["POST"])
@login_required
def add_comment(bug_id):
    uid = session["user_id"]
    comment = request.form.get("comment", "").strip()
    sub_id = request.form.get("submission_id")
    if comment:
        execute_query(
            "INSERT INTO bug_comments(bug_id,user_id,comment) VALUES(?,?,?)",
            (bug_id, uid, comment), commit=True
        )
        flash("Comment added.", "success")
    return redirect(url_for("view_submission", sub_id=sub_id))


# ─────────────────────────── HISTORY ─────────────────────────

@app.route("/history")
@login_required
def history():
    uid = session["user_id"]
    submissions = execute_query(
        """SELECT cs.*, 
           (SELECT COUNT(*) FROM bugs WHERE submission_id=cs.submission_id) as bug_count
           FROM code_submissions cs
           WHERE cs.user_id=? ORDER BY cs.submitted_at DESC""",
        (uid,), fetchall=True
    ) or []
    return render_template("history.html", submissions=submissions)


# ─────────────────────────── MENTOR ──────────────────────────

@app.route("/mentor")
@login_required
def mentor():
    uid = session["user_id"]
    insights = execute_query(
        """SELECT * FROM mentor_insights WHERE user_id=?
           ORDER BY occurrence_count DESC""",
        (uid,), fetchall=True
    ) or []
    total_submissions = execute_query(
        "SELECT COUNT(*) as cnt FROM code_submissions WHERE user_id=?",
        (uid,), fetchone=True
    )
    return render_template("mentor.html", insights=insights,
                           total_submissions=total_submissions["cnt"] if total_submissions else 0)


# ─────────────────────────── TEAMS ───────────────────────────

@app.route("/teams")
@login_required
def teams():
    uid = session["user_id"]
    my_teams = execute_query(
        """SELECT t.*, tm.role as my_role,
           (SELECT COUNT(*) FROM team_members WHERE team_id=t.team_id) as member_count
           FROM teams t JOIN team_members tm ON t.team_id=tm.team_id
           WHERE tm.user_id=? ORDER BY t.created_at DESC""",
        (uid,), fetchall=True
    ) or []
    return render_template("teams.html", teams=my_teams)


@app.route("/teams/create", methods=["GET", "POST"])
@login_required
def create_team():
    uid = session["user_id"]
    if request.method == "POST":
        name = request.form.get("team_name", "").strip()
        desc = request.form.get("description", "").strip()
        if not name:
            flash("Team name is required.", "danger")
            return render_template("create_team.html")

        existing = execute_query(
            "SELECT team_id FROM teams WHERE team_name=?", (name,), fetchone=True
        )
        if existing:
            flash("Team name already exists.", "danger")
            return render_template("create_team.html")

        team_id = execute_query(
            "INSERT INTO teams(team_name,description,created_by) VALUES(?,?,?)",
            (name, desc, uid), commit=True
        )
        # Add creator as owner
        execute_query(
            "INSERT INTO team_members(team_id,user_id,role) VALUES(?,?,'owner')",
            (team_id, uid), commit=True
        )
        log_activity(uid, "team_created", f"Team: {name}")
        flash(f"Team '{name}' created!", "success")
        return redirect(url_for("team_detail", team_id=team_id))

    return render_template("create_team.html")


@app.route("/teams/<int:team_id>")
@login_required
def team_detail(team_id):
    uid = session["user_id"]
    team = execute_query("SELECT * FROM teams WHERE team_id=?", (team_id,), fetchone=True)
    if not team:
        flash("Team not found.", "danger")
        return redirect(url_for("teams"))

    member = execute_query(
        "SELECT role FROM team_members WHERE team_id=? AND user_id=?",
        (team_id, uid), fetchone=True
    )
    if not member and session.get("role") != "admin":
        flash("You are not a member of this team.", "danger")
        return redirect(url_for("teams"))

    members = execute_query(
        """SELECT u.user_id, u.username, u.email, tm.role, tm.joined_at
           FROM users u JOIN team_members tm ON u.user_id=tm.user_id
           WHERE tm.team_id=? ORDER BY tm.role, u.username""",
        (team_id,), fetchall=True
    ) or []

    submissions = execute_query(
        """SELECT cs.*, u.username,
           (SELECT COUNT(*) FROM bugs WHERE submission_id=cs.submission_id) as bug_count
           FROM code_submissions cs JOIN users u ON cs.user_id=u.user_id
           WHERE cs.team_id=? ORDER BY cs.submitted_at DESC""",
        (team_id,), fetchall=True
    ) or []

    all_users = execute_query(
        "SELECT user_id, username FROM users WHERE user_id NOT IN (SELECT user_id FROM team_members WHERE team_id=?)",
        (team_id,), fetchall=True
    ) or []

    return render_template("team_detail.html",
        team=team, members=members,
        submissions=submissions, all_users=all_users,
        my_role=member["role"] if member else "viewer"
    )


@app.route("/teams/<int:team_id>/invite", methods=["POST"])
@login_required
def invite_member(team_id):
    uid = request.form.get("user_id")
    member = execute_query(
        "SELECT role FROM team_members WHERE team_id=? AND user_id=?",
        (team_id, session["user_id"]), fetchone=True
    )
    if not member or member["role"] not in ("owner",):
        flash("Only team owners can invite members.", "danger")
        return redirect(url_for("team_detail", team_id=team_id))

    execute_query(
        "INSERT INTO team_members(team_id,user_id,role) VALUES(?,?,'member')",
        (team_id, uid), commit=True
    )
    flash("Member invited.", "success")
    return redirect(url_for("team_detail", team_id=team_id))


# ─────────────────────────── ADMIN ───────────────────────────

@app.route("/admin")
@login_required
@admin_required
def admin_dashboard():
    stats = {
        "users": execute_query("SELECT COUNT(*) as cnt FROM users", fetchone=True)["cnt"],
        "submissions": execute_query("SELECT COUNT(*) as cnt FROM code_submissions", fetchone=True)["cnt"],
        "bugs": execute_query("SELECT COUNT(*) as cnt FROM bugs", fetchone=True)["cnt"],
        "open_bugs": execute_query("SELECT COUNT(*) as cnt FROM bugs WHERE status='open'", fetchone=True)["cnt"],
        "teams": execute_query("SELECT COUNT(*) as cnt FROM teams", fetchone=True)["cnt"],
        "resolved": execute_query("SELECT COUNT(*) as cnt FROM bugs WHERE status='resolved'", fetchone=True)["cnt"],
    }
    recent_users = execute_query(
        "SELECT TOP 10 * FROM users ORDER BY created_at DESC", fetchall=True
    ) or []
    recent_subs = execute_query(
        """SELECT TOP 10 cs.*, u.username FROM code_submissions cs
           JOIN users u ON cs.user_id=u.user_id ORDER BY cs.submitted_at DESC""",
        fetchall=True
    ) or []
    activity = execute_query(
        """SELECT TOP 20 al.*, u.username FROM activity_log al
           LEFT JOIN users u ON al.user_id=u.user_id ORDER BY al.created_at DESC""",
        fetchall=True
    ) or []

    return render_template("admin.html",
        stats=stats, recent_users=recent_users,
        recent_subs=recent_subs, activity=activity
    )


@app.route("/admin/users")
@login_required
@admin_required
def admin_users():
    users = execute_query(
        """SELECT u.*,
           (SELECT COUNT(*) FROM code_submissions WHERE user_id=u.user_id) as sub_count
           FROM users u ORDER BY u.created_at DESC""",
        fetchall=True
    ) or []
    return render_template("admin_users.html", users=users)


@app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@login_required
@admin_required
def toggle_user_role(uid):
    user = execute_query("SELECT role FROM users WHERE user_id=?", (uid,), fetchone=True)
    if user:
        new_role = "admin" if user["role"] == "developer" else "developer"
        execute_query("UPDATE users SET role=? WHERE user_id=?", (new_role, uid), commit=True)
        flash(f"User role updated to {new_role}.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@login_required
@admin_required
def delete_user(uid):
    if uid == session["user_id"]:
        flash("You cannot delete your own account.", "danger")
        return redirect(url_for("admin_users"))
    execute_query("DELETE FROM users WHERE user_id=?", (uid,), commit=True)
    flash("User deleted.", "success")
    return redirect(url_for("admin_users"))


@app.route("/admin/submissions")
@login_required
@admin_required
def admin_submissions():
    submissions = execute_query(
        """SELECT cs.*, u.username,
           (SELECT COUNT(*) FROM bugs WHERE submission_id=cs.submission_id) as bug_count
           FROM code_submissions cs JOIN users u ON cs.user_id=u.user_id
           ORDER BY cs.submitted_at DESC""",
        fetchall=True
    ) or []
    return render_template("admin_submissions.html", submissions=submissions)


# ──────────────────────────── PROFILE ─────────────────────────

@app.route("/profile")
@login_required
def profile():
    uid = session["user_id"]
    user = execute_query("SELECT * FROM users WHERE user_id=?", (uid,), fetchone=True)
    stats = {
        "submissions": execute_query("SELECT COUNT(*) as cnt FROM code_submissions WHERE user_id=?", (uid,), fetchone=True)["cnt"],
        "bugs": execute_query(
            "SELECT COUNT(*) as cnt FROM bugs b JOIN code_submissions cs ON b.submission_id=cs.submission_id WHERE cs.user_id=?",
            (uid,), fetchone=True)["cnt"],
        "teams": execute_query("SELECT COUNT(*) as cnt FROM team_members WHERE user_id=?", (uid,), fetchone=True)["cnt"],
    }
    return render_template("profile.html", user=user, stats=stats)


@app.route("/profile/change_password", methods=["POST"])
@login_required
def change_password():
    uid = session["user_id"]
    current = request.form.get("current_password", "")
    new_pw = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    user = execute_query("SELECT password_hash FROM users WHERE user_id=?", (uid,), fetchone=True)
    if not user or user["password_hash"] != hash_password(current):
        flash("Current password is incorrect.", "danger")
        return redirect(url_for("profile"))
    if new_pw != confirm:
        flash("New passwords do not match.", "danger")
        return redirect(url_for("profile"))
    if len(new_pw) < 6:
        flash("Password must be at least 6 characters.", "danger")
        return redirect(url_for("profile"))

    execute_query("UPDATE users SET password_hash=? WHERE user_id=?",
                  (hash_password(new_pw), uid), commit=True)
    flash("Password changed successfully.", "success")
    return redirect(url_for("profile"))


# ─────────────────────────── API ─────────────────────────────

@app.route("/api/submission/<int:sub_id>/bugs")
@login_required
def api_bugs(sub_id):
    bugs = execute_query(
        "SELECT * FROM bugs WHERE submission_id=? ORDER BY severity",
        (sub_id,), fetchall=True
    ) or []
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    bugs.sort(key=lambda x: severity_order.get(x["severity"], 99))
    return jsonify(bugs)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
