# Code Review & Bug Tracking System
### Full-Stack: HTML/CSS/JS + Python Flask + MS SQL Server

---

## 📁 Project Structure

```
coderev/
├── app.py               ← Flask application (all routes)
├── db.py                ← MS SQL Server connection helper
├── analyzer.py          ← Bug detection, complexity & suggestion engine
├── requirements.txt     ← Python dependencies
├── database_setup.sql   ← Run this FIRST in SQL Server
├── templates/
│   ├── base.html        ← Layout + sidebar navigation
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   ├── submit.html      ← Code submission form
│   ├── submission.html  ← Analysis results (bugs/complexity/suggestions)
│   ├── history.html
│   ├── mentor.html      ← Personal mentor insights
│   ├── teams.html
│   ├── create_team.html
│   ├── team_detail.html
│   ├── profile.html
│   ├── admin.html       ← Admin dashboard
│   ├── admin_users.html
│   └── admin_submissions.html
└── static/
    ├── css/
    ├── js/
    └── uploads/
```

---

## ⚙️ Step-by-Step Setup

### 1. Prerequisites (on your Windows machine)

- Python 3.9+ installed
- MS SQL Server running on `LAPTOP-OUADV042`
- **ODBC Driver 17 for SQL Server** installed
  - Download: https://aka.ms/downloadmsodbcsql
- pip installed

### 2. Create the Database

Open **SQL Server Management Studio (SSMS)** or **sqlcmd**, then run:

```sql
-- Connect to LAPTOP-OUADV042 with Windows Authentication
-- Open and execute: database_setup.sql
```

Or via command line:
```cmd
sqlcmd -S LAPTOP-OUADV042 -E -i database_setup.sql
```

### 3. Install Python Dependencies

Open a terminal/command prompt in the project folder:

```cmd
pip install -r requirements.txt
```

### 4. Run the Application

```cmd
python app.py
```

You should see:
```
 * Running on http://0.0.0.0:5000
 * Debug mode: on
```

### 5. Open in Browser

```
http://localhost:5000
```

---

## 🔐 First Login (Admin Setup)

1. Go to `http://localhost:5000/register`
2. Register the **first account** — it automatically receives **Admin** role
3. All subsequent registrations get the **Developer** role
4. Admin can promote/demote users from the Admin → Users panel

---

## 🗺️ Feature Map & URLs

| Feature | URL |
|---|---|
| Login | `/login` |
| Register | `/register` |
| Dashboard | `/dashboard` |
| Submit Code | `/submit` |
| View Analysis | `/submission/<id>` |
| History | `/history` |
| Personal Mentor | `/mentor` |
| Teams List | `/teams` |
| Create Team | `/teams/create` |
| Team Detail | `/teams/<id>` |
| Profile | `/profile` |
| Admin Dashboard | `/admin` |
| Admin Users | `/admin/users` |
| Admin Submissions | `/admin/submissions` |

---

## 🧬 Supported Languages

| Language | Extension | Bug Rules |
|---|---|---|
| Python | `.py` | 10 rules |
| C++ | `.cpp` | 6 rules |
| Java | `.java` | 5 rules |
| JavaScript | `.js` | 6 rules |

---

## 🔍 What Gets Analysed

### Bug Detection (Rule-Based)
Each language has specific patterns checked:
- **Python**: bare except, eval/exec, wildcard imports, unclosed files, debug prints, etc.
- **C++**: memory leaks (delete vs delete[]), gets(), strcpy(), using namespace std
- **Java**: empty catch blocks, == for string comparison, System.out.print
- **JavaScript**: var usage, loose equality ==, eval(), innerHTML XSS, document.write

### Time Complexity
- Counts loop nesting depth
- Detects recursion
- Reports O(1), O(n), O(n²), O(n³), O(2^n), etc.

### Space Complexity
- Detects array/list allocations
- Reports O(1) or O(n)

### Code Suggestions (7 general rules)
- Missing docstrings/comments
- Mixed naming conventions
- List comprehension opportunities
- Hardcoded credentials
- Deep nesting (guard clauses)
- Missing input validation
- Old-style string formatting (Python)

### Personal Mentor
- Tracks which bug types a user keeps making
- Shows occurrence counts per bug type
- Provides targeted tips after repeated mistakes

---

## 🗄️ Database Schema (9 Tables)

```
users              → Authentication + roles
teams              → Team management
team_members       → Team membership (many-to-many)
code_submissions   → Submitted code (stores full content)
bugs               → Detected bugs per submission
complexity_analysis→ Time/space complexity results
code_suggestions   → Improvement suggestions
bug_comments       → Team discussion on bugs
mentor_insights    → Per-user bug frequency tracking
activity_log       → Full audit trail
```

---

## 🔧 Configuration

To change the SQL Server connection, edit `db.py`:

```python
_CONNECTION_STRING = (
    "DRIVER={ODBC Driver 17 for SQL Server};"
    "SERVER=LAPTOP-OUADV042;"        # ← Your server name
    "DATABASE=CodeReviewDB;"          # ← Database name
    "Trusted_Connection=yes;"         # ← Windows Auth (no password)
)
```

---

## 🚨 Troubleshooting

| Problem | Solution |
|---|---|
| `pyodbc` import error | Run: `pip install pyodbc` |
| `Data source name not found` | Install ODBC Driver 17 from Microsoft |
| `Login failed` | Check Windows Auth is enabled on SQL Server |
| `Database not found` | Run `database_setup.sql` first |
| Port 5000 in use | Change `port=5000` in `app.py` to `5001` |
| Templates not found | Make sure you run `python app.py` from the `coderev/` folder |

---

## 👥 Team Collaboration Flow

1. A user creates a team (becomes owner)
2. Owner invites other registered users
3. Members submit code linked to the team
4. All team members can view team submissions
5. Bugs can be assigned to specific team members
6. Discussion via bug comments is visible to all members

---

## 🛡️ Security Features

- Passwords hashed with SHA-256
- Session-based authentication
- Role-based access control (developer / admin)
- Submission access control (owner, team member, or admin only)
- Full activity logging with IP addresses
- Admin-only routes protected by decorator

---

*Built with Flask + MS SQL Server + Vanilla HTML/CSS/JS*
*No ORMs, no ODBC DSN — direct pyodbc connection*
