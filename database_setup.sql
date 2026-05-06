-- ============================================================
--  Code Review & Bug Tracking System  --  Database Setup
--  Server: LAPTOP-OUADV042  (Windows Auth, no password)
-- ============================================================

USE master;
GO

IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = 'CodeReviewDB')
    CREATE DATABASE CodeReviewDB;
GO

USE CodeReviewDB;
GO

-- ─────────────────────────── USERS ───────────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='users' AND xtype='U')
CREATE TABLE users (
    user_id       INT IDENTITY(1,1) PRIMARY KEY,
    username      NVARCHAR(50)  NOT NULL UNIQUE,
    email         NVARCHAR(100) NOT NULL UNIQUE,
    password_hash NVARCHAR(255) NOT NULL,
    role          NVARCHAR(20)  NOT NULL DEFAULT 'developer',  -- developer | admin
    created_at    DATETIME      DEFAULT GETDATE(),
    last_login    DATETIME      NULL
);
GO

-- ─────────────────────────── TEAMS ───────────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='teams' AND xtype='U')
CREATE TABLE teams (
    team_id     INT IDENTITY(1,1) PRIMARY KEY,
    team_name   NVARCHAR(100) NOT NULL UNIQUE,
    description NVARCHAR(500) NULL,
    created_by  INT NOT NULL REFERENCES users(user_id),
    created_at  DATETIME DEFAULT GETDATE()
);
GO

IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='team_members' AND xtype='U')
CREATE TABLE team_members (
    id        INT IDENTITY(1,1) PRIMARY KEY,
    team_id   INT NOT NULL REFERENCES teams(team_id) ON DELETE CASCADE,
    user_id   INT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    role      NVARCHAR(20) DEFAULT 'member',   -- owner | member
    joined_at DATETIME DEFAULT GETDATE(),
    UNIQUE(team_id, user_id)
);
GO

-- ─────────────────────── CODE SUBMISSIONS ────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='code_submissions' AND xtype='U')
CREATE TABLE code_submissions (
    submission_id INT IDENTITY(1,1) PRIMARY KEY,
    user_id       INT NOT NULL REFERENCES users(user_id),
    team_id       INT NULL REFERENCES teams(team_id),
    title         NVARCHAR(200) NOT NULL,
    language      NVARCHAR(50)  NOT NULL,   -- python | cpp | java | javascript
    code_content  NVARCHAR(MAX) NOT NULL,
    file_name     NVARCHAR(255) NULL,
    status        NVARCHAR(30)  DEFAULT 'pending',  -- pending | analyzed | reviewed
    submitted_at  DATETIME      DEFAULT GETDATE()
);
GO

-- ─────────────────────────── BUGS ────────────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='bugs' AND xtype='U')
CREATE TABLE bugs (
    bug_id        INT IDENTITY(1,1) PRIMARY KEY,
    submission_id INT NOT NULL REFERENCES code_submissions(submission_id) ON DELETE CASCADE,
    bug_type      NVARCHAR(100) NOT NULL,
    severity      NVARCHAR(20)  NOT NULL DEFAULT 'medium',  -- low | medium | high | critical
    line_number   INT NULL,
    description   NVARCHAR(1000) NOT NULL,
    suggestion    NVARCHAR(1000) NULL,
    status        NVARCHAR(20)  DEFAULT 'open',   -- open | in_progress | resolved
    assigned_to   INT NULL REFERENCES users(user_id),
    detected_at   DATETIME DEFAULT GETDATE()
);
GO

-- ──────────────────── COMPLEXITY ANALYSIS ────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='complexity_analysis' AND xtype='U')
CREATE TABLE complexity_analysis (
    analysis_id      INT IDENTITY(1,1) PRIMARY KEY,
    submission_id    INT NOT NULL REFERENCES code_submissions(submission_id) ON DELETE CASCADE,
    time_complexity  NVARCHAR(50)  NOT NULL,
    space_complexity NVARCHAR(50)  NOT NULL,
    explanation      NVARCHAR(2000) NULL,
    loop_depth       INT DEFAULT 0,
    nested_count     INT DEFAULT 0,
    analyzed_at      DATETIME DEFAULT GETDATE()
);
GO

-- ──────────────────── CODE SUGGESTIONS ───────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='code_suggestions' AND xtype='U')
CREATE TABLE code_suggestions (
    suggestion_id   INT IDENTITY(1,1) PRIMARY KEY,
    submission_id   INT NOT NULL REFERENCES code_submissions(submission_id) ON DELETE CASCADE,
    category        NVARCHAR(100) NOT NULL,  -- optimization | best_practice | security | style
    title           NVARCHAR(200) NOT NULL,
    description     NVARCHAR(1000) NOT NULL,
    priority        NVARCHAR(20) DEFAULT 'medium',
    created_at      DATETIME DEFAULT GETDATE()
);
GO

-- ─────────────────── BUG COMMENTS (team collab) ──────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='bug_comments' AND xtype='U')
CREATE TABLE bug_comments (
    comment_id  INT IDENTITY(1,1) PRIMARY KEY,
    bug_id      INT NOT NULL REFERENCES bugs(bug_id) ON DELETE CASCADE,
    user_id     INT NOT NULL REFERENCES users(user_id),
    comment     NVARCHAR(2000) NOT NULL,
    created_at  DATETIME DEFAULT GETDATE()
);
GO

-- ──────────────────── MENTOR ANALYSIS ────────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='mentor_insights' AND xtype='U')
CREATE TABLE mentor_insights (
    insight_id      INT IDENTITY(1,1) PRIMARY KEY,
    user_id         INT NOT NULL REFERENCES users(user_id),
    bug_type        NVARCHAR(100) NOT NULL,
    occurrence_count INT DEFAULT 1,
    last_seen       DATETIME DEFAULT GETDATE(),
    mentor_tip      NVARCHAR(1000) NULL
);
GO

-- ──────────────────────── ACTIVITY LOG ───────────────────────
IF NOT EXISTS (SELECT * FROM sysobjects WHERE name='activity_log' AND xtype='U')
CREATE TABLE activity_log (
    log_id      INT IDENTITY(1,1) PRIMARY KEY,
    user_id     INT NULL REFERENCES users(user_id),
    action      NVARCHAR(200) NOT NULL,
    details     NVARCHAR(500) NULL,
    ip_address  NVARCHAR(50) NULL,
    created_at  DATETIME DEFAULT GETDATE()
);
GO

PRINT 'CodeReviewDB schema created successfully.';
GO
