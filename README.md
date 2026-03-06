# VoteSecure — Secure Online Voting App

A full-featured Flask voting platform with authentication, one-vote enforcement,
live results, an admin panel, and an audit trail.

## Quick Start

```bash
pip install -r requirements.txt
python app.py
# → http://localhost:5000
```

## Default Admin Login
- **Username:** `admin`
- **Password:** `admin123`  ← change in production!

## Features
- 🔐 User registration & login (bcrypt-hashed passwords)
- 🗳 One vote per user per poll (database-level unique constraint)
- 📊 Live results via Server-Sent Events (no polling needed)
- ⏰ Vote timing: optional open/close timestamps per poll
- 👁 Result visibility control — admin toggles when results go public
- 🛡 Admin panel: create polls, toggle settings, monitor users & audit log
- 📋 Full audit log of every action

## Project Structure
```
voting_app/
├── app.py               # All routes, models, logic
├── requirements.txt
├── templates/
│   ├── base.html        # Nav, flash messages, layout
│   ├── index.html       # Homepage / poll listing
│   ├── poll.html        # Poll detail + voting + live results
│   ├── auth.html        # Login & register
│   ├── admin.html       # Admin dashboard
│   ├── create_poll.html # Poll creation form
│   └── error.html       # 403 / 404 pages
```

## Environment Variables
```
SECRET_KEY=your-secret-key
DATABASE_URL=sqlite:///votes.db   # or postgresql://...
PORT=5000
```
