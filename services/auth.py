"""
Zuma Auth Service.
Session-based auth with bcrypt password hashing, first-time setup, and password reset.
"""
import functools

import bcrypt
from datetime import datetime, timezone
from flask import session, redirect, request

from db import Session, User


def _hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def _check_password(password, hashed):
    return bcrypt.checkpw(password.encode(), hashed.encode())


def needs_setup():
    """Returns True if no users exist (first-time setup required)."""
    db = Session()
    try:
        return db.query(User).count() == 0
    finally:
        db.close()


def create_first_user(email, password, name=""):
    """Create the first admin user during setup. Only works if no users exist."""
    db = Session()
    try:
        if db.query(User).count() > 0:
            return False, "Setup already completed"
        if len(password) < 8:
            return False, "Password must be at least 8 characters"
        db.add(User(
            email=email,
            password_hash=_hash_password(password),
            name=name or email.split("@")[0],
            role="admin",
        ))
        db.commit()
        return True, ""
    finally:
        db.close()


def login(email, password):
    """Authenticate user. Returns (success, error_message)."""
    db = Session()
    try:
        user = db.query(User).filter_by(email=email, is_active=True).first()
        if not user:
            return False, "Invalid email or password"
        if not _check_password(password, user.password_hash):
            return False, "Invalid email or password"
        user.last_login = datetime.now(timezone.utc)
        db.commit()
        session["user_id"] = user.id
        session["user_email"] = user.email
        session["user_name"] = user.name
        session["user_role"] = user.role
        return True, ""
    finally:
        db.close()


def logout():
    session.clear()


def change_password(user_id, current_password, new_password):
    """Change password for a user. Returns (success, error_message)."""
    if len(new_password) < 8:
        return False, "New password must be at least 8 characters"
    db = Session()
    try:
        user = db.query(User).filter_by(id=user_id).first()
        if not user:
            return False, "User not found"
        if not _check_password(current_password, user.password_hash):
            return False, "Current password is incorrect"
        user.password_hash = _hash_password(new_password)
        db.commit()
        return True, ""
    finally:
        db.close()


def admin_reset_password(target_user_id, new_password):
    """Admin resets another user's password. Returns (success, error_message)."""
    if len(new_password) < 8:
        return False, "Password must be at least 8 characters"
    db = Session()
    try:
        user = db.query(User).filter_by(id=target_user_id).first()
        if not user:
            return False, "User not found"
        user.password_hash = _hash_password(new_password)
        db.commit()
        return True, ""
    finally:
        db.close()


def get_current_user():
    if "user_id" not in session:
        return None
    return {
        "id": session["user_id"],
        "email": session["user_email"],
        "name": session.get("user_name", ""),
        "role": session.get("user_role", "analyst"),
    }


def login_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(f"/login?next={request.path}")
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @functools.wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(f"/login?next={request.path}")
        if session.get("user_role") != "admin":
            return "Forbidden — admin access required", 403
        return f(*args, **kwargs)
    return wrapper
