from flask import flash, redirect, render_template, url_for
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)
from werkzeug.security import check_password_hash

from . import admin_bp, db, login_manager
from .forms import LoginForm, LogoutForm
from .models import User


@login_manager.user_loader
def load_user(user_id):
    try:
        user = db.session.get(User, int(user_id))
    except (ValueError, TypeError):
        return None

    if user is None or not user.is_active:
        return None

    return user


def verify_password(stored: str, provided: str) -> bool:
    if not stored:
        return False

    return check_password_hash(stored, provided)


@admin_bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("admin.dashboard"))

    form = LoginForm()

    if form.validate_on_submit():
        user = User.query.filter_by(
            login=form.login.data
        ).first()

        if (
            user
            and user.is_active
            and verify_password(
                user.password_hash,
                form.password.data,
            )
        ):
            login_user(user)

            flash("Добро пожаловать!", "success")

            return redirect(url_for("admin.dashboard"))

        flash("Неверный логин или пароль", "error")

    return render_template("login.html", form=form)


@admin_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    form = LogoutForm()

    if form.validate_on_submit():
        logout_user()

        flash("Вы вышли из системы", "info")

        return redirect(url_for("admin.login"))

    return redirect(url_for("admin.dashboard"))