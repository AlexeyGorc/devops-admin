from functools import wraps

from flask import (
    abort,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)

from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)

from sqlalchemy import or_
from sqlalchemy.exc import IntegrityError

from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)

from . import admin_bp, db, login_manager

from .forms import (
    LoginForm,
    LogoutForm,
    CreateUserForm,
    EditUserForm,
    DeleteForm,
)

from .models import (
    User,
    Role,
    Project,
    Release,
    Artifact,
    BuildAgent,
    Build,
    Backup,
    AuditLog,
)

from .services import log_action

from .forms import (
    LoginForm,
    LogoutForm,
    CreateUserForm,
    EditUserForm,
    DeleteForm,
    RoleForm,
)


# Authentication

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

            log_action(
                action="login",
                entity_type="user",
                entity_id=user.id,
                description=f"Пользователь {user.login} вошёл в систему",
            )

            db.session.commit()

            flash("Добро пожаловать!", "success")

            return redirect(url_for("admin.dashboard"))

        flash("Неверный логин или пароль", "error")

    return render_template("login.html", form=form)


@admin_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    form = LogoutForm()

    if form.validate_on_submit():
        log_action(
            action="logout",
            entity_type="user",
            entity_id=current_user.id,
            description=f"Пользователь {current_user.login} вышел из системы",
        )

        db.session.commit()

        logout_user()

        flash("Вы вышли из системы", "info")

        return redirect(url_for("admin.login"))

    return redirect(url_for("admin.dashboard"))


# Authorization

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if (
            not current_user.is_authenticated
            or current_user.role_id != 1
        ):
            abort(403)

        return fn(*args, **kwargs)

    return wrapper


# Dashboard

@admin_bp.route("/")
@login_required
@admin_required
def dashboard():
    stats = {
        "users": User.query.count(),
        "active_users": User.query.filter_by(
            is_active=True
        ).count(),
        "projects": Project.query.count(),
        "releases": Release.query.count(),
        "artifacts": Artifact.query.count(),
        "build_agents": BuildAgent.query.count(),
        "online_agents": BuildAgent.query.filter_by(
            status="online"
        ).count(),
        "builds": Build.query.count(),
        "backups": Backup.query.count(),
    }

    recent_releases = (
        Release.query
        .order_by(Release.created_at.desc())
        .limit(5)
        .all()
    )

    recent_builds = (
        Build.query
        .order_by(Build.created_at.desc())
        .limit(5)
        .all()
    )

    recent_logs = (
        AuditLog.query
        .order_by(AuditLog.created_at.desc())
        .limit(10)
        .all()
    )

    return render_template(
        "admin/dashboard.html",
        stats=stats,
        recent_releases=recent_releases,
        recent_builds=recent_builds,
        recent_logs=recent_logs,
    )


# Users helpers

def get_role_choices():
    roles = Role.query.order_by(Role.name.asc()).all()

    return [(role.id, role.name) for role in roles]


def validate_user_unique(form, user_id=None):
    valid = True

    login = form.login.data.strip()
    email = (form.email.data or "").strip()

    login_query = User.query.filter_by(login=login)

    if user_id is not None:
        login_query = login_query.filter(User.id != user_id)

    if login_query.first():
        form.login.errors.append(
            "Пользователь с таким логином уже существует"
        )

        valid = False

    if email:
        email_query = User.query.filter_by(email=email)

        if user_id is not None:
            email_query = email_query.filter(User.id != user_id)

        if email_query.first():
            form.email.errors.append(
                "Пользователь с таким email уже существует"
            )

            valid = False

    return valid


# Users CRUD: Read

@admin_bp.route("/users")
@login_required
@admin_required
def users_list():
    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    role_id = request.args.get("role_id", type=int)

    query = User.query

    if search:
        like = f"%{search}%"

        query = query.filter(
            or_(
                User.login.ilike(like),
                User.full_name.ilike(like),
                User.email.ilike(like),
            )
        )

    if status in ("active", "inactive"):
        query = query.filter(
            User.is_active == (status == "active")
        )

    if role_id is not None:
        query = query.filter_by(role_id=role_id)

    pagination = (
        query
        .order_by(User.id.asc())
        .paginate(
            page=page,
            per_page=20,
            error_out=False,
        )
    )

    roles = Role.query.order_by(Role.name.asc()).all()

    return render_template(
        "admin/users_list.html",
        users=pagination.items,
        pagination=pagination,
        roles=roles,
        search=search,
        status=status,
        role_id=role_id,
        delete_form=DeleteForm(),
    )


# Users CRUD: Create

@admin_bp.route("/users/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_user():
    form = CreateUserForm()
    form.role_id.choices = get_role_choices()

    if form.validate_on_submit() and validate_user_unique(form):
        user = User(
            login=form.login.data.strip(),
            full_name=(form.full_name.data or "").strip() or None,
            email=(form.email.data or "").strip() or None,
            role_id=form.role_id.data,
            is_active=form.is_active.data,
            password_hash=generate_password_hash(
                form.password.data
            ),
        )

        try:
            db.session.add(user)
            db.session.flush()

            log_action(
                action="create",
                entity_type="user",
                entity_id=user.id,
                description=f"Создан пользователь {user.login}",
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash(
                "Не удалось создать пользователя",
                "error",
            )

        else:
            flash("Пользователь создан", "success")

            return redirect(url_for("admin.users_list"))

    return render_template(
        "admin/edit_user.html",
        form=form,
        user=None,
        title="Создание пользователя",
    )


# Users CRUD: Update

@admin_bp.route(
    "/users/<int:user_id>/edit",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def edit_user(user_id):
    user = db.get_or_404(User, user_id)

    form = EditUserForm(obj=user)
    form.role_id.choices = get_role_choices()

    if form.validate_on_submit():
        valid = validate_user_unique(form, user.id)

        if user.id == current_user.id:
            if not form.is_active.data:
                form.is_active.errors.append(
                    "Нельзя деактивировать собственную учётную запись"
                )

                valid = False

            if form.role_id.data != user.role_id:
                form.role_id.errors.append(
                    "Нельзя изменить собственную роль"
                )

                valid = False

        if valid:
            user.login = form.login.data.strip()
            user.full_name = (
                (form.full_name.data or "").strip() or None
            )
            user.email = (
                (form.email.data or "").strip() or None
            )
            user.role_id = form.role_id.data
            user.is_active = form.is_active.data

            if form.password.data:
                user.password_hash = generate_password_hash(
                    form.password.data
                )

            try:
                log_action(
                    action="update",
                    entity_type="user",
                    entity_id=user.id,
                    description=f"Изменён пользователь {user.login}",
                )

                db.session.commit()

            except IntegrityError:
                db.session.rollback()

                flash(
                    "Не удалось сохранить пользователя",
                    "error",
                )

            else:
                flash("Пользователь обновлён", "success")

                return redirect(url_for("admin.users_list"))

    return render_template(
        "admin/edit_user.html",
        form=form,
        user=user,
        title="Редактирование пользователя",
    )


# Users CRUD: Delete

@admin_bp.route(
    "/users/<int:user_id>/delete",
    methods=["POST"],
)
@login_required
@admin_required
def delete_user(user_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    user = db.get_or_404(User, user_id)

    if user.id == current_user.id:
        flash(
            "Нельзя удалить собственную учётную запись",
            "error",
        )

        return redirect(url_for("admin.users_list"))

    try:
        log_action(
            action="delete",
            entity_type="user",
            entity_id=user.id,
            description=f"Удалён пользователь {user.login}",
        )

        db.session.delete(user)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        flash(
            "Не удалось удалить пользователя",
            "error",
        )

    else:
        flash("Пользователь удалён", "success")

    return redirect(url_for("admin.users_list"))

# Roles helpers

def validate_role_unique(form, role_id=None):
    name = form.name.data.strip()

    query = Role.query.filter_by(name=name)

    if role_id is not None:
        query = query.filter(Role.id != role_id)

    if query.first():
        form.name.errors.append(
            "Роль с таким названием уже существует"
        )

        return False

    return True


# Roles CRUD: Read

@admin_bp.route("/roles")
@login_required
@admin_required
def roles_list():
    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("q", "").strip()

    query = Role.query

    if search:
        query = query.filter(
            Role.name.ilike(f"%{search}%")
        )

    pagination = (
        query
        .order_by(Role.id.asc())
        .paginate(
            page=page,
            per_page=20,
            error_out=False,
        )
    )

    return render_template(
        "admin/roles_list.html",
        roles=pagination.items,
        pagination=pagination,
        search=search,
        delete_form=DeleteForm(),
    )


# Roles CRUD: Create

@admin_bp.route("/roles/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_role():
    form = RoleForm()

    if form.validate_on_submit() and validate_role_unique(form):
        role = Role(
            name=form.name.data.strip(),
            description=(
                (form.description.data or "").strip() or None
            ),
        )

        try:
            db.session.add(role)
            db.session.flush()

            log_action(
                action="create",
                entity_type="role",
                entity_id=role.id,
                description=f"Создана роль {role.name}",
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash("Не удалось создать роль", "error")

        else:
            flash("Роль создана", "success")

            return redirect(url_for("admin.roles_list"))

    return render_template(
        "admin/edit_role.html",
        form=form,
        role=None,
        title="Создание роли",
    )


# Roles CRUD: Update

@admin_bp.route(
    "/roles/<int:role_id>/edit",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def edit_role(role_id):
    role = db.get_or_404(Role, role_id)

    if role.id == 1:
        flash(
            "Системную роль администратора нельзя изменить",
            "error",
        )

        return redirect(url_for("admin.roles_list"))

    form = RoleForm(obj=role)

    if (
        form.validate_on_submit()
        and validate_role_unique(form, role.id)
    ):
        role.name = form.name.data.strip()
        role.description = (
            (form.description.data or "").strip() or None
        )

        try:
            log_action(
                action="update",
                entity_type="role",
                entity_id=role.id,
                description=f"Изменена роль {role.name}",
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash("Не удалось сохранить роль", "error")

        else:
            flash("Роль обновлена", "success")

            return redirect(url_for("admin.roles_list"))

    return render_template(
        "admin/edit_role.html",
        form=form,
        role=role,
        title="Редактирование роли",
    )


# Roles CRUD: Delete

@admin_bp.route(
    "/roles/<int:role_id>/delete",
    methods=["POST"],
)
@login_required
@admin_required
def delete_role(role_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    role = db.get_or_404(Role, role_id)

    if role.id == 1:
        flash(
            "Системную роль администратора нельзя удалить",
            "error",
        )

        return redirect(url_for("admin.roles_list"))

    if role.users:
        flash(
            "Нельзя удалить роль, назначенную пользователям",
            "error",
        )

        return redirect(url_for("admin.roles_list"))

    try:
        log_action(
            action="delete",
            entity_type="role",
            entity_id=role.id,
            description=f"Удалена роль {role.name}",
        )

        db.session.delete(role)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        flash("Не удалось удалить роль", "error")

    else:
        flash("Роль удалена", "success")

    return redirect(url_for("admin.roles_list"))