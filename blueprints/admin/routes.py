import shutil
from pathlib import Path

from uuid import uuid4

from .forms import BuildAgentForm

from functools import wraps

from flask import (
    abort,
    flash,
    redirect,
    render_template,
    request,
    url_for,
    current_app,
    send_file,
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
    utc_now,
    ArtifactPermission
)

from .services import log_action

from .forms import (
    LoginForm,
    LogoutForm,
    CreateUserForm,
    EditUserForm,
    DeleteForm,
    RoleForm,
    ProjectForm,
    ReleaseForm,
    ArtifactUploadForm,
    ArtifactEditForm,
    ArtifactPermissionForm,
)

from .storage import (
    save_artifact,
    get_artifact_path,
    delete_artifact_file,
)

from .permissions import (
    ADMIN_ROLE_ID,
    is_admin,
    has_artifact_permission,
    artifact_required,
    accessible_artifacts_query,
)

from .forms import BackupForm
from .backup import create_backup, get_backup_path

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


def get_home_url():
    if is_admin(current_user):
        return url_for("admin.dashboard")

    return url_for("admin.artifacts_list")


@admin_bp.route("/login", methods=["GET", "POST"])

def login():
    if current_user.is_authenticated:
        return redirect(get_home_url())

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

            return redirect(get_home_url())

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

    return redirect(get_home_url())


# Authorization

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not is_admin(current_user):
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

    artifacts_dir = Path(current_app.config["ARTIFACTS_DIR"])

    files = [
        path for path in artifacts_dir.iterdir()
        if path.is_file()
    ]

    disk = shutil.disk_usage(artifacts_dir)

    storage_stats = {
        "files_count": len(files),
        "artifacts_size": sum(path.stat().st_size for path in files),
        "disk_total": disk.total,
        "disk_used": disk.used,
        "disk_free": disk.free,
        "disk_percent": round(disk.used / disk.total * 100, 1)
    }

    return render_template(
        "admin/dashboard.html",
        stats=stats,
        recent_releases=recent_releases,
        recent_builds=recent_builds,
        recent_logs=recent_logs,
        storage_stats=storage_stats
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

# Projects helpers

def validate_project_unique(form, project_id=None):
    query = Project.query.filter_by(
        name=form.name.data.strip()
    )

    if project_id is not None:
        query = query.filter(Project.id != project_id)

    if query.first():
        form.name.errors.append(
            "Проект с таким названием уже существует"
        )

        return False

    return True


def get_project_choices():
    projects = Project.query.order_by(Project.name.asc()).all()

    return [(project.id, project.name) for project in projects]


# Projects CRUD: Read

@admin_bp.route("/projects")
@login_required
@admin_required
def projects_list():
    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "")

    query = Project.query

    if search:
        like = f"%{search}%"

        query = query.filter(
            or_(
                Project.name.ilike(like),
                Project.description.ilike(like),
            )
        )

    if status in ("active", "inactive"):
        query = query.filter(
            Project.is_active == (status == "active")
        )

    pagination = (
        query
        .order_by(Project.id.desc())
        .paginate(
            page=page,
            per_page=20,
            error_out=False,
        )
    )

    return render_template(
        "admin/projects_list.html",
        projects=pagination.items,
        pagination=pagination,
        search=search,
        status=status,
        delete_form=DeleteForm(),
    )


# Projects CRUD: Create

@admin_bp.route("/projects/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_project():
    form = ProjectForm()

    if form.validate_on_submit() and validate_project_unique(form):
        project = Project(
            name=form.name.data.strip(),
            description=(
                (form.description.data or "").strip() or None
            ),
            repository_url=(
                (form.repository_url.data or "").strip() or None
            ),
            is_active=form.is_active.data,
        )

        try:
            db.session.add(project)
            db.session.flush()

            log_action(
                action="create",
                entity_type="project",
                entity_id=project.id,
                description=f"Создан проект {project.name}",
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash("Не удалось создать проект", "error")

        else:
            flash("Проект создан", "success")

            return redirect(url_for("admin.projects_list"))

    return render_template(
        "admin/edit_project.html",
        form=form,
        project=None,
        title="Создание проекта",
    )


# Projects CRUD: Update

@admin_bp.route(
    "/projects/<int:project_id>/edit",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def edit_project(project_id):
    project = db.get_or_404(Project, project_id)

    form = ProjectForm(obj=project)

    if (
        form.validate_on_submit()
        and validate_project_unique(form, project.id)
    ):
        project.name = form.name.data.strip()
        project.description = (
            (form.description.data or "").strip() or None
        )
        project.repository_url = (
            (form.repository_url.data or "").strip() or None
        )
        project.is_active = form.is_active.data

        try:
            log_action(
                action="update",
                entity_type="project",
                entity_id=project.id,
                description=f"Изменён проект {project.name}",
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash("Не удалось сохранить проект", "error")

        else:
            flash("Проект обновлён", "success")

            return redirect(url_for("admin.projects_list"))

    return render_template(
        "admin/edit_project.html",
        form=form,
        project=project,
        title="Редактирование проекта",
    )


# Projects CRUD: Delete

@admin_bp.route(
    "/projects/<int:project_id>/delete",
    methods=["POST"],
)
@login_required
@admin_required
def delete_project(project_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    project = db.get_or_404(Project, project_id)

    if Release.query.filter_by(project_id=project.id).first():
        flash(
            "Нельзя удалить проект, содержащий релизы",
            "error",
        )

        return redirect(url_for("admin.projects_list"))

    try:
        log_action(
            action="delete",
            entity_type="project",
            entity_id=project.id,
            description=f"Удалён проект {project.name}",
        )

        db.session.delete(project)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        flash("Не удалось удалить проект", "error")

    else:
        flash("Проект удалён", "success")

    return redirect(url_for("admin.projects_list"))

# Releases helpers

def validate_release_unique(form, release_id=None):
    query = Release.query.filter_by(
        project_id=form.project_id.data,
        version=form.version.data.strip(),
    )

    if release_id is not None:
        query = query.filter(Release.id != release_id)

    if query.first():
        form.version.errors.append(
            "Релиз с такой версией уже существует в проекте"
        )

        return False

    return True


def update_release_status(release, status):
    release.status = status

    if status == "published" and release.published_at is None:
        release.published_at = utc_now()


# Releases CRUD: Read

@admin_bp.route("/releases")
@login_required
@admin_required
def releases_list():
    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    project_id = request.args.get("project_id", type=int)

    query = Release.query.join(Project)

    if search:
        like = f"%{search}%"

        query = query.filter(
            or_(
                Release.version.ilike(like),
                Release.description.ilike(like),
                Project.name.ilike(like),
            )
        )

    if status in ("draft", "published", "archived"):
        query = query.filter(Release.status == status)

    if project_id is not None:
        query = query.filter(Release.project_id == project_id)

    pagination = (
        query
        .order_by(Release.id.desc())
        .paginate(
            page=page,
            per_page=20,
            error_out=False,
        )
    )

    projects = Project.query.order_by(Project.name.asc()).all()

    return render_template(
        "admin/releases_list.html",
        releases=pagination.items,
        pagination=pagination,
        projects=projects,
        search=search,
        status=status,
        project_id=project_id,
        delete_form=DeleteForm(),
    )


# Releases CRUD: Create

@admin_bp.route("/releases/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_release():
    form = ReleaseForm()
    form.project_id.choices = get_project_choices()

    if request.method == "GET":
        project_id = request.args.get("project_id", type=int)

        if project_id in dict(form.project_id.choices):
            form.project_id.data = project_id

    if form.validate_on_submit() and validate_release_unique(form):
        release = Release(
            project_id=form.project_id.data,
            version=form.version.data.strip(),
            description=(
                (form.description.data or "").strip() or None
            ),
        )

        update_release_status(release, form.status.data)

        try:
            db.session.add(release)
            db.session.flush()

            log_action(
                action="create",
                entity_type="release",
                entity_id=release.id,
                description=f"Создан релиз {release.version}",
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash("Не удалось создать релиз", "error")

        else:
            flash("Релиз создан", "success")

            return redirect(url_for("admin.releases_list"))

    return render_template(
        "admin/edit_release.html",
        form=form,
        release=None,
        title="Создание релиза",
    )


# Releases CRUD: Update

@admin_bp.route(
    "/releases/<int:release_id>/edit",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def edit_release(release_id):
    release = db.get_or_404(Release, release_id)

    form = ReleaseForm(obj=release)
    form.project_id.choices = get_project_choices()

    if form.validate_on_submit():
        valid = validate_release_unique(form, release.id)

        if form.project_id.data != release.project_id:
            if release.artifacts or release.builds:
                form.project_id.errors.append(
                    "Нельзя перенести релиз с артефактами или сборками"
                )

                valid = False

        if valid:
            release.project_id = form.project_id.data
            release.version = form.version.data.strip()
            release.description = (
                (form.description.data or "").strip() or None
            )

            update_release_status(release, form.status.data)

            try:
                log_action(
                    action="update",
                    entity_type="release",
                    entity_id=release.id,
                    description=f"Изменён релиз {release.version}",
                )

                db.session.commit()

            except IntegrityError:
                db.session.rollback()

                flash("Не удалось сохранить релиз", "error")

            else:
                flash("Релиз обновлён", "success")

                return redirect(url_for("admin.releases_list"))

    return render_template(
        "admin/edit_release.html",
        form=form,
        release=release,
        title="Редактирование релиза",
    )


# Releases CRUD: Delete

@admin_bp.route(
    "/releases/<int:release_id>/delete",
    methods=["POST"],
)
@login_required
@admin_required
def delete_release(release_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    release = db.get_or_404(Release, release_id)

    if release.artifacts or release.builds:
        flash(
            "Нельзя удалить релиз, содержащий артефакты или сборки",
            "error",
        )

        return redirect(url_for("admin.releases_list"))

    try:
        log_action(
            action="delete",
            entity_type="release",
            entity_id=release.id,
            description=f"Удалён релиз {release.version}",
        )

        db.session.delete(release)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        flash("Не удалось удалить релиз", "error")

    else:
        flash("Релиз удалён", "success")

    return redirect(url_for("admin.releases_list"))

# Artifacts helpers

def get_release_choices():
    releases = (
        Release.query
        .join(Project)
        .order_by(
            Project.name.asc(),
            Release.id.desc(),
        )
        .all()
    )

    return [
        (
            release.id,
            f"{release.project.name} / {release.version}",
        )
        for release in releases
    ]

# Artifacts CRUD: Read

@admin_bp.route("/artifacts")
@login_required
def artifacts_list():
    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("q", "").strip()
    release_id = request.args.get("release_id", type=int)

    base_query = accessible_artifacts_query(current_user)

    query = (
        base_query
        .join(Release, Artifact.release_id == Release.id)
        .join(Project, Release.project_id == Project.id)
    )

    if search:
        like = f"%{search}%"

        query = query.filter(
            or_(
                Artifact.name.ilike(like),
                Artifact.checksum.ilike(like),
                Release.version.ilike(like),
                Project.name.ilike(like),
            )
        )

    if release_id is not None:
        query = query.filter(
            Artifact.release_id == release_id
        )

    pagination = (
        query
        .order_by(Artifact.id.desc())
        .paginate(
            page=page,
            per_page=20,
            error_out=False,
        )
    )

    if is_admin(current_user):
        release_choices = get_release_choices()

    else:
        releases = (
            base_query
            .join(Release, Artifact.release_id == Release.id)
            .join(Project, Release.project_id == Project.id)
            .with_entities(
                Release.id,
                Release.version,
                Project.name,
            )
            .distinct()
            .order_by(Project.name.asc(), Release.id.desc())
            .all()
        )

        release_choices = [
            (release.id, f"{release.name} / {release.version}")
            for release in releases
        ]

    return render_template(
        "admin/artifacts_list.html",
        artifacts=pagination.items,
        pagination=pagination,
        release_choices=release_choices,
        search=search,
        release_id=release_id,
        delete_form=DeleteForm(),
    )

@admin_bp.route("/artifacts/<int:artifact_id>")
@login_required
@artifact_required("can_view")
def artifact_detail(artifact_id):
    artifact = db.get_or_404(Artifact, artifact_id)

    return render_template(
        "admin/artifact_detail.html",
        artifact=artifact,
        delete_form=DeleteForm(),
    )

# Artifacts CRUD: Create

@admin_bp.route(
    "/artifacts/upload",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def upload_artifact():
    form = ArtifactUploadForm()
    form.release_id.choices = get_release_choices()

    if request.method == "GET":
        release_id = request.args.get(
            "release_id",
            type=int,
        )

        if release_id in dict(form.release_id.choices):
            form.release_id.data = release_id

    if form.validate_on_submit():
        metadata = None

        try:
            metadata = save_artifact(form.file.data)

            artifact = Artifact(
                release_id=form.release_id.data,
                uploaded_by=current_user.id,
                name=form.name.data.strip(),
                file_path=metadata["file_path"],
                file_size=metadata["file_size"],
                mime_type=metadata["mime_type"],
                checksum=metadata["checksum"],
            )

            db.session.add(artifact)
            db.session.flush()

            log_action(
                action="upload",
                entity_type="artifact",
                entity_id=artifact.id,
                description=(
                    f"Загружен артефакт {artifact.name}"
                ),
            )

            db.session.commit()

        except (OSError, IntegrityError, ValueError):
            db.session.rollback()

            if metadata is not None:
                try:
                    delete_artifact_file(
                        metadata["file_path"]
                    )
                except OSError:
                    current_app.logger.exception(
                        "Failed to clean up artifact file"
                    )

            current_app.logger.exception(
                "Artifact upload failed"
            )

            flash(
                "Не удалось загрузить артефакт",
                "error",
            )

        else:
            flash("Артефакт загружен", "success")

            return redirect(
                url_for("admin.artifacts_list")
            )

    return render_template(
        "admin/upload_artifact.html",
        form=form,
        title="Загрузка артефакта",
    )

# Artifacts: Download

@admin_bp.route(
    "/artifacts/<int:artifact_id>/download"
)
@login_required
@artifact_required("can_download")
def download_artifact(artifact_id):
    artifact = db.get_or_404(Artifact, artifact_id)

    try:
        path = get_artifact_path(artifact.file_path)
    except ValueError:
        abort(404)

    if not path.is_file():
        abort(404)

    log_action(
        action="download",
        entity_type="artifact",
        entity_id=artifact.id,
        description=(
            f"Запрошено скачивание артефакта {artifact.name}"
        ),
    )

    db.session.commit()

    response = send_file(
        path,
        as_attachment=True,
        download_name=artifact.file_path,
        mimetype="application/octet-stream",
        max_age=0,
    )

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "private, no-store"

    return response

# Artifacts CRUD: Update

@admin_bp.route(
    "/artifacts/<int:artifact_id>/edit",
    methods=["GET", "POST"],
)
@login_required
@artifact_required("can_edit")
def edit_artifact(artifact_id):
    artifact = db.get_or_404(Artifact, artifact_id)

    form = ArtifactEditForm(obj=artifact)

    if form.validate_on_submit():
        artifact.name = form.name.data.strip()

        try:
            log_action(
                action="update",
                entity_type="artifact",
                entity_id=artifact.id,
                description=(
                    f"Изменён артефакт {artifact.name}"
                ),
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash(
                "Не удалось сохранить артефакт",
                "error",
            )

        else:
            flash("Артефакт обновлён", "success")

            return redirect(
                url_for("admin.artifacts_list")
            )

    return render_template(
        "admin/edit_artifact.html",
        form=form,
        artifact=artifact,
        title="Редактирование артефакта",
    )

# Artifacts CRUD: Delete

@admin_bp.route(
    "/artifacts/<int:artifact_id>/delete",
    methods=["POST"],
)
@login_required
@artifact_required("can_delete")
def delete_artifact(artifact_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    artifact = db.get_or_404(Artifact, artifact_id)

    file_path = artifact.file_path

    try:
        log_action(
            action="delete",
            entity_type="artifact",
            entity_id=artifact.id,
            description=(
                f"Удалён артефакт {artifact.name}"
            ),
        )

        db.session.delete(artifact)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        flash(
            "Не удалось удалить артефакт",
            "error",
        )

        return redirect(
            url_for("admin.artifacts_list")
        )

    try:
        delete_artifact_file(file_path)

    except (OSError, ValueError):
        current_app.logger.exception(
            "Failed to delete artifact file: %s",
            file_path,
        )

        flash(
            "Запись удалена, но файл остался в хранилище",
            "error",
        )

    else:
        flash("Артефакт удалён", "success")

    return redirect(
        url_for("admin.artifacts_list")
    )

# Artifact permissions helpers

def get_permission_role_choices():
    roles = (
        Role.query
        .filter(Role.id != ADMIN_ROLE_ID)
        .order_by(Role.name.asc())
        .all()
    )

    return [(role.id, role.name) for role in roles]


def validate_artifact_permission(
    form,
    artifact_id,
    permission_id=None,
):
    valid = True

    query = ArtifactPermission.query.filter_by(
        artifact_id=artifact_id,
        role_id=form.role_id.data,
    )

    if permission_id is not None:
        query = query.filter(
            ArtifactPermission.id != permission_id
        )

    if query.first():
        form.role_id.errors.append(
            "Для этой роли уже существуют разрешения"
        )

        valid = False

    if not form.can_view.data and any((
        form.can_download.data,
        form.can_edit.data,
        form.can_delete.data,
    )):
        form.can_view.errors.append(
            "Для остальных разрешений необходим доступ к просмотру"
        )

        valid = False

    return valid


def update_artifact_permission(permission, form):
    permission.role_id = form.role_id.data
    permission.can_view = form.can_view.data
    permission.can_download = form.can_download.data
    permission.can_edit = form.can_edit.data
    permission.can_delete = form.can_delete.data

# Artifact permissions CRUD: Read

@admin_bp.route(
    "/artifacts/<int:artifact_id>/permissions"
)
@login_required
@admin_required
def artifact_permissions_list(artifact_id):
    artifact = db.get_or_404(Artifact, artifact_id)

    page = max(1, request.args.get("page", 1, type=int))
    search = request.args.get("q", "").strip()

    query = (
        ArtifactPermission.query
        .join(Role)
        .filter(
            ArtifactPermission.artifact_id == artifact.id
        )
    )

    if search:
        query = query.filter(
            Role.name.ilike(f"%{search}%")
        )

    pagination = (
        query
        .order_by(Role.name.asc())
        .paginate(
            page=page,
            per_page=20,
            error_out=False,
        )
    )

    return render_template(
        "admin/artifact_permissions_list.html",
        artifact=artifact,
        permissions=pagination.items,
        pagination=pagination,
        search=search,
        delete_form=DeleteForm(),
    )

# Artifact permissions CRUD: Create

@admin_bp.route(
    "/artifacts/<int:artifact_id>/permissions/create",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def create_artifact_permission(artifact_id):
    artifact = db.get_or_404(Artifact, artifact_id)

    form = ArtifactPermissionForm()
    form.role_id.choices = get_permission_role_choices()

    if (
        form.validate_on_submit()
        and validate_artifact_permission(form, artifact.id)
    ):
        permission = ArtifactPermission(
            artifact_id=artifact.id,
        )

        update_artifact_permission(permission, form)

        try:
            db.session.add(permission)
            db.session.flush()

            log_action(
                action="create",
                entity_type="artifact_permission",
                entity_id=permission.id,
                description=(
                    f"Назначены разрешения роли {permission.role_id} "
                    f"для артефакта {artifact.name}"
                ),
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash(
                "Не удалось создать разрешения",
                "error",
            )

        else:
            flash("Разрешения назначены", "success")

            return redirect(url_for(
                "admin.artifact_permissions_list",
                artifact_id=artifact.id,
            ))

    return render_template(
        "admin/edit_artifact_permission.html",
        form=form,
        artifact=artifact,
        permission=None,
        title="Назначение разрешений",
    )

# Artifact permissions CRUD: Update

@admin_bp.route(
    "/artifacts/<int:artifact_id>/permissions/"
    "<int:permission_id>/edit",
    methods=["GET", "POST"],
)
@login_required
@admin_required
def edit_artifact_permission(artifact_id, permission_id):
    artifact = db.get_or_404(Artifact, artifact_id)

    permission = ArtifactPermission.query.filter_by(
        id=permission_id,
        artifact_id=artifact.id,
    ).first_or_404()

    form = ArtifactPermissionForm(obj=permission)
    form.role_id.choices = get_permission_role_choices()

    if (
        form.validate_on_submit()
        and validate_artifact_permission(
            form,
            artifact.id,
            permission.id,
        )
    ):
        update_artifact_permission(permission, form)

        try:
            log_action(
                action="update",
                entity_type="artifact_permission",
                entity_id=permission.id,
                description=(
                    f"Изменены разрешения роли {permission.role_id} "
                    f"для артефакта {artifact.name}"
                ),
            )

            db.session.commit()

        except IntegrityError:
            db.session.rollback()

            flash(
                "Не удалось сохранить разрешения",
                "error",
            )

        else:
            flash("Разрешения обновлены", "success")

            return redirect(url_for(
                "admin.artifact_permissions_list",
                artifact_id=artifact.id,
            ))

    return render_template(
        "admin/edit_artifact_permission.html",
        form=form,
        artifact=artifact,
        permission=permission,
        title="Редактирование разрешений",
    )

# Artifact permissions CRUD: Delete

@admin_bp.route(
    "/artifacts/<int:artifact_id>/permissions/"
    "<int:permission_id>/delete",
    methods=["POST"],
)
@login_required
@admin_required
def delete_artifact_permission(artifact_id, permission_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    artifact = db.get_or_404(Artifact, artifact_id)

    permission = ArtifactPermission.query.filter_by(
        id=permission_id,
        artifact_id=artifact.id,
    ).first_or_404()

    try:
        log_action(
            action="delete",
            entity_type="artifact_permission",
            entity_id=permission.id,
            description=(
                f"Отозваны разрешения роли {permission.role_id} "
                f"для артефакта {artifact.name}"
            ),
        )

        db.session.delete(permission)
        db.session.commit()

    except IntegrityError:
        db.session.rollback()

        flash(
            "Не удалось удалить разрешения",
            "error",
        )

    else:
        flash("Разрешения отозваны", "success")

    return redirect(url_for(
        "admin.artifact_permissions_list",
        artifact_id=artifact.id,
    ))

@admin_bp.app_context_processor
def inject_permissions():
    def can_artifact(artifact_id, permission):
        return has_artifact_permission(
            current_user,
            artifact_id,
            permission,
        )

    return {
        "is_admin": is_admin(current_user),
        "can_artifact": can_artifact,
        "logout_form": LogoutForm(),
    }

@admin_bp.route("/backups", methods=["GET", "POST"])
@login_required
@admin_required
def backups_list():
    form = BackupForm()

    if form.validate_on_submit():
        backup = Backup(
            name=f"Backup {utc_now():%Y-%m-%d %H:%M:%S}",
            backup_type=form.backup_type.data,
            created_by=current_user.id,
            status="running",
            file_path=f"pending_{uuid4().hex}"
        )

        db.session.add(backup)

        path = None

        try:
            result = create_backup(backup.backup_type)

            path = get_backup_path(result["file_path"])

            backup.file_path = result["file_path"]
            backup.file_size = result["file_size"]
            backup.status = "completed"
            backup.completed_at = utc_now()

            db.session.flush()

            log_action(
                "create",
                "backup",
                backup.id,
                "Создана резервная копия"
            )

            db.session.commit()

            flash("Резервная копия создана", "success")

        except Exception:
            db.session.rollback()

            if path is not None:
                path.unlink(missing_ok=True)

            current_app.logger.exception(
                "Backup creation failed"
            )

            flash(
                "Не удалось создать резервную копию",
                "error"
            )

        return redirect(url_for("admin.backups_list"))

    page = max(request.args.get("page", 1, type=int), 1)

    pagination = Backup.query.order_by(
        Backup.id.desc()
    ).paginate(
        page=page,
        per_page=20,
        error_out=False
    )

    return render_template(
        "admin/backups_list.html",
        backups=pagination.items,
        pagination=pagination,
        form=form,
        delete_form=DeleteForm()
    )


@admin_bp.route("/backups/<int:backup_id>/download")
@login_required
@admin_required
def download_backup(backup_id):
    backup = db.get_or_404(Backup, backup_id)

    path = get_backup_path(backup.file_path)

    if not path.is_file():
        abort(404)

    return send_file(
        path,
        as_attachment=True,
        download_name=backup.file_path,
        mimetype="application/zip",
        max_age=0
    )


@admin_bp.route(
    "/backups/<int:backup_id>/delete",
    methods=["POST"]
)
@login_required
@admin_required
def delete_backup(backup_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    backup = db.get_or_404(Backup, backup_id)
    path = get_backup_path(backup.file_path)

    log_action(
        "delete",
        "backup",
        backup.id,
        "Удалена резервная копия"
    )

    db.session.delete(backup)
    db.session.commit()

    try:
        path.unlink(missing_ok=True)
        flash("Резервная копия удалена", "success")

    except OSError:
        flash("Не удалось удалить файл копии", "warning")

    return redirect(url_for("admin.backups_list"))

@admin_bp.route("/agents")
@login_required
@admin_required
def agents_list():
    page = max(request.args.get("page", 1, type=int), 1)
    search = request.args.get("q", "").strip()
    status = request.args.get("status", "")

    query = BuildAgent.query

    if search:
        query = query.filter(
            or_(
                BuildAgent.name.ilike(f"%{search}%"),
                BuildAgent.hostname.ilike(f"%{search}%")
            )
        )

    if status in ("online", "offline", "busy", "maintenance"):
        query = query.filter_by(status=status)

    pagination = query.order_by(
        BuildAgent.id.desc()
    ).paginate(
        page=page,
        per_page=20,
        error_out=False
    )

    return render_template(
        "admin/agents_list.html",
        agents=pagination.items,
        pagination=pagination,
        search=search,
        status=status,
        delete_form=DeleteForm()
    )


@admin_bp.route("/agents/create", methods=["GET", "POST"])
@login_required
@admin_required
def create_agent():
    form = BuildAgentForm()

    if form.validate_on_submit():
        agent = BuildAgent(
            name=form.name.data.strip(),
            hostname=form.hostname.data.strip(),
            operating_system=form.operating_system.data,
            architecture=form.architecture.data,
            status=form.status.data
        )

        try:
            db.session.add(agent)
            db.session.flush()

            log_action(
                "create",
                "build_agent",
                agent.id,
                f"Создан агент {agent.name}"
            )

            db.session.commit()

            flash("Агент сборки создан", "success")

            return redirect(url_for("admin.agents_list"))

        except IntegrityError:
            db.session.rollback()
            flash("Агент с таким названием уже существует", "error")

    return render_template(
        "admin/edit_agent.html",
        form=form,
        title="Создание агента сборки"
    )


@admin_bp.route(
    "/agents/<int:agent_id>/edit",
    methods=["GET", "POST"]
)
@login_required
@admin_required
def edit_agent(agent_id):
    agent = db.get_or_404(BuildAgent, agent_id)

    form = BuildAgentForm(obj=agent)

    if form.validate_on_submit():
        agent.name = form.name.data.strip()
        agent.hostname = form.hostname.data.strip()
        agent.operating_system = form.operating_system.data
        agent.architecture = form.architecture.data
        agent.status = form.status.data

        try:
            log_action(
                "update",
                "build_agent",
                agent.id,
                f"Изменён агент {agent.name}"
            )

            db.session.commit()

            flash("Агент сборки обновлён", "success")

            return redirect(url_for("admin.agents_list"))

        except IntegrityError:
            db.session.rollback()
            flash("Агент с таким названием уже существует", "error")

    return render_template(
        "admin/edit_agent.html",
        form=form,
        title="Редактирование агента сборки"
    )


@admin_bp.route(
    "/agents/<int:agent_id>/delete",
    methods=["POST"]
)
@login_required
@admin_required
def delete_agent(agent_id):
    form = DeleteForm()

    if not form.validate_on_submit():
        abort(400)

    agent = db.get_or_404(BuildAgent, agent_id)

    if agent.builds:
        flash("Нельзя удалить агент, связанный со сборками", "error")

        return redirect(url_for("admin.agents_list"))

    log_action(
        "delete",
        "build_agent",
        agent.id,
        f"Удалён агент {agent.name}"
    )

    db.session.delete(agent)
    db.session.commit()

    flash("Агент сборки удалён", "success")

    return redirect(url_for("admin.agents_list"))