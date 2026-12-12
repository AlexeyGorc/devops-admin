from datetime import datetime, timezone

from flask_login import UserMixin

from . import db


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.String(255))

    users = db.relationship("User", back_populates="role")
    permissions = db.relationship(
        "ArtifactPermission",
        back_populates="role",
        cascade="all, delete-orphan",
    )


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    login = db.Column(db.String(50), unique=True, nullable=False)
    full_name = db.Column(db.String(150))
    email = db.Column(db.String(150), unique=True)
    role_id = db.Column(
        db.Integer,
        db.ForeignKey("roles.id"),
        nullable=False,
    )
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    role = db.relationship("Role", back_populates="users")

    def get_id(self):
        return str(self.id)


class Project(db.Model):
    __tablename__ = "projects"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.Text)
    repository_url = db.Column(db.String(500))
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    releases = db.relationship("Release", back_populates="project")


class Release(db.Model):
    __tablename__ = "releases"

    __table_args__ = (
        db.UniqueConstraint(
            "project_id",
            "version",
            name="uq_project_release_version",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(
        db.Integer,
        db.ForeignKey("projects.id"),
        nullable=False,
    )
    version = db.Column(db.String(50), nullable=False)
    description = db.Column(db.Text)
    status = db.Column(
        db.Enum("draft", "published", "archived"),
        default="draft",
        nullable=False,
    )
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    published_at = db.Column(db.DateTime)

    project = db.relationship("Project", back_populates="releases")
    artifacts = db.relationship("Artifact", back_populates="release")
    builds = db.relationship("Build", back_populates="release")


class Artifact(db.Model):
    __tablename__ = "artifacts"

    id = db.Column(db.Integer, primary_key=True)
    release_id = db.Column(
        db.Integer,
        db.ForeignKey("releases.id"),
        nullable=False,
    )
    uploaded_by = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    name = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(500), unique=True, nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    mime_type = db.Column(db.String(150))
    checksum = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    release = db.relationship("Release", back_populates="artifacts")
    uploader = db.relationship("User")
    permissions = db.relationship(
        "ArtifactPermission",
        back_populates="artifact",
        cascade="all, delete-orphan",
    )


class ArtifactPermission(db.Model):
    __tablename__ = "artifact_permissions"

    __table_args__ = (
        db.UniqueConstraint(
            "artifact_id",
            "role_id",
            name="uq_artifact_role_permission",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    artifact_id = db.Column(
        db.Integer,
        db.ForeignKey("artifacts.id", ondelete="CASCADE"),
        nullable=False,
    )
    role_id = db.Column(
        db.Integer,
        db.ForeignKey("roles.id", ondelete="CASCADE"),
        nullable=False,
    )
    can_view = db.Column(db.Boolean, default=False, nullable=False)
    can_download = db.Column(db.Boolean, default=False, nullable=False)
    can_edit = db.Column(db.Boolean, default=False, nullable=False)
    can_delete = db.Column(db.Boolean, default=False, nullable=False)

    artifact = db.relationship("Artifact", back_populates="permissions")
    role = db.relationship("Role", back_populates="permissions")


class BuildAgent(db.Model):
    __tablename__ = "build_agents"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    hostname = db.Column(db.String(255), nullable=False)
    operating_system = db.Column(db.String(100))
    architecture = db.Column(db.String(50))
    status = db.Column(
        db.Enum("online", "offline", "busy", "maintenance"),
        default="offline",
        nullable=False,
    )
    last_seen_at = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)

    builds = db.relationship("Build", back_populates="agent")


class Build(db.Model):
    __tablename__ = "builds"

    id = db.Column(db.Integer, primary_key=True)
    release_id = db.Column(
        db.Integer,
        db.ForeignKey("releases.id"),
        nullable=False,
    )
    agent_id = db.Column(
        db.Integer,
        db.ForeignKey("build_agents.id", ondelete="SET NULL"),
        nullable=True,
    )
    status = db.Column(
        db.Enum(
            "pending",
            "running",
            "success",
            "failed",
            "cancelled",
        ),
        default="pending",
        nullable=False,
    )
    commit_hash = db.Column(db.String(64))
    log = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    started_at = db.Column(db.DateTime)
    finished_at = db.Column(db.DateTime)

    release = db.relationship("Release", back_populates="builds")
    agent = db.relationship("BuildAgent", back_populates="builds")


class Backup(db.Model):
    __tablename__ = "backups"

    id = db.Column(db.Integer, primary_key=True)
    created_by = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    name = db.Column(db.String(255), nullable=False)
    file_path = db.Column(db.String(500), unique=True, nullable=False)
    file_size = db.Column(db.BigInteger, default=0, nullable=False)
    backup_type = db.Column(
        db.Enum("database", "artifacts", "full"),
        nullable=False,
    )
    status = db.Column(
        db.Enum("pending", "running", "completed", "failed"),
        default="pending",
        nullable=False,
    )
    error_message = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    completed_at = db.Column(db.DateTime)

    creator = db.relationship("User")


class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    action = db.Column(db.String(100), nullable=False)
    entity_type = db.Column(db.String(50))
    entity_id = db.Column(db.Integer)
    description = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    created_at = db.Column(
        db.DateTime,
        default=utc_now,
        nullable=False,
        index=True,
    )

    user = db.relationship("User")