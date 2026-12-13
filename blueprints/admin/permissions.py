from functools import wraps

from flask import abort
from flask_login import current_user

from . import db
from .models import Artifact, ArtifactPermission


ADMIN_ROLE_ID = 1

ARTIFACT_PERMISSIONS = (
    "can_view",
    "can_download",
    "can_edit",
    "can_delete",
)


def is_admin(user):
    return (
        user.is_authenticated
        and user.is_active
        and user.role_id == ADMIN_ROLE_ID
    )


def has_artifact_permission(user, artifact_id, permission):
    if permission not in ARTIFACT_PERMISSIONS:
        raise ValueError("Unknown artifact permission")

    if not user.is_authenticated or not user.is_active:
        return False

    if is_admin(user):
        return True

    access = ArtifactPermission.query.filter_by(
        artifact_id=artifact_id,
        role_id=user.role_id,
    ).first()

    if access is None:
        return False

    if not access.can_view:
        return False

    return bool(getattr(access, permission))


def artifact_required(permission):
    if permission not in ARTIFACT_PERMISSIONS:
        raise ValueError("Unknown artifact permission")

    def decorator(fn):
        @wraps(fn)
        def wrapper(artifact_id, *args, **kwargs):
            if not has_artifact_permission(
                current_user,
                artifact_id,
                permission,
            ):
                abort(403)

            db.get_or_404(Artifact, artifact_id)

            return fn(artifact_id, *args, **kwargs)

        return wrapper

    return decorator


def accessible_artifacts_query(user):
    query = Artifact.query

    if not user.is_authenticated or not user.is_active:
        return query.filter(db.false())

    if is_admin(user):
        return query

    return query.join(
        ArtifactPermission,
        ArtifactPermission.artifact_id == Artifact.id,
    ).filter(
        ArtifactPermission.role_id == user.role_id,
        ArtifactPermission.can_view.is_(True),
    )