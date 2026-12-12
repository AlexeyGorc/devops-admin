from flask import request
from flask_login import current_user

from . import db
from .models import AuditLog


def log_action(
    action,
    entity_type=None,
    entity_id=None,
    description=None,
):
    audit_log = AuditLog(
        user_id=(
            current_user.id
            if current_user.is_authenticated
            else None
        ),
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        description=description,
        ip_address=request.remote_addr,
    )

    db.session.add(audit_log)