import hashlib
from pathlib import Path
from uuid import uuid4

from flask import current_app
from werkzeug.utils import secure_filename


def get_artifact_path(file_path):
    storage_dir = Path(
        current_app.config["ARTIFACTS_DIR"]
    ).resolve()

    path = (storage_dir / file_path).resolve()

    if path.parent != storage_dir:
        raise ValueError("Invalid artifact path")

    return path


def calculate_checksum(path):
    sha256 = hashlib.sha256()

    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            sha256.update(chunk)

    return sha256.hexdigest()


def save_artifact(file):
    original_name = secure_filename(
        file.filename or ""
    ) or "artifact"

    suffix = "".join(Path(original_name).suffixes)[-30:]

    filename = f"{uuid4().hex}{suffix}"

    path = get_artifact_path(filename)

    try:
        file.save(path)

        return {
            "file_path": filename,
            "file_size": path.stat().st_size,
            "mime_type": "application/octet-stream",
            "checksum": calculate_checksum(path),
        }

    except Exception:
        path.unlink(missing_ok=True)
        raise


def delete_artifact_file(file_path):
    path = get_artifact_path(file_path)

    path.unlink(missing_ok=True)