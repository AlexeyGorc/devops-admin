import os
import subprocess
import zipfile

from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from flask import current_app
from sqlalchemy.engine import make_url


def get_backup_path(filename):
    directory = Path(
        current_app.config["BACKUPS_DIR"]
    ).resolve()

    path = (directory / filename).resolve()

    if path.parent != directory:
        raise ValueError("Invalid backup path")

    return path


def dump_database(path):
    url = make_url(
        current_app.config["SQLALCHEMY_DATABASE_URI"]
    )

    env = os.environ.copy()
    env["MYSQL_PWD"] = url.password or ""

    command = [
        "mysqldump",
        "--host", url.host or "127.0.0.1",
        "--port", str(url.port or 3306),
        "--user", url.username,
        "--single-transaction",
        "--no-tablespaces",
        url.database
    ]

    with path.open("wb") as file:
        subprocess.run(
            command,
            stdout=file,
            stderr=subprocess.PIPE,
            env=env,
            check=True,
            timeout=300
        )


def create_backup(backup_type):
    filename = f"{backup_type}_{uuid4().hex}.zip"
    path = get_backup_path(filename)

    try:
        with TemporaryDirectory() as temp_dir:

            with zipfile.ZipFile(
                path,
                "w",
                compression=zipfile.ZIP_DEFLATED
            ) as archive:

                if backup_type in ("database", "full"):
                    sql_path = Path(temp_dir) / "database.sql"

                    dump_database(sql_path)

                    archive.write(
                        sql_path,
                        "database.sql"
                    )

                if backup_type in ("artifacts", "full"):
                    artifacts_dir = Path(
                        current_app.config["ARTIFACTS_DIR"]
                    )

                    for file in artifacts_dir.iterdir():
                        if file.is_file():
                            archive.write(
                                file,
                                f"artifacts/{file.name}"
                            )

        return {
            "file_path": filename,
            "file_size": path.stat().st_size
        }

    except Exception:
        path.unlink(missing_ok=True)
        raise