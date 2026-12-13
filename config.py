import os

from dotenv import load_dotenv
from pathlib import Path

load_dotenv()

class Config:
    SECRET_KEY = os.getenv("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL")
    BASE_DIR = Path(__file__).resolve().parent

    STORAGE_DIR = BASE_DIR / "storage"
    ARTIFACTS_DIR = STORAGE_DIR / "artifacts"

    MAX_CONTENT_LENGTH = 100 * 1024 * 1024

    BACKUPS_DIR = BASE_DIR / "backups"

    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 280,
    }

    SQLALCHEMY_TRACK_MODIFICATIONS = False
