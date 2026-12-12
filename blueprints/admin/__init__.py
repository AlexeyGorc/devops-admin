from flask import Blueprint
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect

db = SQLAlchemy()

login_manager = LoginManager()
login_manager.login_view = "admin.login"

csrf = CSRFProtect()

admin_bp = Blueprint("admin", __name__)

from . import models
from . import routes