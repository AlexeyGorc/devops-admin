from flask import Flask, render_template

from config import Config

def create_app():
    app = Flask(
        __name__,
        static_folder="static",
        template_folder="templates",
    )

    app.config.from_object(Config)

    app.config["ARTIFACTS_DIR"].mkdir(
        parents=True,
        exist_ok=True
    )

    app.config["BACKUPS_DIR"].mkdir(
        parents=True,
        exist_ok=True
    )

    from blueprints.admin import admin_bp, db, login_manager, csrf

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    app.register_blueprint(admin_bp, url_prefix="/")

    @app.errorhandler(413)
    def payload_too_large(e):
        return render_template("errors/413.html"), 413

    @app.errorhandler(404)
    def not_found(e):
        return render_template("errors/404.html"), 404

    @app.errorhandler(500)
    def internal_error(e):
        return render_template("errors/500.html"), 500

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("errors/403.html"), 403

    return app

if __name__ == "__main__":
    app = create_app()
    app.run(debug=True)