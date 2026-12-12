from flask_wtf import FlaskForm
from flask_wtf.file import FileField, FileRequired

from wtforms import (
    StringField,
    PasswordField,
    BooleanField,
    TextAreaField,
    SelectField,
    SubmitField,
)

from wtforms.validators import (
    DataRequired,
    InputRequired,
    Length,
    Email,
    Optional,
    URL,
)


class LoginForm(FlaskForm):
    login = StringField(
        "Логин",
        validators=[DataRequired(), Length(min=3, max=50)],
    )
    password = PasswordField(
        "Пароль",
        validators=[DataRequired(), Length(max=128)],
    )
    submit = SubmitField("Войти")


class UserForm(FlaskForm):
    login = StringField(
        "Логин",
        validators=[DataRequired(), Length(min=3, max=50)],
    )
    full_name = StringField(
        "Полное имя",
        validators=[Optional(), Length(max=150)],
    )
    email = StringField(
        "Электронная почта",
        validators=[Optional(), Email(), Length(max=150)],
    )
    role_id = SelectField(
        "Роль",
        coerce=int,
        validators=[InputRequired()],
    )
    is_active = BooleanField("Активен", default=True)
    submit = SubmitField("Сохранить")


class CreateUserForm(UserForm):
    password = PasswordField(
        "Пароль",
        validators=[DataRequired(), Length(min=8, max=128)],
    )


class EditUserForm(UserForm):
    password = PasswordField(
        "Новый пароль",
        validators=[Optional(), Length(min=8, max=128)],
    )


class RoleForm(FlaskForm):
    name = StringField(
        "Название",
        validators=[DataRequired(), Length(max=50)],
    )
    description = TextAreaField(
        "Описание",
        validators=[Optional(), Length(max=255)],
    )
    submit = SubmitField("Сохранить")


class ProjectForm(FlaskForm):
    name = StringField(
        "Название",
        validators=[DataRequired(), Length(max=100)],
    )
    description = TextAreaField(
        "Описание",
        validators=[Optional(), Length(max=5000)],
    )
    repository_url = StringField(
        "URL репозитория",
        validators=[Optional(), URL(), Length(max=500)],
    )
    is_active = BooleanField("Активен", default=True)
    submit = SubmitField("Сохранить")


class ReleaseForm(FlaskForm):
    project_id = SelectField(
        "Проект",
        coerce=int,
        validators=[InputRequired()],
    )
    version = StringField(
        "Версия",
        validators=[DataRequired(), Length(max=50)],
    )
    description = TextAreaField(
        "Описание",
        validators=[Optional(), Length(max=5000)],
    )
    status = SelectField(
        "Статус",
        choices=[
            ("draft", "Черновик"),
            ("published", "Опубликован"),
            ("archived", "Архивирован"),
        ],
        validators=[DataRequired()],
    )
    submit = SubmitField("Сохранить")


class ArtifactUploadForm(FlaskForm):
    release_id = SelectField(
        "Релиз",
        coerce=int,
        validators=[InputRequired()],
    )
    name = StringField(
        "Название",
        validators=[DataRequired(), Length(max=255)],
    )
    file = FileField(
        "Файл артефакта",
        validators=[FileRequired()],
    )
    submit = SubmitField("Загрузить")


class ArtifactEditForm(FlaskForm):
    name = StringField(
        "Название",
        validators=[DataRequired(), Length(max=255)],
    )
    submit = SubmitField("Сохранить")


class ArtifactPermissionForm(FlaskForm):
    role_id = SelectField(
        "Роль",
        coerce=int,
        validators=[InputRequired()],
    )
    can_view = BooleanField("Просмотр")
    can_download = BooleanField("Скачивание")
    can_edit = BooleanField("Редактирование")
    can_delete = BooleanField("Удаление")
    submit = SubmitField("Сохранить")


class BuildAgentForm(FlaskForm):
    name = StringField(
        "Название",
        validators=[DataRequired(), Length(max=100)],
    )
    hostname = StringField(
        "Имя хоста",
        validators=[DataRequired(), Length(max=255)],
    )
    operating_system = StringField(
        "Операционная система",
        validators=[Optional(), Length(max=100)],
    )
    architecture = StringField(
        "Архитектура",
        validators=[Optional(), Length(max=50)],
    )
    status = SelectField(
        "Статус",
        choices=[
            ("online", "В сети"),
            ("offline", "Не в сети"),
            ("busy", "Занят"),
            ("maintenance", "Обслуживание"),
        ],
        default="offline",
        validators=[DataRequired()],
    )
    submit = SubmitField("Сохранить")


class BuildForm(FlaskForm):
    release_id = SelectField(
        "Релиз",
        coerce=int,
        validators=[InputRequired()],
    )
    agent_id = SelectField(
        "Агент сборки",
        coerce=int,
        validators=[Optional()],
    )
    status = SelectField(
        "Статус",
        choices=[
            ("pending", "Ожидает"),
            ("running", "Выполняется"),
            ("success", "Успешно"),
            ("failed", "Ошибка"),
            ("cancelled", "Отменена"),
        ],
        validators=[DataRequired()],
    )
    commit_hash = StringField(
        "Хеш коммита",
        validators=[Optional(), Length(max=64)],
    )
    log = TextAreaField(
        "Журнал сборки",
        validators=[Optional(), Length(max=20000)],
    )
    submit = SubmitField("Сохранить")


class BackupForm(FlaskForm):
    backup_type = SelectField(
        "Тип резервной копии",
        choices=[
            ("database", "База данных"),
            ("artifacts", "Артефакты"),
            ("full", "Полная резервная копия"),
        ],
        validators=[DataRequired()],
    )
    submit = SubmitField("Создать резервную копию")


class DeleteForm(FlaskForm):
    submit = SubmitField("Удалить")


class LogoutForm(FlaskForm):
    submit = SubmitField("Выйти")