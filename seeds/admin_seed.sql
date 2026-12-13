-- Create administrator role
INSERT INTO roles (id, name, description)
VALUES (1, 'admin', 'Полный доступ к панели управления')
ON DUPLICATE KEY UPDATE
    name = VALUES(name),
    description = VALUES(description);


-- Create administrator account
INSERT INTO users (
    login,
    full_name,
    email,
    role_id,
    is_active,
    password_hash,
    created_at
)
VALUES (
    'admin',
    'Администратор',
    'admin@example.com',
    1,
    1,
    'YOUR_PASSWORD_HASH',
    UTC_TIMESTAMP()
)
ON DUPLICATE KEY UPDATE
    role_id = VALUES(role_id),
    is_active = VALUES(is_active),
    password_hash = VALUES(password_hash);