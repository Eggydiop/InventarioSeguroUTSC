import json
import logging
from logging.handlers import RotatingFileHandler
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from functools import wraps
from pathlib import Path

import click
from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

SCHEMA = '''
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'viewer' CHECK(role IN ('viewer','admin')));
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY, name TEXT NOT NULL, quantity INTEGER NOT NULL CHECK(quantity >= 0),
 price_cents INTEGER NOT NULL CHECK(price_cents >= 0));
'''

def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(SECRET_KEY=os.environ.get('APP_SECRET') or secrets.token_hex(32),
                            DATABASE=str(Path(app.instance_path) / 'inventory.db'),
                            SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
                            SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY') == '1',
                            MAX_CONTENT_LENGTH=16384, PERMANENT_SESSION_LIFETIME=1800)
    if config:
        app.config.update(config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger('inventory.audit.' + str(id(app)))
    logger.setLevel(logging.INFO)
    logger.propagate = False
    handler = RotatingFileHandler(app.config.get('AUDIT_LOG', str(Path(app.instance_path) / 'audit.log')), maxBytes=1048576, backupCount=3, encoding='utf-8')
    handler.setFormatter(logging.Formatter('%(message)s'))
    logger.addHandler(handler)

    def db():
        if 'db' not in g:
            g.db = sqlite3.connect(app.config['DATABASE'])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(error=None):
        connection = g.pop('db', None)
        if connection is not None:
            connection.close()

    def audit(event, outcome='success', user_id=None):
        logger.info(json.dumps({'timestamp': datetime.now(timezone.utc).isoformat(), 'event': event,
                                'outcome': outcome, 'user_id': user_id}, ensure_ascii=True))

    def valid_username(username):
        return re.fullmatch(r'[A-Za-z0-9_]{3,32}', username) is not None

    def csrf_token():
        if '_csrf' not in session:
            session['_csrf'] = secrets.token_urlsafe(32)
        return session['_csrf']
    app.jinja_env.globals['csrf_token'] = csrf_token

    @app.before_request
    def protect_request():
        g.user = None
        uid = session.get('uid')
        if isinstance(uid, int):
            g.user = db().execute('SELECT id, username, role FROM users WHERE id = ?', (uid,)).fetchone()
        if request.method == 'POST':
            actual = request.form.get('_csrf', '')
            expected = session.get('_csrf', '')
            if not expected or not secrets.compare_digest(actual, expected):
                audit('csrf_rejected', 'denied', uid)
                abort(400)

    @app.after_request
    def secure_headers(response):
        response.headers['Content-Security-Policy'] = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        if app.config['SESSION_COOKIE_SECURE']:
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        return response

    def login_required(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for('login'))
            return fn(*args, **kwargs)
        return wrapped

    def admin_required(fn):
        @wraps(fn)
        @login_required
        def wrapped(*args, **kwargs):
            if g.user['role'] != 'admin':
                audit('access_denied', 'denied', g.user['id'])
                abort(403)
            return fn(*args, **kwargs)
        return wrapped

    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            name = request.form.get('username', '').strip().lower()
            password = request.form.get('password', '')
            if not valid_username(name) or not 12 <= len(password) <= 128:
                audit('registration_rejected', 'denied')
                return render_template('auth.html', mode='register', error='Usuario: 3–32 caracteres alfanuméricos o guion bajo. Contraseña: 12–128 caracteres.'), 400
            try:
                cur = db().execute('INSERT INTO users(username,password_hash) VALUES (?,?)', (name, generate_password_hash(password)))
                db().commit()
            except sqlite3.IntegrityError:
                db().rollback()
                return render_template('auth.html', mode='register', error='No se pudo registrar el usuario.'), 409
            audit('registration', user_id=cur.lastrowid)
            return redirect(url_for('login'))
        return render_template('auth.html', mode='register')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            name = request.form.get('username', '').strip().lower()
            password = request.form.get('password', '')
            user = db().execute('SELECT * FROM users WHERE username = ?', (name,)).fetchone()
            if not user or not 12 <= len(password) <= 128 or not check_password_hash(user['password_hash'], password):
                audit('login_failed', 'denied')
                return render_template('auth.html', mode='login', error='Credenciales incorrectas.'), 401
            session.clear()
            session['uid'] = user['id']
            session.permanent = True
            audit('login_success', user_id=user['id'])
            return redirect(url_for('index'))
        return render_template('auth.html', mode='login')

    @app.post('/logout')
    @login_required
    def logout():
        audit('logout', user_id=g.user['id'])
        session.clear()
        return redirect(url_for('login'))

    @app.get('/')
    @login_required
    def index():
        products = db().execute('SELECT * FROM products ORDER BY id DESC').fetchall()
        return render_template('index.html', products=products)

    @app.post('/products')
    @admin_required
    def add_product():
        name = request.form.get('name', '').strip()
        try:
            quantity = int(request.form.get('quantity', ''))
            price = Decimal(request.form.get('price', ''))
            if not price.is_finite() or not 0 <= price <= 1000000 or price != price.quantize(Decimal('0.01')):
                raise ValueError
            if not 1 <= len(name) <= 80 or any(ord(ch) < 32 for ch in name) or not 0 <= quantity <= 100000:
                raise ValueError
        except (ValueError, InvalidOperation):
            audit('product_validation_failed', 'denied', g.user['id'])
            abort(400)
        db().execute('INSERT INTO products(name,quantity,price_cents) VALUES (?,?,?)', (name, quantity, int(price * 100)))
        db().commit()
        audit('product_created', user_id=g.user['id'])
        return redirect(url_for('index'))

    @app.post('/products/<int:product_id>/delete')
    @admin_required
    def delete_product(product_id):
        cur = db().execute('DELETE FROM products WHERE id = ?', (product_id,))
        db().commit()
        if not cur.rowcount:
            abort(404)
        audit('product_deleted', user_id=g.user['id'])
        return redirect(url_for('index'))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def error_page(error):
        return render_template('error.html', code=error.code), error.code

    @app.cli.command('create-admin')
    @click.option('--username', prompt=True)
    @click.password_option(confirmation_prompt=True)
    def create_admin(username, password):
        username = username.strip().lower()
        if not valid_username(username) or not 12 <= len(password) <= 128:
            raise click.ClickException('Usuario inválido o contraseña menor a 12 caracteres.')
        try:
            cur = db().execute("INSERT INTO users(username,password_hash,role) VALUES (?,?,'admin')", (username, generate_password_hash(password)))
            db().commit()
        except sqlite3.IntegrityError as exc:
            raise click.ClickException('El usuario ya existe.') from exc
        audit('admin_created', user_id=cur.lastrowid)
        click.echo('Administrador creado correctamente.')

    with app.app_context():
        db().executescript(SCHEMA)
        db().commit()
    return app
