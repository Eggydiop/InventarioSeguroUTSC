import pytest
from app import create_app

@pytest.fixture
def app(tmp_path):
    return create_app({'TESTING': True, 'DATABASE': str(tmp_path/'db.sqlite'), 'AUDIT_LOG': str(tmp_path/'audit.log')})

@pytest.fixture
def client(app):
    return app.test_client()

def post(client, route, data, page='/login'):
    client.get(page)
    with client.session_transaction() as sess:
        token = sess['_csrf']
    return client.post(route, data={**data, '_csrf': token})

def register(client):
    return post(client, '/register', {'username':'student','password':'Test-only-password-2026'}, '/register')

def login(client):
    return post(client, '/login', {'username':'student','password':'Test-only-password-2026'})

def test_unauthenticated(client):
    assert client.get('/').status_code == 302

def test_csrf(client):
    assert client.post('/login', data={}).status_code == 400

def test_registration_login(client):
    assert register(client).status_code == 302
    assert login(client).status_code == 302
    assert client.get('/').status_code == 200

def test_wrong_credentials(client):
    register(client)
    assert post(client, '/login', {'username':'student','password':'wrong-password-2026'}).status_code == 401

def test_viewer_permissions(client):
    register(client)
    login(client)
    assert post(client, '/products', {'name':'Demo','quantity':'1','price':'100'}, '/').status_code == 403

def test_headers(client):
    response = client.get('/login')
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert 'frame-ancestors' in response.headers['Content-Security-Policy']
    assert response.headers['Cache-Control'] == 'no-store'

def test_admin_product_and_validation(app, client):
    result = app.test_cli_runner().invoke(args=['create-admin','--username','administrator','--password','Test-admin-password-2026'])
    assert result.exit_code == 0
    assert post(client,'/login',{'username':'administrator','password':'Test-admin-password-2026'}).status_code == 302
    assert post(client,'/products',{'name':'Demo','quantity':'-1','price':'10'},'/').status_code == 400
    assert post(client,'/products',{'name':'Demo','quantity':'2','price':'10.50'},'/').status_code == 302
    assert b'Demo' in client.get('/').data

def test_password_not_plaintext(app, client):
    import sqlite3
    register(client)
    with sqlite3.connect(app.config['DATABASE']) as connection:
        stored = connection.execute('SELECT password_hash FROM users').fetchone()[0]
    assert stored != 'Test-only-password-2026'
    assert 'Test-only-password-2026' not in stored
