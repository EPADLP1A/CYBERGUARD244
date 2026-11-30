import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import io
import json
import pytest

os.environ.setdefault('VIRUSTOTAL_API_KEY', '')

from app import app


@pytest.fixture
def client():
    app.config['TESTING'] = True
    with app.test_client() as c:
        yield c


# ── Rota raiz ────────────────────────────────────────────────────────────────

def test_index_ok(client):
    r = client.get('/')
    assert r.status_code == 200
    assert b'CyberGuard' in r.data


def test_404_returns_html(client):
    r = client.get('/pagina-que-nao-existe')
    assert r.status_code == 404


# ── /api/analyze/url ─────────────────────────────────────────────────────────

def test_url_analise_http(client):
    r = client.post('/api/analyze/url',
                    data=json.dumps({'url': 'http://phishing-example.xyz/login'}),
                    content_type='application/json')
    assert r.status_code == 200
    data = r.get_json()
    assert 'risk_level' in data
    assert data['risk_level'] in ('low', 'medium', 'high')
    assert isinstance(data['indicators'], list)


def test_url_analise_sem_url(client):
    r = client.post('/api/analyze/url',
                    data=json.dumps({}),
                    content_type='application/json')
    assert r.status_code == 400
    assert 'error' in r.get_json()


def test_url_analise_vazio(client):
    r = client.post('/api/analyze/url',
                    data=json.dumps({'url': '   '}),
                    content_type='application/json')
    assert r.status_code == 400


def test_url_analise_muito_longo(client):
    r = client.post('/api/analyze/url',
                    data=json.dumps({'url': 'https://x.com/' + 'a' * 2001}),
                    content_type='application/json')
    assert r.status_code == 400


# ── /api/analyze/message ─────────────────────────────────────────────────────

def test_message_analise_phishing(client):
    r = client.post('/api/analyze/message',
                    data=json.dumps({'message': 'URGENTE caro cliente confirme a sua password'}),
                    content_type='application/json')
    assert r.status_code == 200
    data = r.get_json()
    assert data['risk_level'] == 'high'


def test_message_analise_sem_mensagem(client):
    r = client.post('/api/analyze/message',
                    data=json.dumps({}),
                    content_type='application/json')
    assert r.status_code == 400


def test_message_analise_limpa(client):
    r = client.post('/api/analyze/message',
                    data=json.dumps({'message': 'Olá João, tudo bem?'}),
                    content_type='application/json')
    assert r.status_code == 200
    assert r.get_json()['risk_level'] == 'low'


# ── /api/analyze/file ────────────────────────────────────────────────────────

def test_file_analise_sem_ficheiro(client):
    r = client.post('/api/analyze/file')
    assert r.status_code == 400


def test_file_analise_txt(client):
    data = {'file': (io.BytesIO(b'conteudo de teste'), 'teste.txt')}
    r = client.post('/api/analyze/file',
                    data=data,
                    content_type='multipart/form-data')
    assert r.status_code == 200
    body = r.get_json()
    assert 'file_hash' in body
    assert 'risk_level' in body


def test_file_analise_extensao_invalida(client):
    data = {'file': (io.BytesIO(b'MZ\x90\x00'), 'malware.exe')}
    r = client.post('/api/analyze/file',
                    data=data,
                    content_type='multipart/form-data')
    assert r.status_code == 400


# ── /api/history ─────────────────────────────────────────────────────────────

def test_history_get(client):
    r = client.get('/api/history')
    assert r.status_code == 200
    assert 'history' in r.get_json()


def test_history_delete(client):
    r = client.delete('/api/history')
    assert r.status_code == 200


def test_history_export_csv(client):
    r = client.get('/api/history/export/csv')
    assert r.status_code == 200
    assert b'tipo' in r.data or b'id' in r.data


# ── Executar sem pytest ───────────────────────────────────────────────────────

if __name__ == '__main__':
    with app.test_client() as c:
        testes = [
            lambda: test_index_ok(c),
            lambda: test_url_analise_http(c),
            lambda: test_url_analise_sem_url(c),
            lambda: test_message_analise_phishing(c),
            lambda: test_message_analise_limpa(c),
            lambda: test_file_analise_sem_ficheiro(c),
            lambda: test_file_analise_txt(c),
            lambda: test_history_get(c),
        ]
        ok = fail = 0
        for t in testes:
            try:
                t(); print(f'  ✓  {t.__name__}'); ok += 1
            except Exception as e:
                print(f'  ✗  {t.__name__}: {e}'); fail += 1
        print(f'\n{ok} passou · {fail} falhou')
