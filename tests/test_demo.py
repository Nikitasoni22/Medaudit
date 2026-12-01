"""The presentation surface must retain real authentication and isolate its data."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from medaudit.demo.app import create
from medaudit.hospital.app import create as hospital
from medaudit.config import Config
from medaudit.setup import init_system


@pytest.fixture
def demo(tmp_path):
    app = create(workspace_root=str(tmp_path), pbkdf2_iters=1000)
    with TestClient(app, base_url='http://127.0.0.1', client=('127.0.0.1', 1234)) as client:
        yield client


def login(client, username):
    persona = next(p for p in client.get('/api/demo').json()['personas'] if p['username'] == username)
    service = persona['service']
    response = client.post(f'/{service}/api/login', json={
        'username': username, 'password': persona['password']})
    assert response.status_code == 200, response.text
    return service, {'Authorization': 'Bearer ' + response.json()['token']}


def test_demo_uses_real_role_and_relationship_checks(demo):
    assert demo.get('/hospital/api/patients').status_code == 401
    _, doctor = login(demo, 'dr.rao')
    assert demo.get('/hospital/api/patients/P-1001', headers=doctor).json()['can_edit']
    _, other = login(demo, 'dr.sen')
    restricted = demo.get('/hospital/api/patients/P-1001', headers=other).json()
    assert restricted['clinical_access'] == 'restricted' and 'diagnosis' not in restricted
    _, nurse = login(demo, 'nurse.mehta')
    assert not demo.get('/hospital/api/patients/P-1001', headers=nurse).json()['can_edit']
    assert demo.put('/hospital/api/patients/P-1001/clinical', headers=nurse,
                    json={'notes': 'unauthorized'}).status_code == 403
    _, receptionist = login(demo, 'recep.iyer')
    assert 'diagnosis' not in demo.get('/hospital/api/patients/P-1001', headers=receptionist).json()
    _, admin = login(demo, 'admin1')
    assert demo.get('/hospital/api/admin/users', headers=admin).status_code == 200
    assert demo.get('/hospital/api/patients/P-1001', headers=admin).status_code == 403
    assert demo.get('/auditor/api/status', headers=doctor).status_code == 401
    assert demo.post('/hospital/api/logout', headers=doctor, json={}).status_code == 200
    assert demo.get('/hospital/api/me', headers=doctor).status_code == 401


def test_demo_emergency_review_and_tamper_restore(demo):
    _, doctor = login(demo, 'dr.sen')
    assert demo.post('/hospital/api/patients/P-1003/break-glass', headers=doctor,
                     json={'reason': 'Synthetic demo: urgent evaluation of a collapsed patient.'}).status_code == 200
    assert demo.get('/hospital/api/patients/P-1003', headers=doctor).json()['clinical_access'] == 'break_glass'
    _, auditor = login(demo, 'auditor1')
    grant = demo.get('/auditor/api/reviews', headers=auditor).json()['grants'][0]
    assert demo.post(f"/auditor/api/reviews/{grant['seq']}", headers=auditor,
                     json={'status': 'reviewed', 'revision': 0, 'note': 'Synthetic emergency explanation checked.'}).status_code == 200
    before = demo.post('/auditor/api/checkpoint', headers=auditor, json={}).json()
    assert before['ok']
    assert demo.post('/api/lab', json={'action': 'alter'}).status_code == 200
    assert demo.post('/api/lab', json={'action': 'alter'}).status_code == 409
    altered = demo.post('/auditor/api/verify', headers=auditor, json={}).json()
    assert not altered['ok'] and altered['reason'] == 'authentication tag mismatch'
    for path in ['/api/logs', '/api/export', '/api/reviews']:
        assert demo.get('/auditor' + path, headers=auditor).status_code == 409
    assert demo.post('/auditor/api/checkpoint', headers=auditor, json={}).status_code == 409
    assert demo.get('/hospital/api/patients', headers=doctor).status_code == 409
    assert demo.post('/api/lab', json={'action': 'restore'}).status_code == 200
    restored = demo.post('/auditor/api/verify', headers=auditor, json={}).json()
    assert restored['ok'] and restored['head_hash'] == before['head_hash']
    assert demo.get('/auditor/api/export', headers=auditor).json()['verification']['ok']


def test_reset_replaces_only_the_synthetic_workspace(demo, tmp_path):
    sentinel = tmp_path / 'ordinary-data.txt'
    sentinel.write_text('keep this', encoding='utf-8')
    original = demo.get('/api/demo').json()['generation']
    _, doctor = login(demo, 'dr.rao')
    created = demo.post('/hospital/api/patients', headers=doctor,
                        json={'name': 'Synthetic Reset Check', 'dob': '2000-01-01', 'sex': 'F'})
    assert created.status_code == 201
    assert demo.get('/api/demo').json()['patients'] == 7
    assert demo.post('/api/reset', json={'path': str(sentinel)}).status_code == 422
    reset = demo.post('/api/reset', json={}).json()
    assert reset['generation'] != original and reset['patients'] == 6
    assert demo.get('/hospital/api/me', headers=doctor).status_code == 401
    assert sentinel.read_text(encoding='utf-8') == 'keep this'


def test_demo_rejects_remote_hosts_and_cross_origin_mutations(demo):
    assert demo.get('/api/demo', headers={'Host': 'evil.example'}).status_code == 400
    assert demo.post('/api/reset', json={}, headers={'Origin': 'https://evil.example'}).status_code == 403
    assert demo.post('/api/reset', content='{}', headers={'Content-Type': 'text/plain'}).status_code == 415
    assert demo.get('/api/demo', headers={'Origin': 'https://evil.example'}).status_code == 403
    app = demo.app
    with TestClient(app, base_url='http://127.0.0.1', client=('192.0.2.1', 1234)) as remote:
        assert remote.get('/api/demo').status_code == 403


def test_demo_is_not_mounted_on_normal_hospital(tmp_path):
    cfg = Config(data_dir=str(tmp_path / 'normal'), pbkdf2_iters=1000)
    init_system(cfg, demo=False)
    with TestClient(hospital(cfg)) as normal:
        assert normal.get('/api/demo').status_code == 404
        assert normal.post('/api/reset', json={}).status_code in (404, 405)
    assert Path(cfg.root_keys).exists()
