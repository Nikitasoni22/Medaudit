"""Present the real hospital and auditor APIs together on disposable data only."""
import asyncio
import ipaddress
import os
import tempfile
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..auditlog.platformio import private_open
from ..auditor.app import create as auditor_app
from ..config import Config
from ..hospital.app import create as hospital_app
from ..setup import DEMO_PASSWORDS, USERS, init_system


class ResetIn(BaseModel):
    model_config = ConfigDict(extra='forbid')


class LabIn(ResetIn):
    action: Literal['alter', 'restore']


def create(workspace_root: str | None = None, pbkdf2_iters: int = 310_000) -> FastAPI:
    workspaces = []
    state = {}
    gate = asyncio.Lock()

    def fresh():
        directory = tempfile.TemporaryDirectory(prefix='medaudit-presentation-', dir=workspace_root)
        workspaces.append(directory)
        cfg = Config(data_dir=str(Path(directory.name) / 'data'), pbkdf2_iters=pbkdf2_iters,
                     checkpoint_interval=0)
        init_system(cfg, demo=True)
        state.update(cfg=cfg, hospital=hospital_app(cfg), auditor=auditor_app(cfg),
                     generation=uuid.uuid4().hex, original=None)

    def manifest():
        with state['hospital'].state.db.conn() as connection:
            patients = connection.execute('SELECT count(*) FROM patients').fetchone()[0]
        return {'synthetic': True, 'generation': state['generation'], 'patients': patients,
                'tampered': state['original'] is not None,
                'personas': [{'username': username, 'name': name, 'role': role,
                              'service': 'hospital', 'password': DEMO_PASSWORDS[username]}
                             for username, name, role in USERS] + [
                    {'username': 'auditor1', 'name': 'Neha Joshi', 'role': 'auditor',
                     'service': 'auditor', 'password': DEMO_PASSWORDS['auditor1']}]}

    fresh()

    @asynccontextmanager
    async def lifespan(app):
        yield
        for directory in workspaces:
            directory.cleanup()

    app = FastAPI(title='MedAudit presentation', docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)

    @app.middleware('http')
    async def local_only(request: Request, call_next):
        try:
            local = ipaddress.ip_address(request.client.host).is_loopback
        except (ValueError, AttributeError):
            local = False
        if not local:
            return JSONResponse({'detail': 'Presentation mode is available on this computer only.'}, status_code=403)
        origin = request.headers.get('origin')
        if origin and origin != f'{request.url.scheme}://{request.headers.get("host")}':
            return JSONResponse({'detail': 'Cross-origin presentation requests are refused.'}, status_code=403)
        if request.method in ('POST', 'PUT', 'PATCH', 'DELETE'):
            if request.headers.get('content-type', '').split(';')[0].lower() != 'application/json':
                return JSONResponse({'detail': 'Use application/json.'}, status_code=415)
        path = request.url.path
        if '/api/' in path:
            # Serialize demo transitions so reset/tamper cannot race an in-flight write.
            async with gate:
                if state['original'] is not None and path.startswith('/hospital/'):
                    return JSONResponse({'detail': 'Restore the tamper experiment before using patient tools.'}, status_code=409)
                response = await call_next(request)
        else:
            response = await call_next(request)
        response.headers.update({
            'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
            'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; "
                                       "frame-ancestors 'none'; object-src 'none'; base-uri 'none'"})
        return response

    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1', 'localhost', '[::1]'])

    @app.get('/api/demo')
    def info():
        return manifest()

    @app.post('/api/reset')
    def reset(body: ResetIn):
        fresh()
        return manifest()

    @app.post('/api/lab')
    def lab(body: LabIn):
        path = Path(state['cfg'].audit_dir) / 'audit.log'
        if body.action == 'alter':
            if state['original'] is not None:
                raise HTTPException(409, 'An experiment is already active. Restore it first.')
            original = path.read_bytes()
            lines = original.splitlines(keepends=True)
            if not lines:
                raise HTTPException(409, 'Generate patient activity before running the experiment.')
            fields = lines[0].split(b'|')
            ciphertext = bytearray.fromhex(fields[7].decode('ascii'))
            ciphertext[0] ^= 1
            fields[7] = ciphertext.hex().encode('ascii')
            lines[0] = b'|'.join(fields)
            changed = b''.join(lines)
        else:
            original = state['original']
            if original is None:
                raise HTTPException(409, 'No experiment needs restoring.')
            changed = original
        descriptor = private_open(str(path), os.O_WRONLY | os.O_TRUNC)
        try:
            os.write(descriptor, changed)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        state['original'] = original if body.action == 'alter' else None
        return {'tampered': state['original'] is not None}

    class Service:
        def __init__(self, name):
            self.name = name

        async def __call__(self, scope, receive, send):
            await state[self.name](scope, receive, send)

    app.mount('/hospital', Service('hospital'))
    app.mount('/auditor', Service('auditor'))
    app.mount('/assets', StaticFiles(directory=Path(__file__).parents[1] / 'static'))
    app.mount('/', StaticFiles(directory=Path(__file__).with_name('static'), html=True))
    return app
