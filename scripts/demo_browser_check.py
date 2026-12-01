"""One-tab presentation acceptance check on a disposable workspace."""
from pathlib import Path
import subprocess
import sys
import time
import urllib.request

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[1]


def main():
    output = ROOT / '.cache' / 'demo-preview'
    output.mkdir(parents=True, exist_ok=True)
    process = subprocess.Popen([sys.executable, '-m', 'uvicorn', 'medaudit.demo.app:create',
                                '--factory', '--port', '18002', '--log-level', 'error'], cwd=ROOT,
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        for _ in range(150):
            try:
                urllib.request.urlopen('http://127.0.0.1:18002/api/demo', timeout=1)
                break
            except OSError:
                if process.poll() is not None:
                    raise RuntimeError(process.stderr.read().decode())
                time.sleep(.1)
        else:
            raise RuntimeError('Presentation startup timeout')
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page(viewport={'width': 1440, 'height': 1050})
            errors = []
            page.on('pageerror', lambda error: errors.append(str(error)))
            page.goto('http://127.0.0.1:18002')
            page.get_by_role('heading', name='Your secure care demo.').wait_for()
            expect(page.get_by_role('button', name='MedAudit overview', exact=True)).to_be_visible()
            logo = page.locator('.header-main .brand-symbol')
            expect(logo).to_be_visible()
            assert logo.evaluate('image => image.complete && image.naturalWidth > 0'), 'Brand asset did not load'
            assert page.request.get('http://127.0.0.1:18002/assets/brand-mark.svg').status == 200
            expect(page.get_by_role('button', name='Start guided demo', exact=True)).to_be_enabled()
            page.screenshot(path=str(output / 'overview.png'), full_page=True)
            page.get_by_role('button', name='Switch to Pooja Mehta', exact=True).click()
            expect(page.get_by_label('Presenting as')).to_have_value('nurse.mehta')
            expect(page.get_by_label('Clinical notes', exact=True)).not_to_be_editable()
            page.get_by_role('button', name='Overview', exact=True).click()
            page.get_by_role('button', name='Start guided demo', exact=True).click()
            expect(page.get_by_label('Presenting as')).to_have_value('recep.iyer')
            notes = page.locator('.presenter-notes')
            expect(notes).not_to_have_attribute('open', '')
            notes.get_by_text('Presenter notes', exact=True).click()
            expect(notes).to_contain_text('Reception can register a patient')
            notes.get_by_text('Presenter notes', exact=True).click()
            page.get_by_role('button', name='Fill sample details', exact=True).click()
            def unavailable(route):
                if route.request.method == 'POST':
                    route.fulfill(status=503, json={'detail': 'audit log unavailable: request refused'})
                else:
                    route.continue_()
            page.route('**/hospital/api/patients', unavailable)
            page.get_by_role('button', name='Register patient', exact=True).click()
            expect(page.get_by_role('alert')).to_contain_text('audit log unavailable')
            expect(page.get_by_label('Full name', exact=True)).to_have_value('Maya Kapoor')
            expect(page.get_by_role('button', name='Register patient', exact=True)).to_be_enabled()
            page.unroute('**/hospital/api/patients', unavailable)
            page.get_by_role('button', name='Register patient', exact=True).click()
            expect(page.get_by_role('status')).to_contain_text('registered')
            expect(page.get_by_role('heading', name='Maya Kapoor', exact=True)).to_be_visible()
            expect(page.get_by_label('Diagnosis', exact=True)).to_have_count(0)
            page.get_by_role('button', name='Next step', exact=True).click()
            expect(page.get_by_label('Presenting as')).to_have_value('dr.rao')
            expect(page.get_by_label('Diagnosis', exact=True)).to_be_editable()
            page.screenshot(path=str(output / 'clinical.png'), full_page=True)
            page.get_by_label('Clinical notes', exact=True).fill('Synthetic demo: care plan reviewed.')
            page.get_by_role('button', name='Save clinical record', exact=True).click()
            expect(page.get_by_role('status')).to_contain_text('saved')
            page.get_by_role('button', name='Next step', exact=True).click()
            expect(page.get_by_label('Presenting as')).to_have_value('dr.sen')
            expect(page.get_by_role('heading', name='Clinical record restricted', exact=True)).to_be_visible()
            expect(page.get_by_label('Clinical notes', exact=True)).to_have_count(0)
            assert 'care plan reviewed' not in page.locator('#workspace').inner_text()
            page.get_by_role('button', name='Next step', exact=True).click()
            expect(page.get_by_label('Presenting as')).to_have_value('nurse.mehta')
            expect(page.get_by_label('Clinical notes', exact=True)).not_to_be_editable()
            page.get_by_role('button', name='Next step', exact=True).click()
            page.get_by_label('Emergency justification', exact=True).fill('Synthetic demo: urgent assessment after patient collapse.')
            page.get_by_role('button', name='Request emergency access', exact=True).click()
            expect(page.get_by_label('Clinical notes', exact=True)).to_be_editable()
            expect(page.get_by_role('status')).to_contain_text('Emergency access')
            page.get_by_role('button', name='Next step', exact=True).click()
            page.get_by_role('button', name='Test clinical access', exact=True).click()
            expect(page.get_by_role('status')).to_contain_text('403')
            page.get_by_role('button', name='Next step', exact=True).click()
            expect(page.get_by_role('heading', name='Your evidence checks out.', exact=True)).to_be_visible()
            expect(page.get_by_role('button', name='Export JSON', exact=True)).to_be_enabled()
            page.screenshot(path=str(output / 'evidence.png'), full_page=True)
            page.get_by_label('Review note', exact=True).first.fill('Synthetic emergency justification checked; appropriate access.')
            page.get_by_role('button', name='Save review', exact=True).first.click()
            expect(page.get_by_role('status')).to_contain_text('Review saved')
            with page.expect_download() as downloaded:
                page.get_by_role('button', name='Export JSON', exact=True).click()
            import json
            evidence = json.loads(Path(downloaded.value.path()).read_text())
            assert evidence['verification']['ok']
            assert any(row['event'] == 'BREAK_GLASS' for row in evidence['rows'])
            page.get_by_role('button', name='Next step', exact=True).click()
            page.get_by_role('button', name='Alter one audit record', exact=True).click()
            expect(page.get_by_role('heading', name='Tampering detected.', exact=True)).to_be_visible()
            page.screenshot(path=str(output / 'tamper.png'), full_page=True)
            page.get_by_role('button', name='Try evidence export', exact=True).click()
            expect(page.get_by_role('status')).to_contain_text('409')
            page.get_by_role('button', name='Restore original log', exact=True).click()
            expect(page.get_by_role('heading', name='Your evidence checks out.', exact=True)).to_be_visible()
            page.get_by_role('button', name='Finish walkthrough', exact=True).click()
            page.get_by_role('button', name='Integrity lab', exact=True).click()
            page.get_by_role('button', name='Alter one audit record', exact=True).click()
            page.reload()
            expect(page.get_by_role('heading', name='Tampering detected.', exact=True)).to_be_visible()
            page.get_by_role('button', name='Restore original log', exact=True).click()
            expect(page.get_by_role('heading', name='Your evidence checks out.', exact=True)).to_be_visible()
            page.get_by_role('button', name='Engineering', exact=True).click()
            expect(page.get_by_role('heading', name='Engineering assurance')).to_be_visible()
            page.get_by_role('button', name='Evaluate policy', exact=True).click()
            expect(page.get_by_role('status')).to_contain_text('Simulation')
            # Switching away must revoke the auditor session and clear its evidence view.
            with page.expect_response(lambda response: response.url.endswith('/auditor/api/logout')) as logout:
                page.get_by_label('Presenting as').select_option('dr.rao')
            expect(page.get_by_label('Diagnosis', exact=True)).to_be_editable()
            assert logout.value.status == 200
            old_auth = logout.value.request.headers['authorization']
            assert page.request.get('http://127.0.0.1:18002/auditor/api/me',
                                    headers={'Authorization': old_auth}).status == 401
            expect(page.get_by_role('button', name='Export JSON', exact=True)).to_have_count(0)
            page.get_by_label('Presenting as').select_option('recep.iyer')
            page.get_by_role('button', name='New patient', exact=True).click()
            page.get_by_label('Full name', exact=True).fill('Synthetic Invalid Date')
            page.get_by_label('Date of birth', exact=True).fill('2999-01-01')
            page.get_by_role('button', name='Register patient', exact=True).click()
            expect(page.get_by_role('alert')).to_contain_text('future')
            # Reset is explicit; cancel leaves the current form and data intact.
            page.once('dialog', lambda dialog: dialog.dismiss())
            page.get_by_role('button', name='Reset demo', exact=True).click()
            expect(page.get_by_label('Full name', exact=True)).to_have_value('Synthetic Invalid Date')
            page.once('dialog', lambda dialog: dialog.accept())
            page.get_by_role('button', name='Reset demo', exact=True).click()
            expect(page.get_by_role('heading', name='Your secure care demo.')).to_be_visible()
            expect(page.get_by_role('status')).to_contain_text('reset')
            assert len(page.context.pages) == 1, 'Demo opened another tab'
            for width, height in [(390, 844), (768, 1024)]:
                page.set_viewport_size({'width': width, 'height': height})
                assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), f'Overflow at {width}'
                page.get_by_role('button', name='Start guided demo', exact=True).click()
                expect(page.get_by_label('Presenting as')).to_have_value('recep.iyer')
                page.screenshot(path=str(output / f'guided-{width}.png'), full_page=True)
                page.get_by_role('button', name='End tour', exact=True).click()
                page.get_by_role('button', name='Overview', exact=True).click()
            assert not errors, errors
            browser.close()
            print('PASS: single tab, six personas, guided care/restrictions/emergency/review, exports, tamper recovery, reset, mobile/tablet; no page errors.')
    finally:
        process.terminate()
        process.wait(timeout=10)


if __name__ == '__main__':
    main()
