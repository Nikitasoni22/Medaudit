"""Browser regression for visible validation and durable patient registration."""
from datetime import date, timedelta

from playwright.sync_api import expect

from medaudit.setup import DEMO_PASSWORDS


def check_registration(page):
    page.get_by_role('button', name='Staff workspace', exact=False).click()
    page.get_by_role('button', name='Register patient', exact=True).click()
    page.get_by_label('Full name', exact=True).fill('Synthetic Registration Check')
    page.get_by_label('Date of birth', exact=True).fill((date.today() + timedelta(days=14)).isoformat())
    page.get_by_label('Ward', exact=True).fill('56')
    register = page.get_by_role('button', name='Register', exact=True)
    register.click()
    # The alert must be in the active workspace, not the hidden login screen.
    expect(page.locator('#app').get_by_role('alert')).to_contain_text('future')
    expect(page.get_by_label('Full name', exact=True)).to_have_value('Synthetic Registration Check')

    page.get_by_label('Date of birth', exact=True).fill('2000-12-12')
    page.get_by_label('Full name', exact=True).fill('   ')
    register.click()
    expect(page.locator('#app').get_by_role('alert')).to_contain_text('name')
    page.get_by_label('Full name', exact=True).fill('Synthetic Registration Check')

    def unavailable(route):
        if route.request.method == 'POST':
            route.fulfill(status=503, json={'detail': 'audit log unavailable: request refused'})
        else:
            route.continue_()

    page.route('**/api/patients', unavailable)
    try:
        register.click()
        expect(page.locator('#app').get_by_role('alert')).to_contain_text('audit log unavailable')
        expect(register).to_be_enabled()
        expect(page.get_by_label('Date of birth', exact=True)).to_have_value('2000-12-12')
    finally:
        page.unroute('**/api/patients', unavailable)

    with page.expect_response(lambda response: response.url.endswith('/api/patients')
                             and response.request.method == 'POST') as saved:
        register.click()
    assert saved.value.status == 201
    patient_id = saved.value.json()['pid']
    expect(page.get_by_role('heading', name='Synthetic Registration Check', exact=False)).to_be_visible()
    expect(page.locator('#app').get_by_role('status')).to_contain_text('registered')
    expect(page.get_by_label('Diagnosis', exact=True)).to_be_visible()

    page.reload()
    page.get_by_label('Username', exact=True).fill('dr.rao')
    page.get_by_label('Password', exact=True).fill(DEMO_PASSWORDS['dr.rao'])
    page.get_by_role('button', name='Sign in to hospital').click()
    row = page.get_by_role('row').filter(has=page.get_by_role('button', name='Synthetic Registration Check', exact=True))
    expect(row).to_contain_text(patient_id)
    expect(row).to_contain_text('2000-12-12')
    expect(row).to_contain_text('56')

    page.get_by_role('button', name='Sign out', exact=True).click()
    page.get_by_label('Username', exact=True).fill('recep.iyer')
    page.get_by_label('Password', exact=True).fill(DEMO_PASSWORDS['recep.iyer'])
    page.get_by_role('button', name='Sign in to hospital').click()
    page.get_by_role('button', name='Register patient', exact=True).click()
    page.get_by_label('Full name', exact=True).fill('Synthetic Reception Registration')
    page.get_by_label('Date of birth', exact=True).fill('1995-03-20')
    page.get_by_role('button', name='Register', exact=True).click()
    expect(page.get_by_role('heading', name='Synthetic Reception Registration', exact=False)).to_be_visible()
    expect(page.locator('#app').get_by_role('status')).to_contain_text('registered')
    expect(page.get_by_label('Diagnosis', exact=True)).to_have_count(0)
