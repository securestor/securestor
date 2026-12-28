import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';

import SSOConfiguration from './SSOConfiguration';
import { signInForm } from '../../extension';

vi.mock('../../context/ToastContext', () => ({ useToast: () => ({ showDeleted: vi.fn(), showError: vi.fn(), showSuccess: vi.fn() }) }));

vi.mock('../../context/LicenseContext', () => ({
  useEntitlement: () => ({ loading: false, available: true, licensed: true, requiredPlan: 'Team' }),
}));
vi.mock('../../extension', () => ({ signInForm: vi.fn() }));

const saved = { provider_id: 'p-1', provider_name: 'Example IdP', provider_type: 'saml', protocol: 'saml', saml_entity_id: 'https://idp.test/e' };
const originalFetch = global.fetch;

const edit = async () => {
  global.fetch = vi.fn(async (url) => ({
    ok: true, status: 200, json: async () => (/providers$/.test(url) ? [saved] : /roles/.test(url) ? { roles: [] } : saved),
  }));
  render(<SSOConfiguration />);
  await screen.findByText('Example IdP');
  fireEvent.click(screen.getByTitle('Edit'));
  await screen.findByText('SAML 2.0 Configuration');
};

afterEach(() => { global.fetch = originalFetch; });

it('gives the SAML form the saved settings and takes its changes', async () => {
  signInForm.mockReturnValue(({ formData, onChange }) => (
    <input aria-label="entity" value={formData.saml_entity_id} onChange={(e) => onChange('saml_entity_id', e.target.value)} />
  ));
  await edit();
  expect(screen.getByLabelText('entity')).toHaveValue('https://idp.test/e');
  fireEvent.change(screen.getByLabelText('entity'), { target: { value: 'https://idp.test/new' } });
  expect(screen.getByLabelText('entity')).toHaveValue('https://idp.test/new');
  expect(signInForm).toHaveBeenCalledWith('saml');
});

it('without the form, says that this image does not contain it and offers no new SAML provider', async () => {
  signInForm.mockReturnValue(null);
  await edit();
  expect(screen.getByText(/does not contain the SAML settings/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  fireEvent.click(screen.getByRole('button', { name: 'Add SSO Provider' }));
  expect(await screen.findByRole('option', { name: 'SAML 2.0 (Team plan)' })).toBeDisabled();
});
