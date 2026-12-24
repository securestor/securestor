import React from 'react';
import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import { LicenseStatusBanner } from './LicenseStatusBanner';
import { ViewOnlyBanner } from './UpgradeNotice';
import { useLicense } from '../../context/LicenseContext';

jest.mock('../../context/LicenseContext', () => ({ useLicense: jest.fn() }));

const show = (entitlements) => {
  useLicense.mockReturnValue({ entitlements: { community: false, status: 'read_only', read_only: true, days_until_expiry: 0, ...entitlements } });
  render(<LicenseStatusBanner isSuperAdmin onOpenLicense={() => {}} />);
};

describe('license messages', () => {
  it('says that a license cannot be verified, not that it expired', () => {
    show({ unverified: true });
    expect(screen.getByRole('alert')).toHaveTextContent('license cannot be verified');
    expect(screen.queryByText(/expired/)).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Review license' })).toBeInTheDocument();
  });

  it('still says expired for an expired license', () => {
    show({});
    expect(screen.getByRole('alert')).toHaveTextContent('license has expired');
    expect(screen.getByRole('button', { name: 'Renew license' })).toBeInTheDocument();
  });

  it('explains a read-only screen the same way', () => {
    const { rerender } = render(<ViewOnlyBanner featureName="CRA Reporting" readOnlyLicense unverifiedLicense />);
    expect(screen.getByRole('status')).toHaveTextContent('cannot be verified, so CRA Reporting is read-only');
    expect(screen.getByRole('status')).not.toHaveTextContent('expired');
    rerender(<ViewOnlyBanner featureName="CRA Reporting" readOnlyLicense />);
    expect(screen.getByRole('status')).toHaveTextContent('has expired, so CRA Reporting');
  });
});
