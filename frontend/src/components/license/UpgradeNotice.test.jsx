import React from 'react';
import '@testing-library/jest-dom';
import { render, screen } from '@testing-library/react';
import { UpgradeNotice } from './UpgradeNotice';

test('without the plan, a platform administrator can open the license screen', () => {
  render(<UpgradeNotice featureName="Transfer Bundles" requiredPlan="Enterprise" isSuperAdmin onOpenLicense={() => {}} />);
  expect(screen.getByText(/included in the Enterprise plan/)).toBeInTheDocument();
  expect(screen.getByRole('button', { name: 'Manage license' })).toBeInTheDocument();
});

test('with the plan but the wrong image, it asks for the image and not for a license', () => {
  render(<UpgradeNotice featureName="Transfer Bundles" requiredPlan="Enterprise" notInstalled isSuperAdmin onOpenLicense={() => {}} />);
  expect(screen.getByText(/Switch to the Enterprise image/)).toBeInTheDocument();
  expect(screen.queryByText(/current plan does not include it/)).not.toBeInTheDocument();
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});
