import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';

import MFASignInStep from './MFASignInStep';

const mockAuth = {
  verifyMfa: jest.fn(),
  startMfaEnrollment: jest.fn(),
  confirmMfaEnrollment: jest.fn(),
  completeSignIn: jest.fn(),
};
jest.mock('../../context/AuthContext', () => ({ useAuth: () => mockAuth }));

describe('MFASignInStep', () => {
  beforeEach(() => Object.values(mockAuth).forEach((f) => f.mockReset()));

  it('verifies a code and shows the server error on a wrong one', async () => {
    mockAuth.verifyMfa.mockResolvedValueOnce({ success: false, error: 'Invalid code' })
      .mockResolvedValueOnce({ success: true });
    render(<MFASignInStep mode="verify" mfaToken="tok" onRestart={jest.fn()} />);

    fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '111111' } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid code');

    fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '222222' } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(mockAuth.verifyMfa).toHaveBeenLastCalledWith('tok', '222222'));
  });

  it('accepts a recovery code instead', async () => {
    mockAuth.verifyMfa.mockResolvedValue({ success: true });
    render(<MFASignInStep mode="verify" mfaToken="tok" onRestart={jest.fn()} />);
    fireEvent.click(screen.getByText('Use a recovery code'));
    fireEvent.change(screen.getByLabelText('Recovery code'), { target: { value: 'abcde-fghij' } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(mockAuth.verifyMfa).toHaveBeenCalledWith('tok', 'abcde-fghij'));
  });

  it('goes back to the password form when the sign-in expired', async () => {
    const onRestart = jest.fn();
    mockAuth.verifyMfa.mockResolvedValue({ success: false, restart: true, error: 'Sign in again' });
    render(<MFASignInStep mode="verify" mfaToken="tok" onRestart={onRestart} />);
    fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '111111' } });
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
    await waitFor(() => expect(onRestart).toHaveBeenCalledWith('Sign in again'));
  });

  it('enrolls, shows recovery codes, and signs in only after they are acknowledged', async () => {
    mockAuth.startMfaEnrollment.mockResolvedValue({
      success: true, secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/SecureStor:alice?secret=JBSWY3DPEHPK3PXP',
    });
    const session = { token: 't', user: { id: 'u' } };
    mockAuth.confirmMfaEnrollment.mockResolvedValue({ success: true, session, recoveryCodes: ['aaaaa-bbbbb', 'ccccc-ddddd'] });

    render(<MFASignInStep mode="enroll" mfaToken="tok" onRestart={jest.fn()} />);
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument();
    expect(screen.getByTestId('mfa-qr')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Verification code'), { target: { value: '123456' } });
    fireEvent.click(screen.getByRole('button', { name: 'Turn on and sign in' }));

    expect(await screen.findByTestId('recovery-codes')).toHaveTextContent('aaaaa-bbbbb');
    expect(mockAuth.completeSignIn).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'I saved my codes, continue' }));
    expect(mockAuth.completeSignIn).toHaveBeenCalledWith(session);
  });
});
