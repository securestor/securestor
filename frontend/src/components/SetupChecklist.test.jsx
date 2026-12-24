import { fireEvent, render, screen } from '@testing-library/react';
import { useDashboard } from '../context/DashboardContext';
import SetupChecklist from './SetupChecklist';

jest.mock('../context/DashboardContext', () => ({ useDashboard: jest.fn() }));

test('a task opens the page it is about', async () => {
  const setActiveTab = jest.fn();
  useDashboard.mockReturnValue({ setActiveTab });
  global.fetch = jest.fn().mockResolvedValue({ ok: true, json: async () => ({ tasks: [
    { title: 'Change Initial Password', priority: 'critical', completed: false, action_url: 'profile', action_label: 'Change Password' },
  ] }) });
  render(<SetupChecklist />);
  fireEvent.click(await screen.findByRole('button', { name: /Change Password/ }));
  expect(setActiveTab).toHaveBeenCalledWith('profile');
});
