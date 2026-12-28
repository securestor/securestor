import React, { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { Modal } from './Modal';

const Page = ({ onClose = () => {}, children, ...props }) => {
  const [shown, setShown] = useState(false);
  return (
    <>
      <button onClick={() => setShown(true)}>Open</button>
      {shown && (
        <Modal title="Edit role" onClose={() => { onClose(); setShown(false); }} footer={<button>Save</button>} {...props}>
          {children || <input aria-label="Name" />}
        </Modal>
      )}
    </>
  );
};
const openIt = async (props) => {
  render(<Page {...props} />);
  await userEvent.click(screen.getByText('Open'));
  return screen.getByRole('dialog', { name: 'Edit role' });
};

describe('Modal', () => {
  it('starts in the first field and gives the focus back after Escape', async () => {
    await openIt();
    expect(screen.getByLabelText('Name')).toHaveFocus();
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByText('Open')).toHaveFocus();
  });

  it('gives the focus back also when a field takes it by itself', async () => {
    await openIt({ children: <input aria-label="Name" autoFocus /> });
    await userEvent.keyboard('{Escape}');
    expect(screen.getByText('Open')).toHaveFocus();
  });

  it('keeps Tab inside, in both directions', async () => {
    await openIt();
    await userEvent.tab();
    expect(screen.getByText('Save')).toHaveFocus();
    await userEvent.tab();
    expect(screen.getByRole('button', { name: /close$/i })).toHaveFocus();
    await userEvent.tab({ shift: true });
    expect(screen.getByText('Save')).toHaveFocus();
  });

  it('does not move the focus while someone types', async () => {
    const Form = () => {
      const [v, setV] = useState('');
      return <Modal title="Form" onClose={() => {}}><input aria-label="A" /><input aria-label="B" value={v} onChange={(e) => setV(e.target.value)} /></Modal>;
    };
    render(<Form />);
    await userEvent.type(screen.getByLabelText('B'), 'hello');
    expect(screen.getByLabelText('B')).toHaveValue('hello');
    expect(screen.getByLabelText('B')).toHaveFocus();
  });

  it('closes on a click beside it, unless it is a form', async () => {
    const onClose = vi.fn();
    const { unmount } = render(<Modal title="Details" onClose={onClose} />);
    fireEvent.click(screen.getByRole('presentation'));
    expect(onClose).toHaveBeenCalledTimes(1);
    unmount();
    render(<Modal title="Form" onClose={onClose} keepOpen />);
    fireEvent.click(screen.getByRole('presentation'));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('cannot be closed while busy', () => {
    const onClose = vi.fn();
    render(<Modal title="Form" onClose={onClose} busy />);
    fireEvent.keyDown(document, { key: 'Escape' });
    fireEvent.keyDown(document, { key: 'Tab' });
    fireEvent.click(screen.getByRole('presentation'));
    expect(onClose).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: /close$/i })).toBeDisabled();
  });

  it('closes only the window on top', () => {
    const below = vi.fn();
    const above = vi.fn();
    render(<><Modal title="Below" onClose={below} /><Modal title="Above" onClose={above} /></>);
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(above).toHaveBeenCalledTimes(1);
    expect(below).not.toHaveBeenCalled();
  });
});

// Every window must be announced as one. Overlays that are not windows are listed.
it('has no overlay without a dialog role', () => {
  const files = import.meta.glob('/src/**/*.jsx', { query: '?raw', import: 'default', eager: true });
  const notWindows = ['/src/components/UserManagementDashboard.jsx', '/src/layouts/DashboardLayout/Sidebar.jsx'];
  const missing = Object.entries(files)
    .filter(([path, text]) => text.includes('fixed inset-0') && !/role="(alert)?dialog"/.test(text) && !path.includes('.test.') && !notWindows.includes(path))
    .map(([path]) => path);
  expect(Object.keys(files).length).toBeGreaterThan(100);
  expect(missing).toEqual([]);
});
