import React from 'react';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import '@testing-library/jest-dom';
import { ConfirmDialogHost, confirmAction } from './index';

vi.mock('../../../hooks/useTranslation', () => ({ useTranslation: () => ({ t: (key) => key }) }));

const ask = (question) => {
  let answer;
  act(() => { answer = confirmAction({ action: 'delete', title: 'Delete "a"?', message: 'It is gone then.', ...question }); });
  return answer;
};

describe('confirmAction', () => {
  it('says no when nothing can show the question', async () => {
    expect(await confirmAction({ action: 'delete', title: 'x' })).toBe(false);
  });

  it('resolves to the answer and gives the focus back', async () => {
    render(<><button type="button">opener</button><ConfirmDialogHost /></>);
    screen.getByText('opener').focus();
    const yes = ask();
    expect(screen.getByRole('alertdialog', { name: 'Delete "a"?' })).toHaveAccessibleDescription('It is gone then.');
    expect(screen.getByText('confirm.cancel')).toHaveFocus();
    userEvent.click(screen.getByText('confirm.delete'));
    expect(await yes).toBe(true);
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(screen.getByText('opener')).toHaveFocus();

    const no = ask();
    userEvent.click(screen.getByText('confirm.cancel'));
    expect(await no).toBe(false);
  });

  it('closes on Escape without closing the window below', async () => {
    const below = vi.fn();
    document.addEventListener('keydown', below);
    render(<ConfirmDialogHost />);
    const answer = ask();
    userEvent.keyboard('{Escape}');
    expect(await answer).toBe(false);
    expect(below).not.toHaveBeenCalled();
    document.removeEventListener('keydown', below);
  });

  it('answers no to an open question when another one comes', async () => {
    render(<ConfirmDialogHost />);
    const first = ask();
    const second = ask({ title: 'Delete "b"?' });
    expect(await first).toBe(false);
    userEvent.click(screen.getByText('confirm.delete'));
    expect(await second).toBe(true);
  });
});
