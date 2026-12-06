import React, { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import Drawer from '@mui/material/Drawer';
// eslint-disable-next-line custom-rules/no-deprecated-components -- covers the MUI Dialog still used across the app
import Dialog from '@mui/material/Dialog';
import testRender from '../utils/tests/test-render';
import { MESSAGING$ } from '../relay/environment';
import Message from './Message';

const WithDrawer = () => {
  const [open, setOpen] = useState(true);
  return (
    <>
      <Message />
      <Drawer anchor="right" open={open} onClose={() => setOpen(false)}>
        <button type="button" onClick={() => setOpen(false)}>Close panel</button>
      </Drawer>
    </>
  );
};

describe('Message', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('should show a warning sent through the messaging service as a warning', async () => {
    testRender(<Message />);
    act(() => MESSAGING$.notifyWarning('Some variables are missing'));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Some variables are missing');
    expect(alert.className).toMatch(/Warning/);
  });

  it('should show a message raised while a drawer is open inside the drawer, not hidden from assistive technology', async () => {
    testRender(<WithDrawer />);
    await screen.findByRole('button', { name: 'Close panel' });
    act(() => MESSAGING$.notifyError('Observable is not correctly formatted'));
    const alert = await screen.findByRole('alert');
    // Inside the element the drawer focus trap keeps focus in.
    expect(alert.closest('.MuiDrawer-paper')).not.toBeNull();
    expect(alert.closest('[aria-hidden="true"]')).toBeNull();
    // Told apart from the drawer's own close button.
    expect(screen.getAllByRole('button', { name: /close/i })).toHaveLength(1);
  });

  it('should let the keyboard reach a message raised while a drawer is open', async () => {
    const { user } = testRender(<WithDrawer />);
    const panelButton = await screen.findByRole('button', { name: 'Close panel' });
    act(() => MESSAGING$.notifyError('Observable is not correctly formatted'));
    const alert = await screen.findByRole('alert');
    const closeMessage = within(alert).getByRole('button', { name: 'Dismiss' });

    panelButton.focus();
    await user.tab();

    expect(closeMessage).toHaveFocus();
  });

  it('should keep a message on screen when the drawer it was shown in closes', async () => {
    const { user } = testRender(<WithDrawer />);
    act(() => MESSAGING$.notifyError('Observable is not correctly formatted'));
    const alert = await screen.findByRole('alert');
    expect(alert.closest('.MuiDrawer-paper')).not.toBeNull();

    await user.click(screen.getByRole('button', { name: 'Close panel' }));

    await waitFor(() => expect(document.querySelector('.MuiDrawer-paper')).toBeNull());
    const alertAfterClose = await screen.findByRole('alert');
    expect(alertAfterClose).toHaveTextContent('Observable is not correctly formatted');
    expect(alertAfterClose.closest('[aria-hidden="true"]')).toBeNull();
  });

  it('should show a message raised while a dialog is open inside the dialog', async () => {
    testRender(
      <>
        <Message />
        <Dialog open>
          <button type="button">Confirm</button>
        </Dialog>
      </>,
    );
    await screen.findByRole('button', { name: 'Confirm' });
    act(() => MESSAGING$.notifySuccess('Saved'));
    const alert = await screen.findByRole('alert');
    // Inside the element the dialog focus trap keeps focus in, and inside the modal dialog itself.
    expect(alert.closest('.MuiDialog-container')).not.toBeNull();
    expect(screen.getByRole('dialog')).toContainElement(alert);
    expect(alert.closest('[aria-hidden="true"]')).toBeNull();
  });

  it('should render the action of a success message and call it on click', async () => {
    const onClick = vi.fn();
    testRender(<Message />);
    act(() => MESSAGING$.notifySuccess('Observable created and added to the Report', { action: { label: 'Undo', onClick } }));
    const undo = await screen.findByRole('button', { name: 'Undo' });
    fireEvent.click(undo);
    expect(onClick).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByText('Observable created and added to the Report')).toBeNull());
  });

  it('should keep the close button next to the action', async () => {
    const onClick = vi.fn();
    testRender(<Message />);
    act(() => MESSAGING$.notifySuccess('Observable created and added to the Report', { action: { label: 'Undo', onClick } }));
    const close = await screen.findByRole('button', { name: 'Dismiss' });
    fireEvent.click(close);
    expect(onClick).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.queryByText('Observable created and added to the Report')).toBeNull());
  });

  it('should center the action and the close button on the message line', async () => {
    testRender(<Message />);
    act(() => MESSAGING$.notifySuccess('Observable created and added to the Report', { action: { label: 'Undo', onClick: vi.fn() } }));
    const undo = await screen.findByRole('button', { name: 'Undo' });
    const actionArea = undo.closest('.MuiAlert-action') as HTMLElement;
    expect(actionArea).toContainElement(screen.getByRole('button', { name: 'Dismiss' }));
    expect(getComputedStyle(actionArea).alignItems).toBe('center');
    expect(getComputedStyle(actionArea).paddingTop).toBe('0px');
  });

  it('should announce a message with an action as a status', async () => {
    testRender(<Message />);
    act(() => MESSAGING$.notifySuccess('Observable created and added to the Report', { action: { label: 'Undo', onClick: vi.fn() } }));
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('Observable created and added to the Report');
  });

  it('should not hide a message with an action while it has focus', async () => {
    vi.useFakeTimers();
    testRender(<Message />);
    act(() => MESSAGING$.notifySuccess('Observable created and added to the Report', { action: { label: 'Undo', onClick: vi.fn() } }));
    // the messaging service is debounced
    await act(async () => {
      await vi.advanceTimersByTimeAsync(600);
    });
    const undo = screen.getByRole('button', { name: 'Undo' });
    act(() => undo.focus());
    await act(async () => {
      await vi.advanceTimersByTimeAsync(10000);
    });
    expect(screen.queryByText('Observable created and added to the Report')).not.toBeNull();
    act(() => undo.blur());
    await act(async () => {
      await vi.advanceTimersByTimeAsync(9000);
    });
    // The exit transition starts once the message is closed
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(screen.queryByText('Observable created and added to the Report')).toBeNull();
  });
});
