import React from 'react';
import { describe, it, expect, vi, beforeEach, Mock } from 'vitest';
import { screen } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../../../utils/tests/test-render';
import UserEditionPassword from '../edition/UserEditionPassword';
import type { UserEditionPassword_user$key } from '../edition/__generated__/UserEditionPassword_user.graphql';
import { commitMutation, MESSAGING$ } from '../../../../../relay/environment';

vi.mock('react-relay', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-relay')>();
  return new Proxy(actual, {
    get(target, prop) {
      // The tests give the fragment data directly.
      if (prop === 'useFragment') {
        return (_fragment: unknown, data: unknown) => data;
      }
      return target[prop as keyof typeof target];
    },
  });
});

vi.mock('../../../../../relay/environment', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../../relay/environment')>();
  return {
    ...actual,
    commitMutation: vi.fn(),
    handleError: vi.fn(),
    MESSAGING$: {
      notifySuccess: vi.fn(),
      notifyError: vi.fn(),
    },
  };
});

vi.mock('../../../common/form/PasswordPolicies', () => ({
  default: ({ audience, hideHistory }: { audience?: string; hideHistory?: boolean }) => (
    <div>{`PasswordPolicies audience=${audience} hideHistory=${hideHistory}`}</div>
  ),
}));

// Keep the real capability constants: `*.entries.ts` files read them at import time.
vi.mock('../../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../utils/hooks/useGranted')>()),
  default: () => true,
  isBypassUser: () => true,
}));

// The fragment data, given as the fragment key since useFragment is mocked.
const asUserKey = (user: Record<string, unknown>) => user as unknown as UserEditionPassword_user$key;

describe('UserEditionPassword', () => {
  const baseUser = {
    id: 'user-1',
    external: false,
    account_status: 'Active',
    password_valid_until: null,
  };

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('renders force password change button for internal active users', () => {
    testRender(<UserEditionPassword user={asUserKey(baseUser)} />);
    expect(screen.getByRole('button', { name: 'Force password change' })).toBeDefined();
  });

  it('hides force password change button for external users', () => {
    testRender(<UserEditionPassword user={asUserKey({ ...baseUser, external: true })} />);
    expect(screen.queryByRole('button', { name: 'Force password change' })).toBeNull();
  });

  it('hides force password change button for locked users', () => {
    testRender(<UserEditionPassword user={asUserKey({ ...baseUser, account_status: 'Locked' })} />);
    expect(screen.queryByRole('button', { name: 'Force password change' })).toBeNull();
  });

  it('commits force password change mutation with password_valid_until', async () => {
    const { user } = testRender(<UserEditionPassword user={asUserKey(baseUser)} />);

    await user.click(screen.getByRole('button', { name: 'Force password change' }));

    const commitMutationMock = commitMutation as Mock;
    expect(commitMutationMock).toHaveBeenCalledWith(expect.objectContaining({
      variables: {
        id: 'user-1',
        input: {
          key: 'password_valid_until',
          value: [expect.any(String)],
        },
      },
    }));

    const config = commitMutationMock.mock.calls[0][0];
    config.onCompleted?.();
    expect(MESSAGING$.notifySuccess).toHaveBeenCalledWith('Password change will be required at next login');
  });

  it('submits password update mutation', async () => {
    const { user } = testRender(<UserEditionPassword user={asUserKey(baseUser)} />);

    await user.type(screen.getByLabelText('Password'), 'NewPassword123!');
    await user.type(screen.getByLabelText('Confirmation'), 'NewPassword123!');
    await user.click(screen.getByRole('button', { name: 'Update' }));

    const commitMutationMock = commitMutation as Mock;
    expect(commitMutationMock).toHaveBeenCalledWith(expect.objectContaining({
      variables: {
        id: 'user-1',
        input: {
          key: 'password',
          value: 'NewPassword123!',
        },
      },
    }));
  });

  it('renders formatted expiry date when provided', () => {
    // Midday, so that the day is the same in every time zone of the browser.
    testRender(<UserEditionPassword user={asUserKey({ ...baseUser, password_valid_until: '2026-01-02T12:00:00.000Z' })} />);
    expect(screen.getByText('Expiry: January 2, 2026')).toBeDefined();
  });

  it('renders the expiry date with the chosen date format', () => {
    testRender(
      <UserEditionPassword user={asUserKey({ ...baseUser, password_valid_until: '2026-01-02T12:00:00.000Z' })} />,
      { userContext: { ...createMockUserContext(), dateDisplay: { dateFormat: 'dmy_slash', timeFormat: 'auto' } } },
    );
    expect(screen.getByText('Expiry: 02/01/2026')).toBeDefined();
  });

  it('does not render expiry for invalid date', () => {
    testRender(<UserEditionPassword user={asUserKey({ ...baseUser, password_valid_until: 'not-a-date' })} />);
    expect(screen.queryByText(/^Expiry:/)).toBeNull();
  });

  it('words the password history rule for an admin setting the password of another user', () => {
    testRender(<UserEditionPassword user={asUserKey(baseUser)} />);
    expect(screen.getByText('PasswordPolicies audience=admin hideHistory=false')).toBeDefined();
  });

  it('words the password history rule for the account of the admin', () => {
    testRender(<UserEditionPassword user={asUserKey(baseUser)} />, { userContext: createMockUserContext({ me: { id: 'user-1' } }) });
    expect(screen.getByText('PasswordPolicies audience=self hideHistory=false')).toBeDefined();
  });

  it('hides the password history rule for accounts it does not apply to', () => {
    const { unmount } = testRender(<UserEditionPassword user={asUserKey({ ...baseUser, external: true })} />);
    expect(screen.getByText(/hideHistory=true/)).toBeDefined();
    unmount();
    testRender(<UserEditionPassword user={asUserKey({ ...baseUser, user_service_account: true })} />);
    expect(screen.getByText(/hideHistory=true/)).toBeDefined();
  });
});
