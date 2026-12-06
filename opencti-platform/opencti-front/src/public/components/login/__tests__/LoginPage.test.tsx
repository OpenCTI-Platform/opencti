import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import LoginPage from '../LoginPage';
import { UNREAD_TOASTS_SESSION_KEY_PREFIX } from '../../../../utils/NewsFeed';
import type { LoginRootPublicQuery$data } from '../../../__generated__/LoginRootPublicQuery.graphql';

vi.mock('../LoginLayout', () => ({ default: ({ children }: { children: React.ReactNode }) => <div>{children}</div> }));
vi.mock('../LoginForm', () => ({ default: () => <div>login-form</div> }));
vi.mock('../ResetPassword', () => ({ default: () => null }));
vi.mock('../ExternalAuths', () => ({ default: () => null }));
vi.mock('../AlertLogout', () => ({ default: () => null }));
vi.mock('../AlertFlashError', () => ({ default: () => null }));
vi.mock('../AlertValidateOtp', () => ({ default: () => null }));
vi.mock('../AlertChangePwd', () => ({ default: () => null }));
vi.mock('../AlertMfa', () => ({ default: () => null }));
vi.mock('../ForcePasswordChange', () => ({ default: () => null }));
vi.mock('../LoginMarkdown', () => ({ default: () => null }));
vi.mock('../ConsentMessage', () => ({ default: () => null }));
vi.mock('../loginContext', () => ({ useLoginContext: () => ({ resetPwdStep: undefined, forcePasswordChange: false }) }));
vi.mock('../../../../components/i18n', () => ({ useFormatter: () => ({ t_i18n: (s: string) => s }) }));

const settings = {
  platform_consent_message: null,
  platform_login_message: null,
  platform_providers: [{ type: 'FORM' }],
} as unknown as LoginRootPublicQuery$data['publicSettings'];

describe('LoginPage', () => {
  afterEach(() => {
    sessionStorage.clear();
  });

  it('re-arms the toasts of the unread news feed items when it is displayed', () => {
    sessionStorage.setItem(`${UNREAD_TOASTS_SESSION_KEY_PREFIX}-user-1`, 'true');
    sessionStorage.setItem('another-key', 'value');
    render(<LoginPage settings={settings} />);
    expect(screen.getByText('login-form')).toBeInTheDocument();
    expect(sessionStorage.getItem(`${UNREAD_TOASTS_SESSION_KEY_PREFIX}-user-1`)).toBeNull();
    expect(sessionStorage.getItem('another-key')).toBe('value');
  });
});
