import React from 'react';
import { act, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Route, Routes } from 'react-router';
import testRender, { createMockUserContext } from '../../utils/tests/test-render';
import { AppDataProvider } from '../../utils/hooks/useAppData';
import AuthBoundary from './AuthBoundary';
import { boundaryWrapper } from './Error';
import StixObjectOrStixRelationship from './StixObjectOrStixRelationship';

vi.mock('../../public/LoginRoot', () => ({
  default: ({ type }: { type: string }) => <div>{`Login page ${type}`}</div>,
}));

// The lookup by ID runs in the environment of the application: here it answers that nothing has this ID
vi.mock('../../relay/environment', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../relay/environment')>(),
  QueryRenderer: ({ render }: { render: (data: unknown) => React.ReactNode }) => render({ props: { stixObjectOrStixRelationship: null } }),
}));

const NOT_FOUND_PAGE = 'This page is not found on this OpenCTI application.';
const LOGIN_PAGE = 'Login page LOGIN';
const ERROR_PAGE = /An unknown error occurred/;

const openShortIdUrl = (isFeatureEnabled = true) => {
  const { relayEnv } = testRender(
    <AuthBoundary>
      <AppDataProvider isPublicRoute={false}>
        <Routes>
          <Route path="/dashboard/id/:id" element={boundaryWrapper(StixObjectOrStixRelationship)} />
        </Routes>
      </AppDataProvider>
    </AuthBoundary>,
    {
      route: '/dashboard/id/IR-42',
      userContext: createMockUserContext({
        settings: { platform_feature_flags: [{ id: 'CASE_NUMBERING', enable: isFeatureEnabled }] },
        schema: { sdos: [], scos: [], smos: [], scrs: [] },
      }),
    },
  );
  return relayEnv;
};

// As thrown by the network layer when the response carries an error
const responseError = (code: string, message: string) => Object.assign(
  new Error('Relay request for `StixDomainObjectByShortIdQuery` failed'),
  { res: { errors: [{ message, extensions: { code } }] } },
);

describe('Open a URL carrying a short ID', () => {
  beforeEach(() => {
    // React logs the errors its boundaries catch
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.mocked(console.error).mockRestore();
  });

  it('shows Not found when no entity has the short ID', async () => {
    const relayEnv = openShortIdUrl();
    await act(async () => {
      relayEnv.mock.resolveMostRecentOperation({ data: { stixDomainObjectsByShortId: [] } });
    });
    expect(await screen.findByText(NOT_FOUND_PAGE)).toBeInTheDocument();
  });

  it.each([
    ['RFC-OCTI-0025/TST-043 TST-045', 'the login page', 'the caller is not authenticated', responseError('AUTH_REQUIRED', 'You must be logged in to do this.'), LOGIN_PAGE],
    ['RFC-OCTI-0025/TST-043 TST-045', 'Not found', 'the access is refused', responseError('FORBIDDEN_ACCESS', 'You are not allowed to do this.'), NOT_FOUND_PAGE],
    ['RFC-OCTI-0025/TST-045', 'Not found', 'the feature is disabled', responseError('FORBIDDEN_ACCESS', 'Feature is disabled'), NOT_FOUND_PAGE],
    ['RFC-OCTI-0025/TST-045', 'the error page', 'the lookup fails', responseError('DATABASE_ERROR', 'Find direct ids fail'), ERROR_PAGE],
    ['RFC-OCTI-0025/TST-045', 'the error page', 'the network fails', new Error('Network error'), ERROR_PAGE],
  ])('%s shows %s when %s', async (_id, _page, _cause, error, expected) => {
    const relayEnv = openShortIdUrl();
    await act(async () => {
      relayEnv.mock.rejectMostRecentOperation(error);
    });
    expect(await screen.findByText(expected)).toBeInTheDocument();
    [LOGIN_PAGE, NOT_FOUND_PAGE, ERROR_PAGE]
      .filter((page) => page !== expected)
      .forEach((page) => expect(screen.queryByText(page)).not.toBeInTheDocument());
  });

  it('RFC-OCTI-0025/TST-064 shows Not found without any short ID lookup while the feature flag is off', async () => {
    const relayEnv = openShortIdUrl(false);
    expect(await screen.findByText(NOT_FOUND_PAGE)).toBeInTheDocument();
    expect(relayEnv.mock.getAllOperations()).toHaveLength(0);
  });
});
