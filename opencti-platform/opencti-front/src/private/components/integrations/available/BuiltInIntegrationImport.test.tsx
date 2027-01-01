import React from 'react';
import { beforeEach, describe, expect, it, Mock, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import { BuiltInIntegrationImport } from './BuiltInIntegrationImport';
import { builtInIntegrationDetailUrl } from './builtInIntegrations';
import useGranted from '../../../../utils/hooks/useGranted';

vi.mock('@components/settings/config_preset/import/partial/useConfigPresetPartialImportAccess', () => ({ default: () => false }));
vi.mock('../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useGranted')>()),
  default: vi.fn(),
}));

// The shape of the errors the API hands back (read by the error notification).
const relayError = (message: string) => Object.assign(new Error(message), { res: { errors: [{ message }] } });

describe('builtInIntegrationDetailUrl', () => {
  it('points to the feed page of the integrations', () => {
    expect(builtInIntegrationDetailUrl('rss', 'feed-1')).toBe('/dashboard/integrations/feeds/rss/feed-1');
    expect(builtInIntegrationDetailUrl('taxii-push', 'feed-2')).toBe('/dashboard/integrations/feeds/taxii-push/feed-2');
  });

  it('points a form intake to its page outside the integrations', () => {
    expect(builtInIntegrationDetailUrl('form', 'form-1')).toBe('/dashboard/data/forms/form-1');
  });
});

const importForm = async () => {
  const rendered = testRender(<BuiltInIntegrationImport kind="form" />, { route: '/dashboard/integrations/available' });
  const fileInput = screen.getByTestId('import-form-intake-file') as HTMLInputElement;
  await rendered.user.upload(fileInput, new File(['{}'], 'form.json', { type: 'application/json' }));
  return rendered;
};

describe('BuiltInIntegrationImport', () => {
  beforeEach(() => {
    (useGranted as Mock).mockReturnValue(true);
  });

  it('opens the page of the imported feed once it is created, so it can be started', async () => {
    const rendered = await importForm();
    act(() => {
      rendered.relayEnv.mock.resolveMostRecentOperation({ data: { formImport: { id: 'form-1', name: 'Imported form' } } });
    });
    expect(window.location.pathname).toBe('/dashboard/data/forms/form-1');
  });

  it('stays on the page when the user cannot open the form intake page (it would redirect to the dashboard)', async () => {
    (useGranted as Mock).mockReturnValue(false);
    const rendered = await importForm();
    act(() => {
      rendered.relayEnv.mock.resolveMostRecentOperation({ data: { formImport: { id: 'form-1', name: 'Imported form' } } });
    });
    expect(window.location.pathname).toBe('/dashboard/integrations/available');
  });

  it('stays on the page when the import fails', async () => {
    const rendered = await importForm();
    act(() => {
      rendered.relayEnv.mock.rejectMostRecentOperation(relayError('Invalid form intake'));
    });
    expect(window.location.pathname).toBe('/dashboard/integrations/available');
  });
});
