import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { act, screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import { BuiltInIntegrationImport } from './BuiltInIntegrationImport';
import { builtInIntegrationDetailUrl } from './builtInIntegrations';

vi.mock('@components/settings/config_preset/import/partial/useConfigPresetPartialImportAccess', () => ({ default: () => false }));

// The shape of the errors the API hands back (read by the error notification).
const relayError = (message: string) => Object.assign(new Error(message), { res: { errors: [{ message }] } });

describe('builtInIntegrationDetailUrl', () => {
  it('points to the feed page of the integrations', () => {
    expect(builtInIntegrationDetailUrl('rss', 'feed-1')).toBe('/dashboard/integrations/feeds/rss/feed-1');
    expect(builtInIntegrationDetailUrl('taxii-push', 'feed-2')).toBe('/dashboard/integrations/feeds/taxii-push/feed-2');
  });
});

describe('BuiltInIntegrationImport', () => {
  it('opens the page of the imported feed once it is created, so it can be started', async () => {
    const rendered = testRender(<BuiltInIntegrationImport kind="form" />, { route: '/dashboard/integrations/available' });
    const fileInput = screen.getByTestId('import-form-intake-file') as HTMLInputElement;
    await rendered.user.upload(fileInput, new File(['{}'], 'form.json', { type: 'application/json' }));
    act(() => {
      rendered.relayEnv.mock.resolveMostRecentOperation({ data: { formImport: { id: 'form-1', name: 'Imported form' } } });
    });
    expect(window.location.pathname).toBe('/dashboard/integrations/feeds/form/form-1');
  });

  it('stays on the page when the import fails', async () => {
    const rendered = testRender(<BuiltInIntegrationImport kind="form" />, { route: '/dashboard/integrations/available' });
    const fileInput = screen.getByTestId('import-form-intake-file') as HTMLInputElement;
    await rendered.user.upload(fileInput, new File(['{}'], 'form.json', { type: 'application/json' }));
    act(() => {
      rendered.relayEnv.mock.rejectMostRecentOperation(relayError('Invalid form intake'));
    });
    expect(window.location.pathname).toBe('/dashboard/integrations/available');
  });
});
