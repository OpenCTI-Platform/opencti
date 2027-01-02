import React from 'react';
import { act, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import testRender from '../../../utils/tests/test-render';
import HuntLaunchDialog from './HuntLaunchDialog';

const preview = {
  observables_count: 1200,
  max_observables: 1000,
  kinds: [{ kind: 'url', count: 1200 }],
  rules_count: 1,
  max_rules: 20,
  rules: [{ name: 'My rule', language: 'kql' }],
  skipped_count: 2,
  skipped: [
    { entity_id: 'a', entity_name: 'Old indicator', reason: 'expired' },
    { entity_id: 'b', entity_name: 'Native indicator', reason: 'not_allowed' },
  ],
};

const source = { id: 's1', name: 'Elastic', type: 'INTERNAL_HUNT', active: true, supported_kinds: ['url'], supported_languages: ['sigma'] };

describe('HuntLaunchDialog', () => {
  it('should block a hunt over the limits, and name what is skipped or unsupported', async () => {
    const { relayEnv } = testRender(<HuntLaunchDialog open={true} inputIds={['report']} onClose={() => {}} />);
    await act(async () => {
      relayEnv.mock.resolveMostRecentOperation({ data: { huntPreview: preview, huntSources: [source] } });
    });
    expect(screen.getByRole('button', { name: 'Launch hunt' })).toBeDisabled();
    expect(screen.getByText(/1200 values: a hunt searches 1000 values at most/)).toBeInTheDocument();
    expect(screen.getByText(/Expired indicator/)).toBeInTheDocument();
    expect(screen.getByText(/You are not allowed to run native queries/)).toBeInTheDocument();
    expect(screen.getByText(/No chosen platform can run KQL query/)).toBeInTheDocument();
    expect(screen.getByRole('combobox', { name: 'Time range' })).toHaveTextContent('Last 30 days');
  });
});
