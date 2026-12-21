import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { Route, Routes } from 'react-router';
import testRender from '../../../../utils/tests/test-render';
import { KNOWLEDGE_KNFORMINTAKE } from '../../../../utils/hooks/useGranted';
import DataRoot from '../Root';
import IntegrationsRoot from '../../integrations/Root';

let capabilities: string[] = [];
vi.mock('../../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useAuth')>()),
  default: () => ({ me: { capabilities: capabilities.map((name) => ({ name })), capabilitiesInDraft: [], draftContext: null } }),
}));
vi.mock('../../../../utils/hooks/useHelper', () => ({ default: () => ({ isFeatureEnable: () => true }) }));
vi.mock('../../../../utils/hooks/useEnterpriseEdition', () => ({ default: () => true }));
vi.mock('../../../../utils/hooks/useEntitySettings', () => ({ useHiddenEntities: () => [] }));

vi.mock('./view/FormView', () => ({
  default: ({ formId }: { formId: string }) => <div>{`form view ${formId}`}</div>,
}));
vi.mock('../../integrations/Integrations', () => ({
  default: () => <div>integrations page</div>,
}));

// The real Data and Integrations roots, with their real entry guards: mounting the form page alone would
// bypass the guard that used to redirect the form-only users.
const open = (route: string) => testRender(
  <Routes>
    <Route path="/dashboard/data/*" element={<DataRoot />} />
    <Route path="/dashboard/integrations/*" element={<IntegrationsRoot />} />
    <Route path="/dashboard" element={<div>dashboard</div>} />
  </Routes>,
  { route },
);

describe('Form intake page opened through the real roots, by a user holding only KNFORMINTAKE', () => {
  it('opens at its URL', async () => {
    capabilities = [KNOWLEDGE_KNFORMINTAKE];
    open('/dashboard/data/forms/form-1');
    expect(await screen.findByText('form view form-1')).toBeInTheDocument();
  });

  it('opens from the legacy data ingestion URL', async () => {
    capabilities = [KNOWLEDGE_KNFORMINTAKE];
    open('/dashboard/data/ingestion/forms/form-1');
    expect(await screen.findByText('form view form-1')).toBeInTheDocument();
  });

  it('opens from the former integrations URL', async () => {
    capabilities = [KNOWLEDGE_KNFORMINTAKE];
    open('/dashboard/integrations/feeds/form/form-1');
    expect(await screen.findByText('form view form-1')).toBeInTheDocument();
  });

  it('still cannot open the integrations pages', async () => {
    capabilities = [KNOWLEDGE_KNFORMINTAKE];
    open('/dashboard/integrations/deployed');
    expect(await screen.findByText('dashboard')).toBeInTheDocument();
    expect(screen.queryByText('integrations page')).not.toBeInTheDocument();
  });

  it('still cannot open another feed page of the integrations', async () => {
    capabilities = [KNOWLEDGE_KNFORMINTAKE];
    open('/dashboard/integrations/feeds/rss/feed-1');
    expect(await screen.findByText('dashboard')).toBeInTheDocument();
  });

  it('does not open the form to a user without any form capability', async () => {
    capabilities = [];
    open('/dashboard/data/forms/form-1');
    expect(await screen.findByText('dashboard')).toBeInTheDocument();
    expect(screen.queryByText('form view form-1')).not.toBeInTheDocument();
  });
});
