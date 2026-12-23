import React, { Suspense } from 'react';
import { describe, expect, it } from 'vitest';
import { Route, Routes } from 'react-router';
import { act, screen, within } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../utils/tests/test-render';
import AppIntlProvider, { availableLanguage } from '../../components/AppIntlProvider';
import { UserContext, UserContextType } from '../../utils/hooks/useAuth';
import { AppDataProvider } from '../../utils/hooks/useAppData';
import StixDomainObjectByShortId, { isShortIdShaped } from './StixDomainObjectByShortId';

const incidentResponse = (id: string, name: string) => ({
  __typename: 'CaseIncident',
  id,
  entity_type: 'Case-Incident',
  parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Core-Object', 'Stix-Domain-Object', 'Container', 'Case'],
  created_at: '2026-12-01T10:00:00.000Z',
  representative: { main: name },
});

const renderWith = async (
  shortId: string,
  entities: ReturnType<typeof incidentResponse>[],
  locale: UserContextType['locale'] = 'en-us',
) => {
  const userContext = { ...createMockUserContext({ schema: { sdos: [], scos: [], smos: [], scrs: [] } }), locale };
  // AppIntlProvider reads the locale of the user context around it, testRender puts it outside
  const { relayEnv } = testRender(
    <UserContext.Provider value={userContext}>
      <AppIntlProvider settings={{ platform_language: 'auto', platform_translations: '{}' }}>
        <AppDataProvider isPublicRoute={false}>
          <Suspense fallback={<div>Loading...</div>}>
            <Routes>
              <Route path="/dashboard/id/:id" element={<StixDomainObjectByShortId shortId={shortId} notFound={<div>Nothing here</div>} />} />
              <Route path="/dashboard/cases/incidents/:id" element={<div>Incident response page</div>} />
            </Routes>
          </Suspense>
        </AppDataProvider>
      </AppIntlProvider>
    </UserContext.Provider>,
    { route: `/dashboard/id/${shortId}`, userContext },
  );
  await act(async () => {
    relayEnv.mock.resolveMostRecentOperation({ data: { stixDomainObjectsByShortId: entities } });
  });
};

describe('RFC-OCTI-0025/TST-018 StixDomainObjectByShortId', () => {
  it('opens the entity when only one has the short ID', async () => {
    await renderWith('IR-42', [incidentResponse('id-1', 'Phishing')]);
    expect(await screen.findByText('Incident response page')).toBeInTheDocument();
    expect(window.location.pathname).toBe('/dashboard/cases/incidents/id-1');
  });

  it('renders the not found element when no entity has the short ID', async () => {
    await renderWith('IR-42', []);
    expect(await screen.findByText('Nothing here')).toBeInTheDocument();
  });

  it('offers the choice when several entities have the short ID', async () => {
    await renderWith('ir-042', [incidentResponse('id-1', 'Phishing'), incidentResponse('id-2', 'Ransomware')]);
    expect(await screen.findByText('IR-42 is used by 2 entities')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /Phishing/ })).toHaveAttribute('href', '/dashboard/cases/incidents/id-1');
    expect(screen.getByRole('link', { name: /Ransomware/ })).toHaveAttribute('href', '/dashboard/cases/incidents/id-2');
  });

  // A key missing from a lang file would render the raw {shortId} and {count} placeholders
  it.each(availableLanguage.map(({ value }) => value))('fills the values of the picker title in %s', async (locale) => {
    await renderWith('IR-42', [incidentResponse('id-1', 'Phishing'), incidentResponse('id-2', 'Ransomware')], locale);
    const title = await screen.findByRole('heading', { level: 2 });
    expect(title).toHaveTextContent('IR-42');
    expect(title).toHaveTextContent('2');
    expect(title).not.toHaveTextContent(/[{}]/);
  });

  it('RFC-OCTI-0025/TST-015 names the list of entities', async () => {
    await renderWith('IR-42', [incidentResponse('id-1', 'Phishing'), incidentResponse('id-2', 'Ransomware')]);
    const list = await screen.findByRole('list', { name: 'Entities sharing this short ID' });
    expect(within(list).getAllByRole('link')).toHaveLength(2);
  });
});

describe('RFC-OCTI-0025/TST-018 isShortIdShaped', () => {
  it('accepts short IDs only', () => {
    expect(isShortIdShaped('IR-42')).toBe(true);
    expect(isShortIdShaped('ir-042')).toBe(true);
    expect(isShortIdShaped('5f0c5d0e-0b0c-4b5e-9d0a-1c2d3e4f5a6b')).toBe(false);
    expect(isShortIdShaped('case-incident--5f0c5d0e-0b0c-4b5e-9d0a-1c2d3e4f5a6b')).toBe(false);
    expect(isShortIdShaped(undefined)).toBe(false);
  });
});
