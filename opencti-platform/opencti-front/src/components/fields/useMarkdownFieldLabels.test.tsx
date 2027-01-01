import { renderHook } from '@testing-library/react';
import { ReactNode } from 'react';
import { describe, expect, it } from 'vitest';

import useMarkdownFieldLabels from './useMarkdownFieldLabels';
import AppIntlProvider from '../AppIntlProvider';
import { UserContext, UserContextType } from '../../utils/hooks/useAuth';
import { createMockUserContext } from '../../utils/tests/test-render';

// testRenderHook puts AppIntlProvider outside UserContext, so its locale is
// always the default one: this wrapper nests them the other way round.
const renderLabels = (locale: string) => renderHook(() => useMarkdownFieldLabels(), {
  wrapper: ({ children }: { children: ReactNode }) => (
    <UserContext.Provider value={{ ...createMockUserContext(), locale } as UserContextType}>
      <AppIntlProvider settings={{ platform_language: 'auto', platform_translations: '{}' }}>
        {children}
      </AppIntlProvider>
    </UserContext.Provider>
  ),
}).result.current;

describe('Hook: useMarkdownFieldLabels', () => {
  it('translates the toolbar and field labels', () => {
    const labels = renderLabels('fr-fr');
    expect(labels.heading).toBe('Titre');
    expect(labels.toolbar).toBe('Mise en forme');
    expect(labels.viewMode).toBe("Mode d'affichage");
    expect(labels.limitExceeded).toBe('Vous avez dépassé la limite de caractères');
  });

  it('keeps the English wording in English', () => {
    const labels = renderLabels('en-us');
    expect(labels.heading).toBe('Heading');
    expect(labels.listCheck).toBe('To do list');
  });

  it('leaves the URL placeholder to the design system default', () => {
    expect(renderLabels('fr-fr').urlPlaceholder).toBeUndefined();
  });
});
