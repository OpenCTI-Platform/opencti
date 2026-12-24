import React, { Suspense } from 'react';
import { act, cleanup, render, screen } from '@testing-library/react';
import { PreloadedQuery, RelayEnvironmentProvider, usePreloadedQuery } from 'react-relay';
import { createMockEnvironment, MockPayloadGenerator } from 'relay-test-utils';
import { afterEach, describe, expect, it } from 'vitest';
import useQueryLoading, { useQueryLoadingWithLoadQuery } from './useQueryLoading';
import { alertEditionQuery } from '../../private/components/settings/activity/alerting/AlertEditionQuery';
import type { AlertEditionQuery } from '../../private/components/settings/activity/alerting/__generated__/AlertEditionQuery.graphql';
import { vocabularyEntriesQuery } from './useVocabularyEntries';
import type { useVocabularyEntriesQuery } from './__generated__/useVocabularyEntriesQuery.graphql';

type Category = useVocabularyEntriesQuery['variables']['category'];

const Body = ({ queryRef }: { queryRef: NonNullable<ReturnType<typeof useQueryLoading<useVocabularyEntriesQuery>>> }) => {
  const data = usePreloadedQuery<useVocabularyEntriesQuery>(vocabularyEntriesQuery, queryRef);
  return <div data-testid="rows">{data.vocabularies?.edges?.map((edge) => edge?.node?.name).join(',')}</div>;
};

const Probe = ({ category }: { category: Category }) => {
  const queryRef = useQueryLoading<useVocabularyEntriesQuery>(vocabularyEntriesQuery, { category });
  if (!queryRef) return null;
  return (
    <Suspense fallback={<div data-testid="fallback">LOADING</div>}>
      <Body queryRef={queryRef} />
    </Suspense>
  );
};

const EntityBody = ({ queryRef }: { queryRef: PreloadedQuery<AlertEditionQuery> }) => {
  usePreloadedQuery<AlertEditionQuery>(alertEditionQuery, queryRef);
  return <div data-testid="entity">{queryRef.variables.id}</div>;
};

const EntityProbe = ({ id }: { id: string }) => {
  const queryRef = useQueryLoading<AlertEditionQuery>(alertEditionQuery, { id });
  if (!queryRef) return null;
  return (
    <Suspense fallback={<div data-testid="fallback">LOADING</div>}>
      <EntityBody queryRef={queryRef} />
    </Suspense>
  );
};

describe('useQueryLoading', () => {
  afterEach(() => cleanup());

  it('keeps the current rows on screen while new variables are loading', async () => {
    const env = createMockEnvironment();
    const resolve = (name: string) => act(() => {
      env.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
        Vocabulary: () => ({ name }),
      }));
    });

    const { rerender } = render(
      <RelayEnvironmentProvider environment={env}>
        <Probe category="case_priority_ov" />
      </RelayEnvironmentProvider>,
    );
    await resolve('first');
    expect(screen.getByTestId('rows').textContent).toBe('first');

    // Variables change: the network request is pending, the cache has no entry for them.
    rerender(
      <RelayEnvironmentProvider environment={env}>
        <Probe category="case_severity_ov" />
      </RelayEnvironmentProvider>,
    );
    expect(screen.queryByTestId('fallback')).toBeNull();
    expect(screen.getByTestId('rows').textContent).toBe('first');

    await resolve('second');
    expect(screen.getByTestId('rows').textContent).toBe('second');
  });

  it('shows the loader when the entity id changes instead of keeping the previous entity', async () => {
    const env = createMockEnvironment();
    const resolve = () => act(() => {
      env.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation));
    });

    const { rerender } = render(
      <RelayEnvironmentProvider environment={env}>
        <EntityProbe id="entity-1" />
      </RelayEnvironmentProvider>,
    );
    await resolve();
    expect(screen.getByTestId('entity').textContent).toBe('entity-1');

    rerender(
      <RelayEnvironmentProvider environment={env}>
        <EntityProbe id="entity-2" />
      </RelayEnvironmentProvider>,
    );
    // Suspense shows the fallback and hides the previous entity (React keeps it mounted but display:none).
    expect(screen.getByTestId('fallback')).toBeTruthy();
    expect(screen.getByTestId('entity').style.display).toBe('none');

    await resolve();
    expect(screen.getByTestId('entity').textContent).toBe('entity-2');
  });

  it('shows the loader on first load when the Suspense boundary sits above the hook', async () => {
    const env = createMockEnvironment();
    const Page = () => {
      const queryRef = useQueryLoading<useVocabularyEntriesQuery>(vocabularyEntriesQuery, { category: 'case_priority_ov' });
      return queryRef ? <Body queryRef={queryRef} /> : null;
    };
    render(
      <RelayEnvironmentProvider environment={env}>
        <Suspense fallback={<div data-testid="fallback">LOADING</div>}>
          <Page />
        </Suspense>
      </RelayEnvironmentProvider>,
    );
    expect(screen.getByTestId('fallback')).toBeTruthy();
    expect(screen.queryByTestId('rows')).toBeNull();
    await act(() => {
      env.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
        Vocabulary: () => ({ name: 'first' }),
      }));
    });
    expect(screen.getByTestId('rows').textContent).toBe('first');
  });

  it('useQueryLoadingWithLoadQuery keeps the current rows while new variables are loading', async () => {
    const env = createMockEnvironment();
    const resolve = (name: string) => act(() => {
      env.mock.resolveMostRecentOperation((operation) => MockPayloadGenerator.generate(operation, {
        Vocabulary: () => ({ name }),
      }));
    });
    const WithLoadQueryProbe = ({ category }: { category: Category }) => {
      const [queryRef] = useQueryLoadingWithLoadQuery<useVocabularyEntriesQuery>(vocabularyEntriesQuery, { category });
      if (!queryRef) return null;
      return (
        <Suspense fallback={<div data-testid="fallback">LOADING</div>}>
          <Body queryRef={queryRef} />
        </Suspense>
      );
    };

    const { rerender } = render(
      <RelayEnvironmentProvider environment={env}>
        <WithLoadQueryProbe category="case_priority_ov" />
      </RelayEnvironmentProvider>,
    );
    await resolve('first');
    expect(screen.getByTestId('rows').textContent).toBe('first');

    rerender(
      <RelayEnvironmentProvider environment={env}>
        <WithLoadQueryProbe category="case_severity_ov" />
      </RelayEnvironmentProvider>,
    );
    expect(screen.queryByTestId('fallback')).toBeNull();
    expect(screen.getByTestId('rows').textContent).toBe('first');

    await resolve('second');
    expect(screen.getByTestId('rows').textContent).toBe('second');
  });
});
