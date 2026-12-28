import React, { type ComponentType, type ReactNode, Suspense } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MockPayloadGenerator } from 'relay-test-utils';
import type { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import PublicStreamLines from '@components/data/stream/PublicStreamLines';
import PublicTaxiiLines from '@components/data/taxii/PublicTaxiiLines';
import PublicFeedLines from '@components/data/feeds/PublicFeedLines';
import { ProvidersWrapper } from '../../utils/tests/test-render';
import { environment } from '../../relay/environment';

// The lists load their query when their module is imported.
vi.mock('../../relay/environment', async (importOriginal) => {
  const { createMockEnvironment } = await import('relay-test-utils');
  return {
    ...(await importOriginal<typeof import('../../relay/environment')>()),
    environment: createMockEnvironment(),
  };
});

interface ListLinesContentProps {
  dataList: { node: unknown }[];
  LineComponent: ComponentType<{ node: unknown }>;
}

// The virtualized list renders no line in jsdom, where every width is 0.
vi.mock('../../components/list_lines/ListLinesContent', () => ({
  default: ({ dataList, LineComponent }: ListLinesContentProps): ReactNode => (
    dataList.map(({ node }, index) => <LineComponent key={index} node={node} />)
  ),
}));

const relayEnv = environment as unknown as RelayMockEnvironment;
relayEnv.mock.getAllOperations().forEach((operation) => {
  relayEnv.mock.resolve(operation, MockPayloadGenerator.generate(operation, {
    StreamCollection: () => ({ name: 'Public item' }),
    TaxiiCollection: () => ({ name: 'Public item' }),
    Feed: () => ({ name: 'Public item' }),
  }));
});

/** Width taken by what precedes the columns of the row holding `text`. */
const widthBeforeColumns = (text: string) => {
  const columns = screen.getByText(text).closest('.MuiListItemText-root');
  const slots = Array.from(columns?.parentElement?.children ?? []);
  return slots
    .slice(0, slots.indexOf(columns as Element))
    .map((slot) => getComputedStyle(slot))
    .reduce((total, { width, minWidth }) => total + (parseFloat(width) || parseFloat(minWidth) || 0), 0);
};

describe('Public data sharing lists', () => {
  it.each([
    { list: 'streams', Lines: PublicStreamLines },
    { list: 'TAXII collections', Lines: PublicTaxiiLines },
    { list: 'CSV feeds', Lines: PublicFeedLines },
  ])('should start the column titles of the $list where their values start', async ({ Lines }) => {
    render(
      <ProvidersWrapper relayEnv={relayEnv}>
        <Suspense fallback={null}>
          <Lines />
        </Suspense>
      </ProvidersWrapper>,
    );
    await screen.findByText('Public item');

    const iconSlot = widthBeforeColumns('Public item');
    expect(iconSlot).toBeGreaterThan(0);
    expect(widthBeforeColumns('Name')).toBe(iconSlot);
  });
});
