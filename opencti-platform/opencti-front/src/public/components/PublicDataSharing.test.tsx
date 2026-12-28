import React, { type ComponentType, type ReactNode, Suspense } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MockPayloadGenerator } from 'relay-test-utils';
import type { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import PublicStreamLines from '@components/data/stream/PublicStreamLines';
import PublicTaxiiLines from '@components/data/taxii/PublicTaxiiLines';
import PublicFeedLines from '@components/data/feeds/PublicFeedLines';
import { ProvidersWrapper } from '../../utils/tests/test-render';
import { environment } from '../../relay/environment';
import { EMPTY_VALUE } from '../../utils/String';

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

const publicItems = () => ({
  edges: [
    { node: { name: 'Public item', description: 'Public description' } },
    { node: { name: 'Undescribed item', description: null } },
  ],
});

const relayEnv = environment as unknown as RelayMockEnvironment;
relayEnv.mock.getAllOperations().forEach((operation) => {
  relayEnv.mock.resolve(operation, MockPayloadGenerator.generate(operation, {
    StreamCollectionConnection: publicItems,
    TaxiiCollectionConnection: publicItems,
    FeedConnection: publicItems,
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

// jsdom has no layout: give every element the widths of a text cut, or not, by its column
const mockTextWidth = (scrollWidth: number) => {
  vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(100);
  vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(scrollWidth);
};

const renderLines = async (Lines: ComponentType) => {
  render(
    <ProvidersWrapper relayEnv={relayEnv}>
      <Suspense fallback={null}>
        <Lines />
      </Suspense>
    </ProvidersWrapper>,
  );
  await screen.findByText('Public item');
};

describe('Public data sharing lists', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  const lists = [
    { list: 'streams', Lines: PublicStreamLines },
    { list: 'TAXII collections', Lines: PublicTaxiiLines },
    { list: 'CSV feeds', Lines: PublicFeedLines },
  ];

  it.each(lists)('should start the column titles of the $list where their values start', async ({ Lines }) => {
    await renderLines(Lines);

    const iconSlot = widthBeforeColumns('Public item');
    expect(iconSlot).toBeGreaterThan(0);
    expect(widthBeforeColumns('Name')).toBe(iconSlot);
  });

  it.each(lists)('should show an empty description of the $list as the empty value', async ({ Lines }) => {
    await renderLines(Lines);

    const line = screen.getByText('Undescribed item').closest<HTMLElement>('.MuiListItemText-root');
    expect(within(line as HTMLElement).getByText(EMPTY_VALUE)).toBeInTheDocument();
  });

  it.each(lists)('should show the cut texts of the $list in full on keyboard focus', async ({ Lines }) => {
    mockTextWidth(300);
    await renderLines(Lines);
    const user = userEvent.setup();

    for (const text of ['Public item', 'Public description']) {
      await user.tab();
      expect(screen.getAllByText(text)[0]).toHaveFocus();
      await waitFor(() => expect(screen.getByRole('tooltip')).toHaveTextContent(text));
    }
  });

  it('should show a cut text in full on hover', async () => {
    mockTextWidth(300);
    await renderLines(PublicTaxiiLines);

    await userEvent.hover(screen.getByText('Public item'));
    await waitFor(() => expect(screen.getByRole('tooltip')).toHaveTextContent('Public item'));
  });

  it('should add neither a tab stop nor a tooltip to a text that fits', async () => {
    mockTextWidth(100);
    await renderLines(PublicTaxiiLines);
    const name = screen.getByText('Public item');

    expect(name).not.toHaveAttribute('tabindex');
    // Focus opens a tooltip at once, where hover waits for its delay
    fireEvent.focus(name);
    expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
  });
});
