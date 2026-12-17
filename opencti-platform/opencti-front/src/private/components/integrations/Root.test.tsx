import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router';
import Root from './Root';

const mocks = vi.hoisted(() => ({
  visibleEntries: vi.fn(() => [] as unknown[]),
}));

// A role that only holds KNOWLEDGE_KNFORMINTAKE sees no integrations entry.
vi.mock('../common/menus/useVisibleEntries', () => ({
  default: mocks.visibleEntries,
}));

vi.mock('./feeds/FeedDetail', () => ({
  default: () => <div data-testid="feed-detail" />,
}));

vi.mock('./Integrations', () => ({
  default: () => <div data-testid="integrations" />,
}));

vi.mock('@components/data/connectors/Root', () => ({
  default: () => <div />,
}));

vi.mock('./catalog/IngestionCatalogConnector', () => ({
  default: () => <div />,
}));

const renderAt = (url: string) => render(
  <MemoryRouter initialEntries={[url]}>
    <Root />
  </MemoryRouter>,
);

describe('integrations Root feed detail route', () => {
  it('lets a role without ingestion capabilities open a form feed', async () => {
    renderAt('/feeds/form/form-id');
    expect(await screen.findByTestId('feed-detail')).toBeTruthy();
  });

  it('still guards the other feed kinds', async () => {
    renderAt('/feeds/rss/feed-id');
    expect(screen.queryByTestId('feed-detail')).toBeNull();
  });
});
