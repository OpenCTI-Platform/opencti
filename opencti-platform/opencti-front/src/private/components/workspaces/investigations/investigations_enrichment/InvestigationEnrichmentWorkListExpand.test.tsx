import React from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import InvestigationEnrichmentWorkList from './InvestigationEnrichmentWorkList';
import { Investigation, InvestigationEnrichmentWork } from './investigation-enrichment.types';

const mocks = vi.hoisted(() => ({
  readOnly: false,
  onGraph: ['ip-1'],
  openGraphExpand: vi.fn(),
}));

vi.mock('../../../common/work/ConnectorWorkList', () => ({ default: () => null }));

vi.mock('./useInvestigationEnrichmentRights', () => ({
  default: () => ({ canLaunch: true, canEdit: true }),
}));

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: () => [vi.fn()],
}));

vi.mock('../../../../../components/graph/GraphContext', () => ({
  useGraphContext: () => ({ readOnly: mocks.readOnly }),
}));

vi.mock('./useOpenGraphExpand', () => ({
  default: () => ({
    isOnGraph: (ids: string[]) => ids.some((id) => mocks.onGraph.includes(id)),
    openGraphExpand: mocks.openGraphExpand,
  }),
}));

const run = {
  id: 'work-1',
  status: 'complete',
  event_source_id: 'ipv4-addr--1',
  eventSource: { id: 'ip-1', entity_type: 'IPv4-Addr', representative: { main: '1.1.1.1' } },
  messages: [],
  errors: [],
  connector: { id: 'connector-1', name: 'Shodan', active: true, connector_type: 'INTERNAL_ENRICHMENT' },
  touchedElements: [],
} as unknown as InvestigationEnrichmentWork;

const renderList = (worksType: 'ongoing' | 'done' | 'toreview', onClose = vi.fn(), work = run) => testRender(
  <InvestigationEnrichmentWorkList
    investigation={{ id: 'investigation-1', currentUserAccessRight: 'admin' } as Investigation}
    works={new Map([['ipv4-addr--1', [work]]])}
    worksType={worksType}
    onWorkDeleted={vi.fn()}
    onEnrichment={vi.fn()}
    onDimiss={vi.fn()}
    onReview={vi.fn()}
    onAddAll={vi.fn()}
    onClose={onClose}
  />,
);

const expandButton = () => screen.queryByRole('button', { name: 'Expand with knowledge' });

describe('InvestigationEnrichmentWorkList: expand from the Done tab', () => {
  beforeEach(() => {
    mocks.readOnly = false;
    mocks.onGraph = ['ip-1'];
    mocks.openGraphExpand.mockReset();
  });

  it('hands the entity and the drawer\'s close to the graph expand, without folding its runs', () => {
    const onClose = vi.fn();
    renderList('done', onClose);
    const header = screen.getByText('1.1.1.1').closest('[aria-expanded]') as HTMLElement;
    expect(header.getAttribute('aria-expanded')).toEqual('true');

    fireEvent.click(expandButton() as HTMLElement);

    expect(mocks.openGraphExpand).toHaveBeenCalledWith(['ip-1'], onClose);
    expect(header.getAttribute('aria-expanded')).toEqual('true');
  });

  it('keeps the icon out of the toggle of the entity, as a button of its own', () => {
    renderList('done');

    expect(expandButton()?.closest('[aria-expanded]')).toBeNull();
  });

  it('opens the expand on the entity whose icon is clicked', () => {
    mocks.onGraph = ['ip-1', 'domain-1'];
    const domainRun = {
      ...run,
      id: 'work-2',
      event_source_id: 'domain-name--1',
      eventSource: { id: 'domain-1', entity_type: 'Domain-Name', representative: { main: 'example.com' } },
    } as unknown as InvestigationEnrichmentWork;
    testRender(
      <InvestigationEnrichmentWorkList
        investigation={{ id: 'investigation-1', currentUserAccessRight: 'admin' } as Investigation}
        works={new Map([['ipv4-addr--1', [run]], ['domain-name--1', [domainRun]]])}
        worksType="done"
        onWorkDeleted={vi.fn()}
        onEnrichment={vi.fn()}
        onDimiss={vi.fn()}
        onReview={vi.fn()}
        onAddAll={vi.fn()}
        onClose={vi.fn()}
      />,
    );

    fireEvent.click(screen.getAllByRole('button', { name: 'Expand with knowledge' })[1]);

    expect(mocks.openGraphExpand).toHaveBeenCalledWith(['domain-1'], expect.any(Function));
  });

  it.each(['toreview', 'ongoing'] as const)('offers no expand in the %s tab', (worksType) => {
    renderList(worksType);

    expect(expandButton()).toBeNull();
  });

  it('offers no expand when the graph is read-only', () => {
    mocks.readOnly = true;
    renderList('done');

    expect(expandButton()).toBeNull();
  });

  it('offers no expand when the enriched entity cannot be read', () => {
    renderList('done', vi.fn(), { ...run, eventSource: null } as unknown as InvestigationEnrichmentWork);

    expect(expandButton()).toBeNull();
  });

  it('offers no expand when the entity is no longer on the graph', () => {
    mocks.onGraph = [];
    renderList('done');

    expect(expandButton()).toBeNull();
  });
});
