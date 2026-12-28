import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../../../../utils/tests/test-render';
import InvestigationEnrichmentWorkList from './InvestigationEnrichmentWorkList';
import { Investigation, InvestigationEnrichmentWork } from './investigation-enrichment.types';
import type { ConnectorWorkListItem } from '../../../common/work/ConnectorWorkList';

const mocks = vi.hoisted(() => ({
  workList: vi.fn(),
}));

vi.mock('../../../common/work/ConnectorWorkList', () => ({
  default: (props: Record<string, unknown>) => {
    mocks.workList(props);
    return null;
  },
}));

vi.mock('./useInvestigationEnrichmentRights', () => ({
  default: () => ({ canLaunch: true, canEdit: true }),
}));

vi.mock('../../../../../utils/hooks/useApiMutation', () => ({
  default: () => [vi.fn()],
}));

vi.mock('../../../../../components/graph/GraphContext', () => ({
  useGraphContext: () => ({ readOnly: false }),
}));

vi.mock('./useOpenGraphExpand', () => ({
  default: () => ({ isOnGraph: () => true, openGraphExpand: vi.fn() }),
}));

const run = (id: string, touchedElements: { id: string }[] | null) => ({
  id,
  status: 'complete',
  event_source_id: 'ipv4-addr--1',
  eventSource: { id: 'ip-1', entity_type: 'IPv4-Addr', representative: { main: '1.1.1.1' } },
  completed_time: '2026-12-01T10:10:00.000Z',
  messages: [],
  errors: [],
  connector: { id: 'connector-1', name: 'Shodan', active: true, connector_type: 'INTERNAL_ENRICHMENT' },
  touchedElements,
}) as unknown as InvestigationEnrichmentWork;

const listedWorks = () => {
  const { calls } = mocks.workList.mock;
  const { items } = calls[calls.length - 1][0] as { items: ConnectorWorkListItem[] };
  return items.flatMap((item) => item.works);
};

const renderList = (worksType: 'ongoing' | 'done' | 'toreview', works: InvestigationEnrichmentWork[]) => testRender(
  <InvestigationEnrichmentWorkList
    investigation={{ id: 'investigation-1', currentUserAccessRight: 'admin' } as Investigation}
    works={new Map([['ipv4-addr--1', works]])}
    worksType={worksType}
    onWorkDeleted={vi.fn()}
    onEnrichment={vi.fn()}
    onDimiss={vi.fn()}
    onReview={vi.fn()}
    onAddAll={vi.fn()}
    onClose={vi.fn()}
  />,
);

describe('InvestigationEnrichmentWorkList', () => {
  it('tells, in the Done tab, whether each run updated the enriched entity', () => {
    renderList('done', [run('work-1', [{ id: 'ip-1' }]), run('work-2', [{ id: 'rel-1' }]), run('work-3', null)]);

    expect(listedWorks().map((work) => work.outcome)).toEqual([
      { timestamp: '2026-12-01T10:10:00.000Z', message: 'Entity updated' },
      { timestamp: '2026-12-01T10:10:00.000Z', message: 'No change to the entity' },
      undefined,
    ]);
  });

  it.each(['toreview', 'ongoing'] as const)('tells nothing about the runs of the %s tab', (worksType) => {
    renderList(worksType, [run('work-1', [{ id: 'ip-1' }])]);

    expect(listedWorks()[0].outcome).toBeUndefined();
  });
});
