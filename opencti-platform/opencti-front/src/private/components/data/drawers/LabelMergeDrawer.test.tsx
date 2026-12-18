import React from 'react';
import { act, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import LabelMergeDrawer from './LabelMergeDrawer';
import testRender from '../../../../utils/tests/test-render';
import { LABEL_MERGE_WARNING_THRESHOLD } from './labelMergeDrawer.utils';

interface PreviewLabel {
  id: string;
  value: string;
  count: number;
}

const usage = ({ id, value, count }: PreviewLabel) => ({
  entitiesCount: count,
  label: { id, value, color: '#ff0000' },
});

// What the backend answers: it picks the kept label itself, the drawer only shows it
const preview = (target: PreviewLabel, sources: PreviewLabel[], relabelledCount: number) => ({
  data: {
    labelMergePreview: {
      relabelledCount,
      target: usage(target),
      sources: sources.map(usage),
    },
  },
});

const openDrawer = async (
  target: PreviewLabel,
  sources: PreviewLabel[],
  relabelledCount: number,
) => {
  const { relayEnv } = testRender(
    <LabelMergeDrawer open onClose={() => {}} labelIds={[target.id, ...sources.map((s) => s.id)]} />,
  );
  await act(async () => {
    relayEnv.mock.resolveMostRecentOperation(preview(target, sources, relabelledCount));
  });
};

describe('LabelMergeDrawer', () => {
  it('shows the label the backend keeps apart from the ones merged into it', async () => {
    await openDrawer(
      { id: 'kept', value: 'ddos attack', count: 48210 },
      [{ id: 'src1', value: 'ddos-attack', count: 18402 }, { id: 'src2', value: 'DDoS_Attack', count: 3117 }],
      21519,
    );

    expect(screen.getByText('Kept label')).toBeInTheDocument();
    expect(screen.getByText('ddos attack')).toBeInTheDocument();
    expect(screen.getByText('Merged into it')).toBeInTheDocument();
    expect(screen.getByText('ddos-attack')).toBeInTheDocument();
    expect(screen.getByText('DDoS_Attack')).toBeInTheDocument();
  });

  it('says how many entities carry each label, in the singular for one', async () => {
    await openDrawer(
      { id: 'kept', value: 'kept', count: 12 },
      [{ id: 'src1', value: 'merged', count: 1 }],
      1,
    );

    expect(screen.getByText('12 entities')).toBeInTheDocument();
    expect(screen.getByText('1 entity')).toBeInTheDocument();
  });

  it('warns about the scale of the merge only above the threshold', async () => {
    await openDrawer(
      { id: 'kept', value: 'kept', count: 1 },
      [{ id: 'src1', value: 'merged', count: LABEL_MERGE_WARNING_THRESHOLD }],
      LABEL_MERGE_WARNING_THRESHOLD,
    );

    expect(screen.queryByText(/will be re-labelled/)).not.toBeInTheDocument();
  });

  it('warns that the merge runs in the background and cannot be undone above the threshold', async () => {
    await openDrawer(
      { id: 'kept', value: 'kept', count: 1 },
      [{ id: 'src1', value: 'merged', count: LABEL_MERGE_WARNING_THRESHOLD + 1 }],
      LABEL_MERGE_WARNING_THRESHOLD + 1,
    );

    expect(screen.getByText(/will be re-labelled/)).toBeInTheDocument();
    expect(screen.getByText(/cannot be undone/)).toBeInTheDocument();
  });
});
