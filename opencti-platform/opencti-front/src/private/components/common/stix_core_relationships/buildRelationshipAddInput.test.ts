import { describe, expect, it } from 'vitest';
import buildRelationshipAddInput from './buildRelationshipAddInput';

const values = {
  confidence: '75',
  start_time: '',
  stop_time: '',
  createdBy: { label: 'Author', value: 'author-id' },
  killChainPhases: [{ label: 'Phase', value: 'phase-id' }],
  objectMarking: [{ label: 'Marking', value: 'marking-id' }],
  externalReferences: [{ label: 'Reference', value: 'reference-id' }],
};

describe('buildRelationshipAddInput', () => {
  it('should turn the form values into the input of the relationship', () => {
    expect(buildRelationshipAddInput(values, 'from-id', 'to-id')).toEqual({
      fromId: 'from-id',
      toId: 'to-id',
      confidence: 75,
      start_time: null,
      stop_time: null,
      createdBy: 'author-id',
      killChainPhases: ['phase-id'],
      objectMarking: ['marking-id'],
      externalReferences: ['reference-id'],
    });
  });

  it('should send coverage scores as numbers', () => {
    const coverage_information = [{ coverage_name: 'Detection', coverage_score: '80' as unknown as number }];

    const input = buildRelationshipAddInput({ ...values, coverage_information }, 'from-id', 'to-id');

    expect(input.coverage_information).toEqual([{ coverage_name: 'Detection', coverage_score: 80 }]);
  });
});
