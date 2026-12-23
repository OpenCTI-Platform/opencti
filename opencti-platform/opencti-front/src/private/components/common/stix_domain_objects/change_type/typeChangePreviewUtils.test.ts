import { describe, expect, it } from 'vitest';
import {
  contentSummary,
  fieldsSummary,
  raisedMarkings,
  readTypeChangeBlock,
  relationGroupAfter,
  relationGroupBefore,
  relationsSummary,
  type TypeChangePreviewRelationGroupData,
} from './typeChangePreviewUtils';

// Translations as keys, except entity and relationship types, which read like the English labels
const t = (text: string) => {
  if (text.startsWith('entity_')) return text.substring('entity_'.length).replace(/-/g, ' ');
  if (text.startsWith('relationship_')) return text.substring('relationship_'.length).replace(/-/g, ' ');
  return text;
};

const group = (overrides: Partial<TypeChangePreviewRelationGroupData>): TypeChangePreviewRelationGroupData => ({
  action: 'kept',
  relationshipType: 'uses',
  newRelationshipType: null,
  otherType: 'Attack-Pattern',
  side: 'from',
  count: 1,
  combined: 0,
  ...overrides,
});

describe('RFC-OCTI-0013/TST-005 typeChangePreviewUtils', () => {
  it('summarizes the fields by status, leaving out empty ones', () => {
    expect(fieldsSummary([{ status: 'kept' }, { status: 'kept' }, { status: 'note' }], t)).toBe('2 kept · 1 to note');
    expect(fieldsSummary([{ status: 'kept' }, { status: 'reset' }], t)).toBe('1 kept · 1 started over');
    expect(fieldsSummary([], t)).toBe('None');
  });

  it('summarizes the relations by kind of change', () => {
    expect(relationsSummary({ kept: 17, changed: 2, relatedTo: 3, removed: 0 }, t)).toBe('17 kept · 2 changed · 3 related to');
    // Relations combined into an identical one are counted apart from those removed, as the detail lists them
    expect(relationsSummary({ kept: 0, changed: 1, relatedTo: 0, removed: 2 }, t, 1)).toBe('1 changed · 1 removed · 1 combined with an identical relation');
  });

  it('summarizes the other content with lowercase types', () => {
    expect(contentSummary([{ entityType: 'Report', count: 12 }, { entityType: 'Case-Incident', count: 2 }], t)).toBe('12 report, 2 case incident');
    expect(contentSummary([], t)).toBe('None');
  });

  it('reads a group from the side of the entity', () => {
    expect(relationGroupBefore(group({ side: 'from' }), t)).toBe('uses attack pattern');
    expect(relationGroupBefore(group({ side: 'to', relationshipType: 'delivers' }), t)).toBe('attack pattern delivers');
  });

  it('says what a group becomes', () => {
    expect(relationGroupAfter(group({ action: 'kept' }), t)).toBe('Unchanged');
    expect(relationGroupAfter(group({ action: 'changed', relationshipType: 'exploits', newRelationshipType: 'targets', otherType: 'Vulnerability' }), t))
      .toBe('targets vulnerability');
    expect(relationGroupAfter(group({ action: 'related_to', newRelationshipType: 'related-to' }), t)).toBe('related to attack pattern');
    expect(relationGroupAfter(group({ action: 'removed' }), t)).toBe('Between the merged entities');
  });

  it('reads why a change of type is refused from the error data', () => {
    const error = (extensions: Record<string, unknown>, message = 'Refused') => ({ res: { errors: [{ message, extensions }] } });
    expect(readTypeChangeBlock(error({ data: { doc_code: 'CHANGE_TYPE_TARGET_EXISTS', existing_id: 'tool-1', existing_name: 'PsExec' } })))
      .toEqual({ kind: 'target_exists', existingId: 'tool-1', existingName: 'PsExec' });
    expect(readTypeChangeBlock(error({ data: { doc_code: 'CHANGE_TYPE_TARGET_CONFIDENCE', existing_id: 'tool-1', existing_name: 'PsExec' } })).kind)
      .toBe('target_confidence');
    expect(readTypeChangeBlock(error({ code: 'ACCESS_REQUIRED', data: { entityIds: ['tool-1'] } })))
      .toEqual({ kind: 'access_required', entityIds: ['tool-1'] });
    expect(readTypeChangeBlock(error({ data: { doc_code: 'RESTRICTED_ELEMENT' } }))).toEqual({ kind: 'restricted' });
    expect(readTypeChangeBlock(error({ data: {} }, 'Workflow transition running'))).toEqual({ kind: 'other', message: 'Workflow transition running' });
  });

  it('detects when the survivor gains a higher marking (AC-053)', () => {
    expect(raisedMarkings([
      { name: 'objectMarking', survivorValue: 'TLP:CLEAR', value: 'TLP:AMBER' },
    ])).toEqual(['TLP:AMBER']);
    expect(raisedMarkings([
      { name: 'objectMarking', survivorValue: null, value: 'TLP:AMBER' },
    ])).toEqual(['TLP:AMBER']);
    expect(raisedMarkings([
      { name: 'objectMarking', survivorValue: 'TLP:CLEAR', value: 'TLP:CLEAR, PAP:AMBER' },
    ])).toEqual(['PAP:AMBER']);
    expect(raisedMarkings([
      { name: 'objectMarking', survivorValue: 'TLP:AMBER', value: 'TLP:AMBER' },
    ])).toEqual([]);
  });
});
