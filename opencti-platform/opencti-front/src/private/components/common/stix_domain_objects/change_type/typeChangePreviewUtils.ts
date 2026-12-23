// Helpers of the change of type and cross-type merge previews (opencti#3571): what the summary and the detail show.

export type TypeChangeFieldStatus = 'kept' | 'merged' | 'note' | 'reset' | '%future added value';
export type TypeChangeRelationAction = 'kept' | 'changed' | 'related_to' | 'removed' | '%future added value';

export interface TypeChangePreviewFieldData {
  readonly status: TypeChangeFieldStatus;
}

export interface TypeChangePreviewRelationGroupData {
  readonly action: TypeChangeRelationAction;
  readonly relationshipType: string;
  readonly newRelationshipType: string | null | undefined;
  readonly otherType: string;
  readonly otherId?: string | null | undefined;
  readonly side: 'from' | 'to' | '%future added value';
  readonly count: number;
  readonly combined: number;
}

export interface TypeChangePreviewContentData {
  readonly entityType: string;
  readonly count: number;
}

type Translate = (text: string) => string;

const join = (parts: string[]) => parts.join(' · ');

// "8 kept · 2 to note": the statuses with at least one field, in the order of the PRD
export const fieldsSummary = (fields: ReadonlyArray<TypeChangePreviewFieldData>, t: Translate) => {
  const count = (status: TypeChangeFieldStatus) => fields.filter((f) => f.status === status).length;
  const parts = [
    { n: count('kept'), label: t('kept') },
    { n: count('merged'), label: t('merged') },
    { n: count('note'), label: t('to note') },
    { n: count('reset'), label: t('started over') },
  ].filter((p) => p.n > 0).map((p) => `${p.n} ${p.label}`);
  return parts.length > 0 ? join(parts) : t('None');
};

// The removed relations of the API include those combined into an identical one, which the detail lists under their group:
// the summary tells them apart, so that both read the same
export const relationsSummary = (
  summary: { readonly kept: number; readonly changed: number; readonly relatedTo: number; readonly removed: number },
  t: Translate,
  combined = 0,
) => {
  const parts = [
    { n: summary.kept, label: t('kept') },
    { n: summary.changed, label: t('changed') },
    { n: summary.relatedTo, label: t('related to') },
    { n: summary.removed - combined, label: t('removed') },
    { n: combined, label: t('combined with an identical relation') },
  ].filter((p) => p.n > 0).map((p) => `${p.n} ${p.label}`);
  return parts.length > 0 ? join(parts) : t('None');
};

// "12 reports, 2 cases": the entity type is translated, lowercase, after its count
export const contentSummary = (content: ReadonlyArray<TypeChangePreviewContentData>, t: Translate) => {
  if (content.length === 0) return t('None');
  return content.map((c) => `${c.count} ${t(`entity_${c.entityType}`).toLowerCase()}`).join(', ');
};

export const contentTotal = (content: ReadonlyArray<TypeChangePreviewContentData>) => content.reduce((total, c) => total + c.count, 0);

// Markings the survivor gains from the absorbed entity (highest per definition type): warns when access may narrow
export const raisedMarkings = (
  fields: ReadonlyArray<{ readonly name: string; readonly survivorValue: string | null | undefined; readonly value: string | null | undefined }>,
): string[] => {
  const markingField = fields.find((f) => f.name === 'objectMarking');
  if (!markingField?.value || markingField.value === markingField.survivorValue) return [];
  const current = new Set((markingField.survivorValue ?? '').split(', ').filter(Boolean));
  return markingField.value.split(', ').filter((m) => m && !current.has(m));
};

const relationLabel = (relationshipType: string, otherType: string, side: TypeChangePreviewRelationGroupData['side'], t: Translate) => {
  const relation = t(`relationship_${relationshipType}`);
  const other = t(`entity_${otherType}`).toLowerCase();
  // The entity is the source: "uses attack pattern". It is the target: "attack pattern delivers".
  return side === 'to' ? `${other} ${relation}` : `${relation} ${other}`;
};

// "uses attack pattern" today
export const relationGroupBefore = (group: TypeChangePreviewRelationGroupData, t: Translate) => {
  return relationLabel(group.relationshipType, group.otherType, group.side, t);
};

// What the group becomes: unchanged, the new relationship type, or removed
export const relationGroupAfter = (group: TypeChangePreviewRelationGroupData, t: Translate) => {
  switch (group.action) {
    case 'kept':
      return t('Unchanged');
    case 'changed':
    case 'related_to':
      return relationLabel(group.newRelationshipType ?? 'related-to', group.otherType, group.side, t);
    case 'removed':
      return t('Between the merged entities');
    default:
      return '';
  }
};

// Why a change of type is refused, read from the error's data and never from its message
export type TypeChangeBlock =
  | { kind: 'target_exists'; existingId: string; existingName: string }
  | { kind: 'target_confidence'; existingId: string; existingName: string }
  | { kind: 'access_required'; entityIds: string[] }
  | { kind: 'restricted' }
  | { kind: 'confidence' }
  | { kind: 'workflow_pending' }
  // Another merge, change of type or import is writing the entity
  | { kind: 'locked' }
  // No answer from the platform (network, or the preview took too long): the user can try again
  | { kind: 'unavailable' }
  | { kind: 'other'; message: string };

interface RelayLikeError {
  res?: { errors?: ReadonlyArray<{ message?: string; extensions?: { code?: string; data?: Record<string, unknown> } }> };
  message?: string;
}

export const readTypeChangeBlock = (error: unknown): TypeChangeBlock => {
  const relayError = error as RelayLikeError;
  const first = relayError?.res?.errors?.[0];
  const data = first?.extensions?.data ?? {};
  const docCode = data.doc_code as string | undefined;
  if (docCode === 'CHANGE_TYPE_TARGET_EXISTS' || docCode === 'CHANGE_TYPE_TARGET_CONFIDENCE') {
    return {
      kind: docCode === 'CHANGE_TYPE_TARGET_EXISTS' ? 'target_exists' : 'target_confidence',
      existingId: String(data.existing_id ?? ''),
      existingName: String(data.existing_name ?? ''),
    };
  }
  if (first?.extensions?.code === 'ACCESS_REQUIRED') {
    return { kind: 'access_required', entityIds: (data.entityIds as string[] | undefined) ?? [] };
  }
  if (first?.extensions?.code === 'LOCK_ERROR') {
    return { kind: 'locked' };
  }
  if (docCode === 'RESTRICTED_ELEMENT') {
    return { kind: 'restricted' };
  }
  if (docCode === 'INSUFFICIENT_CONFIDENCE_LEVEL') {
    return { kind: 'confidence' };
  }
  if (docCode === 'CHANGE_TYPE_WORKFLOW_PENDING') {
    return { kind: 'workflow_pending' };
  }
  if (!first) {
    return { kind: 'unavailable' };
  }
  return { kind: 'other', message: first.message ?? relayError?.message ?? '' };
};
