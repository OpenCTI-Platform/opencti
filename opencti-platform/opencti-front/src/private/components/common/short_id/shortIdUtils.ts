import useHelper from '../../../../utils/hooks/useHelper';

export const CASE_NUMBERING_FEATURE_FLAG = 'CASE_NUMBERING';

// Types that receive a short ID at entity creation (IR-42). Mirrors SHORT_ID_PREFIXES in opencti-graphql/src/database/short-id.ts (source of truth): update both together.
export const SHORT_ID_NUMBERED_TYPES = [
  'Case-Incident',
  'Case-Rfi',
  'Case-Rft',
  'Task',
  'Report',
  'Grouping',
  'Incident',
];

export interface ShortIdEntity {
  readonly entity_type?: string | null;
  readonly x_opencti_short_id?: string | null;
  readonly draftVersion?: {
    readonly draft_operation?: string | null;
  } | null;
}

export type ShortIdState =
  // Nothing to show: feature off, type without short ID, or entity that has not received its short ID yet
  | { kind: 'hidden' }
  | { kind: 'assigned'; shortId: string }
  // Created in a draft: the short ID is given when the draft is validated
  | { kind: 'onValidation' };

export const computeShortIdState = (entity: ShortIdEntity | null | undefined, isEnabled: boolean): ShortIdState => {
  if (!isEnabled || !entity?.entity_type || !SHORT_ID_NUMBERED_TYPES.includes(entity.entity_type)) {
    return { kind: 'hidden' };
  }
  if (entity.x_opencti_short_id) {
    return { kind: 'assigned', shortId: entity.x_opencti_short_id };
  }
  if (entity.draftVersion?.draft_operation === 'create') {
    return { kind: 'onValidation' };
  }
  return { kind: 'hidden' };
};

export const useIsCaseNumberingEnabled = (): boolean => {
  const { isFeatureEnable } = useHelper();
  return isFeatureEnable(CASE_NUMBERING_FEATURE_FLAG);
};

export const useShortIdState = (entity: ShortIdEntity | null | undefined): ShortIdState => {
  return computeShortIdState(entity, useIsCaseNumberingEnabled());
};
