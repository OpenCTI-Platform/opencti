import React from 'react';
import { Alert, Text } from '@filigran/design-system';
import { Checkboxes } from '../../../../components/CheckboxesField';
import { useFormatter } from '../../../../components/i18n';
import { FieldOption } from '../../../../utils/field';
import { ErrorBoundary } from '../../Error';
import { InvestigationExpandTypeOptions, type KnownLink } from './InvestigationExpandDialogContent';

// From this many entities, adding the neighbors of every type of target warns about the data volume.
export const NEIGHBORS_WARNING_THRESHOLD = 100;

export interface NeighborTypes {
  entityTypes: FieldOption[];
  relationshipTypes: FieldOption[];
}

interface StartInvestigationNeighborsProps {
  sourceIds: string[];
  knownLinks: KnownLink[];
  selectedCount: number;
  value: NeighborTypes;
  onChange: (value: NeighborTypes) => void;
  disabled?: boolean;
}

const NeighborTypesUnavailable = () => {
  const { t_i18n } = useFormatter();
  return <Alert severity="error" title={t_i18n('The types of neighbors could not be loaded: untick "Include first neighbors" to start without them')} />;
};

const StartInvestigationNeighbors = ({ sourceIds, knownLinks, selectedCount, value, onChange, disabled }: StartInvestigationNeighborsProps) => {
  const { t_i18n } = useFormatter();
  const { entityTypes, relationshipTypes } = value;
  return (
    // A failed count would otherwise replace the whole list page
    <ErrorBoundary display={NeighborTypesUnavailable}>
      <InvestigationExpandTypeOptions links={knownLinks} selectedIds={sourceIds}>
        {(targets, relationships) => {
          // No type of target ticked keeps them all, as in the graph's expand.
          const allTargets = entityTypes.length === 0 ? relationshipTypes.length > 0 : entityTypes.length === targets.length;
          const nothingChosen = entityTypes.length === 0 && relationshipTypes.length === 0;
          const nothingToChoose = targets.length === 0 && relationships.length === 0;
          return (
            <div className="flex flex-col gap-4">
              <div className="flex gap-4 justify-between">
                <Checkboxes
                  name="entity_types"
                  label={t_i18n('All types of target')}
                  items={targets}
                  value={entityTypes}
                  onChange={(types) => onChange({ ...value, entityTypes: types })}
                  disabled={disabled}
                />
                <Checkboxes
                  name="relationship_types"
                  label={t_i18n('All types of relationship')}
                  items={relationships}
                  value={relationshipTypes}
                  onChange={(types) => onChange({ ...value, relationshipTypes: types })}
                  disabled={disabled}
                />
              </div>
              {nothingChosen && (
                <Text variant="content-compact">
                  {nothingToChoose ? t_i18n('No new neighbors to add') : t_i18n('Select at least one type of target or of relationship')}
                </Text>
              )}
              {selectedCount >= NEIGHBORS_WARNING_THRESHOLD && allTargets && (
                <Alert
                  severity="warning"
                  title={t_i18n('Adding the neighbors of {count, number} entities with every type of target is a large volume of data: it may slow down the investigation', { values: { count: selectedCount } })}
                />
              )}
            </div>
          );
        }}
      </InvestigationExpandTypeOptions>
    </ErrorBoundary>
  );
};

export default StartInvestigationNeighbors;
