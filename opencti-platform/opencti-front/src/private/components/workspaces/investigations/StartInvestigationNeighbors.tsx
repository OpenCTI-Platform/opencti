import React from 'react';
import { Alert } from '@filigran/design-system';
import { Checkboxes } from '../../../../components/CheckboxesField';
import { useFormatter } from '../../../../components/i18n';
import type { GraphLink } from '../../../../components/graph/graph.types';
import { FieldOption } from '../../../../utils/field';
import { InvestigationExpandTypeOptions } from './InvestigationExpandDialogContent';

// From this many entities, adding the neighbors of every type of target warns about the data volume.
export const NEIGHBORS_WARNING_THRESHOLD = 100;

export interface NeighborTypes {
  entityTypes: FieldOption[];
  relationshipTypes: FieldOption[];
}

const noLinks: GraphLink[] = [];

interface StartInvestigationNeighborsProps {
  sourceIds: string[];
  selectedCount: number;
  value: NeighborTypes;
  onChange: (value: NeighborTypes) => void;
  disabled?: boolean;
}

const StartInvestigationNeighbors = ({ sourceIds, selectedCount, value, onChange, disabled }: StartInvestigationNeighborsProps) => {
  const { t_i18n } = useFormatter();
  const { entityTypes, relationshipTypes } = value;
  return (
    <InvestigationExpandTypeOptions links={noLinks} selectedIds={sourceIds}>
      {(targets, relationships) => {
        // No type of target ticked keeps them all, as in the graph's expand.
        const allTargets = entityTypes.length === 0 ? relationshipTypes.length > 0 : entityTypes.length === targets.length;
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
  );
};

export default StartInvestigationNeighbors;
