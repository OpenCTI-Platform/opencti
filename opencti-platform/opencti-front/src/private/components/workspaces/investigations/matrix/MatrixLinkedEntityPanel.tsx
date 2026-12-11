import React from 'react';
import { Combobox, ComboboxChips, ComboboxClear, ComboboxContent, ComboboxControls, ComboboxField, ComboboxInput, ComboboxTrigger } from '@filigran/design-system';
import ItemIcon from '../../../../../components/ItemIcon';
import { useFormatter } from '../../../../../components/i18n';
import { linkedEntityLabels, type MatrixLinkedEntity } from './matrixFilters';

const PANEL_WIDTH = 320;

interface MatrixLinkedEntityPanelProps {
  /** The linked entities of the investigation, sorted by type then name. */
  options: MatrixLinkedEntity[];
  selectedIds: string[];
  onChange: (ids: string[]) => void;
}

/** The linked entities to count: picked in a searchable list, grouped by entity type. */
const MatrixLinkedEntityPanel = ({ options, selectedIds, onChange }: MatrixLinkedEntityPanelProps) => {
  const { t_i18n } = useFormatter();
  const label = t_i18n('Filter by linked entity');
  const typeLabel = (entityType: string) => t_i18n(`entity_${entityType}`);
  // Two entities of the same name (an intrusion set and a threat actor both called APT28) get their type in their chip.
  // FDS-WORKAROUND #72: the library keys the chips by label (fds-migration/LIBRARY-FEEDBACK.md).
  const labels = linkedEntityLabels(options, typeLabel);
  // A picked id no longer in the investigation shows no chip, and goes with the next change.
  const selected = options.filter(({ id }) => selectedIds.includes(id));
  return (
    <div style={{ width: PANEL_WIDTH }}>
      <Combobox<MatrixLinkedEntity>
        multiple
        labelPosition="none"
        options={options}
        value={selected}
        getOptionLabel={(option) => labels.get(option.id) ?? option.name}
        isOptionEqualToValue={(a, b) => a.id === b.id}
        groupBy={(option) => typeLabel(option.entity_type)}
        onValueChange={(next) => onChange(((next ?? []) as MatrixLinkedEntity[]).map(({ id }) => id))}
        renderOption={(option) => (
          <span style={{ display: 'flex', alignItems: 'center', gap: 8, minWidth: 0 }}>
            <ItemIcon type={option.entity_type} size="small" />
            {/* The chip label: under one type heading, two entities of the same name differ only by their number. */}
            <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{labels.get(option.id) ?? option.name}</span>
          </span>
        )}
      >
        <ComboboxField>
          <ComboboxChips aria-label={t_i18n('Picked entities')} />
          {/* Focused when the panel opens: the delete button of the last chip comes first, and a key would remove a pick. */}
          <ComboboxInput aria-label={label} placeholder={t_i18n('Search')} data-autofocus="" />
          <ComboboxControls>
            <ComboboxClear />
            <ComboboxTrigger />
          </ComboboxControls>
        </ComboboxField>
        <ComboboxContent emptyMessage={t_i18n('No available options')} listAriaLabel={label} />
      </Combobox>
    </div>
  );
};

export default MatrixLinkedEntityPanel;
