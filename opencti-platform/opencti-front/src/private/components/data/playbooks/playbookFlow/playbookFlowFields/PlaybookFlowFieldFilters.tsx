/*
Copyright (c) 2021-2026 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is licensed
under the OpenCTI Enterprise Edition License, whose full text is in the
LICENSE file at the root of this repository.
*/

import { FormControl, FormLabel } from '@mui/material';
import FiltersWithIconButton from '../../../../../../components/filters/FiltersWithIconButton';
import useFiltersState from '../../../../../../utils/filters/useFiltersState';
import { useAvailableFilterKeysForEntityTypes, useStixFilters } from '../../../../../../utils/filters/filtersUtils';
import { useTheme } from '@mui/material/styles';

interface PlaybookFlowFieldFiltersProps {
  label?: string;
  componentId: string | null;
  filtersState: ReturnType<typeof useFiltersState>;
}

const PlaybookFlowFieldFilters = ({
  label,
  componentId,
  filtersState,
}: PlaybookFlowFieldFiltersProps) => {
  const theme = useTheme();
  const [filters, helpers] = filtersState;
  const stixFilters = useStixFilters();
  const availableQueryFilterKeys = useAvailableFilterKeysForEntityTypes(
    ['Stix-Core-Object', 'stix-core-relationship'],
  );

  let availableFilterKeys = stixFilters;
  switch (componentId) {
    case 'PLAYBOOK_INTERNAL_DATA_CRON':
      availableFilterKeys = availableQueryFilterKeys;
      break;
    case 'PLAYBOOK_DATA_STREAM_PIR':
      availableFilterKeys = [...stixFilters, 'pir_score'];
      break;
    default:
      break;
  }

  const entityTypes = componentId === 'PLAYBOOK_INTERNAL_DATA_CRON'
    ? ['Stix-Core-Object', 'stix-core-relationship']
    : ['Stix-Core-Object', 'stix-core-relationship', 'Stix-Filtering'];

  const searchContext = {
    entityTypes,
    elementType: componentId === 'PLAYBOOK_INTERNAL_DATA_CRON' ? undefined : 'Playbook-Stix-Component',
  };

  return (
    <FormControl fullWidth sx={{ marginTop: 2 }}>
      {label && (
        <FormLabel sx={{ fontSize: 12, marginBottom: theme.spacing(0.5) }}>
          {label}
        </FormLabel>
      )}
      <FiltersWithIconButton
        filters={filters}
        helpers={helpers}
        availableFilterKeys={availableFilterKeys}
        keepDeletedCustomFieldFilters
        entityTypes={entityTypes}
        searchContext={searchContext}
        redirection
      />
    </FormControl>
  );
};

export default PlaybookFlowFieldFilters;
