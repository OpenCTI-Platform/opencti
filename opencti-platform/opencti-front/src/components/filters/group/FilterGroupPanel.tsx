import LibraryAddOutlinedIcon from '@mui/icons-material/LibraryAddOutlined';
import AddOutlined from '@mui/icons-material/AddOutlined';
import CloseOutlined from '@mui/icons-material/CloseOutlined';
import Box from '@mui/material/Box';
import Button from '@common/button/Button';
import Stack from '@mui/material/Stack';
import { IconButton, Select, SelectContent, SelectItem, SelectTrigger, SelectValue, Tooltip, TooltipContent, TooltipTrigger } from '@filigran/design-system';
import { Fragment, FunctionComponent } from 'react';
import type { FilterGroup } from '../../../utils/filters/filtersHelpers-types';
import { getFirstDefaultConditionFilter, useBuildFilterKeysMapFromEntityType } from '../../../utils/filters/filtersUtils';
import { buildGroupedFilterKeyOptions } from '../../../utils/filters/filterKeyGrouping';
import { useFormatter } from '../../i18n';
import { useFilterEditorContext } from '../fields/FilterEditorContext';
import FilterRow from '../fields/FilterRow';

export interface FilterGroupPanelProps {
  /** The group to edit. Always a non-root group, so it always has an id (still handled defensively). */
  group: FilterGroup;
}

/**
 * Recursive editor of a nested filter group:
 * ┌─────────────────────────────────────────────┐
 * │ [AND ▾]            + Condition  Group   ✕   │
 * │ <FilterRow />                               │
 * │ AND                                         │
 * │ <FilterRow />                               │
 * │ ▏ <FilterGroupPanel /> (recursion, indented)│
 * └─────────────────────────────────────────────┘
 *
 * Without helpers there is nothing to edit: the and/or and the rows are displayed as chips, which
 * is how FilterGroupsVisualDisplay shows whole groups read-only.
 */
const FilterGroupPanel: FunctionComponent<FilterGroupPanelProps> = ({ group }) => {
  const { t_i18n } = useFormatter();
  const { helpers, availableFilterKeys, entityTypes, disableNestedFilterGroup } = useFilterEditorContext();
  const isReadOnly = !helpers;
  const filterKeysMap = useBuildFilterKeysMapFromEntityType(entityTypes);
  const keyOptions = buildGroupedFilterKeyOptions(availableFilterKeys, entityTypes ?? [], filterKeysMap, t_i18n);
  const groupId = group.id;
  const mode = (group.mode ?? 'and').toLowerCase();

  const handleChangeMode = (value: string) => {
    if (value.toLowerCase() === mode) return;
    helpers?.handleSwitchGlobalMode(groupId);
  };

  const handleAddCondition = () => {
    const initialFilter = getFirstDefaultConditionFilter(keyOptions, filterKeysMap);
    if (!initialFilter) return;
    helpers?.handleAddFilterWithEmptyValue(initialFilter, groupId);
  };

  const addGroupButton = (
    <Button
      variant="tertiary"
      size="small"
      disabled={disableNestedFilterGroup}
      startIcon={<LibraryAddOutlinedIcon fontSize="small" />}
      onClick={() => helpers?.handleAddFilterGroup(groupId, getFirstDefaultConditionFilter(keyOptions, filterKeysMap))}
      data-testid={`filter-group-add-group-${groupId ?? 'root'}`}
    >
      {t_i18n('Group')}
    </Button>
  );

  return (
    <Box
      data-testid={`filter-group-panel-${groupId ?? 'root'}`}
      sx={{
        width: '100%',
      }}
    >
      {!isReadOnly && (
        <Stack
          direction="row"
          sx={{
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 1,
            marginBottom: 1,
          }}
        >
          <Select value={mode} onValueChange={handleChangeMode}>
            <SelectTrigger
              id={`filter-group-mode-select-${groupId ?? 'root'}`}
              data-testid={`filter-group-mode-select-${groupId ?? 'root'}`}
              aria-label={t_i18n('Mode')}
              style={{ flexShrink: 0 }}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent aria-label={t_i18n('Mode')}>
              <SelectItem value="and">{t_i18n('and').toUpperCase()}</SelectItem>
              <SelectItem value="or">{t_i18n('or').toUpperCase()}</SelectItem>
            </SelectContent>
          </Select>
          <Stack
            direction="row"
            sx={{
              alignItems: 'center',
              gap: 1,
            }}
          >
            <Button
              variant="tertiary"
              size="small"
              startIcon={<AddOutlined fontSize="small" />}
              onClick={handleAddCondition}
              data-testid={`filter-group-add-condition-${groupId ?? 'root'}`}
            >
              {t_i18n('Condition')}
            </Button>
            {disableNestedFilterGroup ? (
              <Tooltip>
                {/* A disabled button gets no pointer event: the tooltip is on its wrapper. */}
                <TooltipTrigger asChild>
                  {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex */}
                  <span tabIndex={0}>{addGroupButton}</span>
                </TooltipTrigger>
                <TooltipContent>{t_i18n('Only one level of filter groups is allowed')}</TooltipContent>
              </Tooltip>
            ) : addGroupButton}
            <IconButton
              priority="tertiary"
              variant="destructive"
              onClick={() => helpers?.handleRemoveFilterGroup(groupId ?? '')}
              data-testid={`filter-group-remove-${groupId ?? 'root'}`}
              aria-label={t_i18n('Delete')}
              icon={<CloseOutlined fontSize="small" />}
            />
          </Stack>
        </Stack>
      )}
      <Stack sx={{ gap: 1 }}>
        {group.filters.length === 0 && (
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            {isReadOnly
              ? t_i18n('No rule apply')
              : (
                  <>
                    {`${t_i18n('No rule apply')} - `}
                    <Button
                      variant="tertiary"
                      onClick={handleAddCondition}
                      data-testid={`filter-group-add-condition-link-${groupId ?? 'root'}`}
                      style={{ textDecoration: 'underline', padding: 0, minWidth: 'auto' }}
                    >
                      {t_i18n('add a condition')}
                    </Button>
                  </>
                )}
          </Box>
        )}
        {group.filters.map((filter, index) => (
          <Fragment key={filter.id ?? `${filter.key}-${index}`}>
            {index !== 0 && (
              <Box
                data-testid="filter-group-mode-separator"
                sx={{ textTransform: 'uppercase', fontWeight: 'bold' }}
              >
                {t_i18n(mode)}
              </Box>
            )}
            <FilterRow filter={filter} />
          </Fragment>
        ))}
      </Stack>
      {group.filterGroups.length > 0 && (
        <Stack sx={{ gap: 1, marginTop: 1 }}>
          {group.filterGroups.map((subGroup, index) => (
            <Fragment key={subGroup.id ?? `sub-group-${index}`}>
              {(index !== 0 || group.filters.length > 0) && (
                <Box
                  data-testid="filter-group-mode-between-groups"
                  sx={{ textTransform: 'uppercase', fontWeight: 'bold' }}
                >
                  {t_i18n(mode)}
                </Box>
              )}
              <Box
                sx={{
                  paddingLeft: 2,
                  paddingY: 2,
                  borderLeft: 2,
                  borderRadius: 2,
                  borderColor: 'primary.main',
                }}
              >
                <FilterGroupPanel group={subGroup} />
              </Box>
            </Fragment>
          ))}
        </Stack>
      )}
    </Box>
  );
};

export default FilterGroupPanel;
