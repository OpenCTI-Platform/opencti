import { FilterOptionValue } from '@components/common/lists/FilterAutocomplete';
import SearchScopeElement from '@components/common/lists/SearchScopeElement';
// fds:keep-mui gap #66 — ComboboxChips has no per-chip slot: no between-chips AND/OR toggle, no locked chip (fds-migration/LIBRARY-FEEDBACK.md)
import { Autocomplete, AutocompleteChangeReason, AutocompleteInputChangeReason } from '@mui/material';
import { useTheme } from '@mui/material/styles';
// fds:keep-mui gap #66 — paired with the Autocomplete above
import TextField from '@mui/material/TextField';
import { ClearOutlined, HighlightOffOutlined } from '@mui/icons-material';
import { Chip, IconButton, Tooltip, TooltipContent } from '@filigran/design-system';
import TooltipTrigger from '../../common/tooltip/TooltipTrigger';
import { Dispatch, Fragment, FunctionComponent, SetStateAction, SyntheticEvent, useEffect, useRef } from 'react';
import { Filter, FilterEditorInputValue } from '../../../utils/filters/filtersHelpers-types';
import { isStixObjectTypes } from '../../../utils/filters/filtersUtils';
import { filterEntityOptions } from '../../../utils/filters/SearchEntitiesUtil';
import { useFormatter } from '../../i18n';
import { useFilterEditorContext } from './FilterEditorContext';
import FilterEntityOption from './FilterEntityOption';
import useFilterEntityOptions from './useFilterEntityOptions';
import { applyValueChange, AUTOCOMPLETE_KEY_ACTIONS, computeValueChange, getEditedValues, isChangeBlocked } from './filterEntityValueActions';
import { onActivationKey } from '../../../utils/domEvent';

export interface FilterEntityAutocompleteProps {
  filter?: Filter;
  filterKey: string;
  setInputValues: Dispatch<SetStateAction<FilterEditorInputValue[]>>;
  subKey?: string;
  disabled?: boolean;
  label?: string;
}

/**
 * Default value editor of a filter: a multi-select over the entities matching the filter
 * definition, searched server-side through the shared editor state.
 *
 * Split out of FilterValueInput because it is the one value widget that is not a plain
 * controlled input: it owns the entity search, the search-scope adornment and the whole
 * `fds:keep-mui` debt of the filters area (gap #66). FilterValueInput falls back to it for
 * every filter type that has no dedicated widget.
 *
 * The search and the option assembly live in `useFilterEntityOptions`, the value semantics
 * in `filterEntityValueActions`; what remains here is the MUI wiring.
 */
const FilterEntityAutocomplete: FunctionComponent<FilterEntityAutocompleteProps> = ({
  filter,
  filterKey,
  setInputValues,
  subKey,
  disabled = false,
  label,
}) => {
  const { t_i18n } = useFormatter();
  const theme = useTheme();
  const { helpers, availableRelationFilterTypes } = useFilterEditorContext();
  const {
    searchKey,
    options,
    selectedOptions,
    inputValue,
    setInputValue,
    triggerSearch,
    searchScope,
    setSearchScope,
  } = useFilterEntityOptions({
    filter,
    filterKey,
    subKey,
    setInputValues,
  });

  const inputRef = useRef<HTMLInputElement | null>(null);

  // Same as BasicFilterInput: the operator select is rendered before this field,
  // so without focus on open the value takes an extra Tab to reach — and focusing
  // it is also what triggers the first entity search (see `onFocus` below).
  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const handleAutocompleteChange = (_event: SyntheticEvent, newValue: FilterOptionValue[], reason: AutocompleteChangeReason) => {
    const currentValues = getEditedValues(filter, subKey);
    const change = computeValueChange(currentValues, newValue.map((v) => v.value), reason);
    if (reason === AUTOCOMPLETE_KEY_ACTIONS.SELECT_OPTION) {
      setInputValue('');
    }
    if (change.type === 'none' || isChangeBlocked(change, currentValues, disabled)) return;
    applyValueChange(change, { helpers, filter, subKey });
  };

  // Set while the clear button hands focus back to the input: that focus must not
  // search again, it would read the input before React empties it.
  const isRefocusingAfterClearRef = useRef(false);

  const handleClearInputValue = () => {
    setInputValue('');
    triggerSearch({ target: { value: '' } } as unknown as SyntheticEvent);
    // The clear button unmounts with the text it clears, and the Autocomplete root
    // refocuses the input on any click inside it, right after this handler. Focus it
    // first, flagged, so that refocus is a no-op instead of a search for the old text.
    isRefocusingAfterClearRef.current = true;
    inputRef.current?.focus();
    isRefocusingAfterClearRef.current = false;
  };

  const handleInputFocus = (event: SyntheticEvent) => {
    if (isRefocusingAfterClearRef.current) return;
    triggerSearch(event);
  };

  return (
    <Autocomplete
      // FDS-WORKAROUND #66: stays on MUI. The search-scope selector would now fit
      // `adornment` on ComboboxField (#155), but ComboboxChips cannot render the
      // AND/OR toggle between chips nor the locked chip. See fds-migration/LIBRARY-FEEDBACK.md
      multiple
      key={searchKey}
      size="small"
      // Height parity with the design-system Select/Combobox next to it: MUI's small Autocomplete
      // stacks a 6px root padding on a content-sized input (~37px empty). Zero the vertical padding
      // so the field rests on the theme's MuiOutlinedInput minHeight (36px) instead of its content.
      sx={{
        '& .MuiOutlinedInput-root.MuiInputBase-sizeSmall': { paddingTop: 0, paddingBottom: 0 },
      }}
      value={selectedOptions}
      inputValue={inputValue}
      getOptionLabel={(option) => option.label ?? ''}
      noOptionsText={t_i18n('No available options')}
      options={options}
      // getOptionsFromEntities orders the groups by their first shown option: it must know the filter used here
      filterOptions={filterEntityOptions}
      disableClearable={disabled}
      // Distinct icon + label from the "Clear search" button rendered in
      // the input's endAdornment, since this one clears the whole selection.
      clearText={t_i18n('Clear all')}
      clearIcon={<ClearOutlined fontSize="small" />}
      groupBy={(option) => t_i18n(option?.group ? option?.group : label)}
      onInputChange={(event, newInputValue, reason: AutocompleteInputChangeReason) => {
        if (reason === AUTOCOMPLETE_KEY_ACTIONS.INPUT || reason === AUTOCOMPLETE_KEY_ACTIONS.CLEAR) {
          setInputValue(newInputValue);
        }
        if (event && reason === AUTOCOMPLETE_KEY_ACTIONS.INPUT) {
          triggerSearch({ target: { value: newInputValue } } as unknown as SyntheticEvent);
        }
      }}
      onChange={handleAutocompleteChange}
      disableCloseOnSelect
      isOptionEqualToValue={(option, val) => option.value === val.value}
      renderValue={(tagValue, getItemProps) => tagValue.map((option, index) => {
        const { key, onDelete, className } = getItemProps({ index });
        const isLockedValue = disabled && tagValue.length === 1;
        const chip = isLockedValue
          ? (
              <Tooltip key={key}>
                <TooltipTrigger asChild>
                  <span>
                    <Chip className={className} label={option.label} disabled />
                  </span>
                </TooltipTrigger>
                <TooltipContent>
                  {t_i18n('Cannot be removed: the relationship type is required when a filter is configured')}
                </TooltipContent>
              </Tooltip>
            )
          : <Chip key={key} className={className} label={option.label} onDelete={() => onDelete(index)} />;
        // A subKey value list (e.g. regardingOf/dynamicRegardingOf's relationship_type) has no
        // mode of its own in the data model (filterEntityValueActions builds `{ key, values }`
        // with no mode) — toggling it here would silently flip the parent filter's mode instead.
        const showModeToggle = !disabled && !subKey && filter && index < tagValue.length - 1;
        return (
          <Fragment key={key}>
            {chip}
            {showModeToggle && (
              <span
                role="button"
                tabIndex={0}
                onClick={() => helpers?.handleSwitchLocalMode?.(filter)}
                onKeyDown={onActivationKey(() => helpers?.handleSwitchLocalMode?.(filter))}
                style={{
                  display: 'inline-block',
                  cursor: 'pointer',
                  userSelect: 'none',
                  margin: '0 4px',
                  padding: '2px 6px',
                  borderRadius: 4,
                  fontSize: 12,
                  fontFamily: 'Consolas, monaco, monospace',
                  backgroundColor: theme.palette.action?.disabled,
                }}
              >
                {t_i18n((filter.mode ?? 'or').toUpperCase())}
              </span>
            )}
          </Fragment>
        );
      })}
      renderInput={(paramsInput) => (
        <TextField
          {...paramsInput}
          slotProps={{
            ...paramsInput.slotProps,
            input: {
              ...paramsInput.slotProps.input,
              // A real, focusable button instead of the native type="search"
              // clear icon, which keyboard users cannot reach.
              endAdornment: (
                <>
                  {inputValue && (
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <IconButton
                          variant="default"
                          priority="tertiary"
                          size="sm"
                          className="rounded-full text-default-secondary"
                          onClick={handleClearInputValue}
                          aria-label={t_i18n('Clear search')}
                          icon={<HighlightOffOutlined fontSize="small" />}
                        />
                      </TooltipTrigger>
                      <TooltipContent>{t_i18n('Clear search')}</TooltipContent>
                    </Tooltip>
                  )}
                  {isStixObjectTypes.includes(searchKey)
                    ? (
                        <SearchScopeElement
                          name={searchKey}
                          searchScope={searchScope}
                          setSearchScope={setSearchScope}
                          availableRelationFilterTypes={availableRelationFilterTypes}
                          additionalEntityTypes={filterKey === 'regardingOf' && subKey === 'id' ? ['External-Reference'] : undefined}
                        />
                      )
                    : paramsInput.slotProps.input.endAdornment}
                </>
              ),
            },
          }}
          label={t_i18n(label)}
          variant="outlined"
          size="small"
          fullWidth={true}
          inputRef={inputRef}
          onFocus={handleInputFocus}
        />
      )}
      renderOption={(props, option) => {
        const currentValues = getEditedValues(filter, subKey);
        const checked = currentValues.includes(option.value);
        const { key, ...otherProps } = props;
        return (
          <FilterEntityOption
            key={key || option.value}
            option={option}
            checked={checked}
            disabled={disabled && checked && currentValues.length === 1}
            liProps={otherProps}
          />
        );
      }}
    />
  );
};

export default FilterEntityAutocomplete;
