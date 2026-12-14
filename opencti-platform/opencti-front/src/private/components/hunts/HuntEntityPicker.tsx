import React, { Suspense, useEffect, useRef, useState } from 'react';
import { fetchQuery, graphql } from 'react-relay';
import {
  Combobox,
  ComboboxChips,
  ComboboxClear,
  ComboboxContent,
  ComboboxControls,
  ComboboxField,
  ComboboxInput,
  ComboboxLabel,
  DialogBody,
  DialogFooter,
  Text,
} from '@filigran/design-system';
import { Box } from '@mui/material';
import Button from '@common/button/Button';
import { environment } from '../../../relay/environment';
import { useFormatter } from '../../../components/i18n';
import { HuntSuggestionList } from './HuntSuggestions';
import { HuntEntityPickerQuery$data } from './__generated__/HuntEntityPickerQuery.graphql';

// What a hunt can be launched from today: observables and indicators give their own values, containers
// give the values of what they contain. Threat actors, campaigns and malware come once the extraction
// follows their relationships.
export const HUNTABLE_TYPES = ['Report', 'Grouping', 'Case-Incident', 'Case-Rfi', 'Case-Rft', 'Indicator', 'Stix-Cyber-Observable'];
const SEARCH_DELAY_MS = 250;

const huntEntityPickerQuery = graphql`
  query HuntEntityPickerQuery($search: String, $types: [String], $first: Int) {
    stixCoreObjects(search: $search, types: $types, first: $first, orderBy: _score, orderMode: desc) {
      edges {
        node {
          id
          entity_type
          representative {
            main
          }
        }
      }
    }
  }
`;

interface HuntEntityOption {
  id: string;
  type: string;
  label: string;
}

interface HuntEntityPickerProps {
  onContinue: (ids: string[]) => void;
  onClose: () => void;
}

const HuntEntityPicker = ({ onContinue, onClose }: HuntEntityPickerProps) => {
  const { t_i18n } = useFormatter();
  const [search, setSearch] = useState('');
  const [options, setOptions] = useState<HuntEntityOption[]>([]);
  const [selected, setSelected] = useState<HuntEntityOption[]>([]);
  const [loading, setLoading] = useState(false);
  const fieldRef = useRef<HTMLDivElement>(null);

  // The dialog opens on what to hunt: the search field takes the keyboard right away.
  useEffect(() => {
    const frame = requestAnimationFrame(() => fieldRef.current?.querySelector('input')?.focus());
    return () => cancelAnimationFrame(frame);
  }, []);

  useEffect(() => {
    setLoading(true);
    const timeout = setTimeout(() => {
      fetchQuery(environment, huntEntityPickerQuery, { search, types: HUNTABLE_TYPES, first: 15 })
        .toPromise()
        .then((data) => {
          const edges = (data as HuntEntityPickerQuery$data | undefined)?.stixCoreObjects?.edges ?? [];
          setOptions(edges.map(({ node }) => ({ id: node.id, type: node.entity_type, label: node.representative.main })));
        })
        .finally(() => setLoading(false));
    }, SEARCH_DELAY_MS);
    return () => clearTimeout(timeout);
  }, [search]);

  return (
    <>
      <DialogBody ref={fieldRef}>
        <Combobox<HuntEntityOption>
          multiple
          options={options}
          value={selected}
          onValueChange={(value) => setSelected((value ?? []) as HuntEntityOption[])}
          inputValue={search}
          onInputChange={(value) => setSearch(value)}
          // The platform searches: every option it returns is a match, even when the label does not contain the words.
          filterOptions={(candidates) => candidates}
          getOptionLabel={(option) => option.label}
          isOptionEqualToValue={(a, b) => a.id === b.id}
          groupBy={(option) => t_i18n(`entity_${option.type}`)}
          loading={loading}
          // Closed once something is picked: the list would otherwise cover the Continue button.
          closeOnSelect
        >
          <ComboboxLabel>{t_i18n('What to hunt')}</ComboboxLabel>
          <ComboboxField>
            <ComboboxChips aria-label={t_i18n('What to hunt')} />
            <ComboboxInput placeholder={t_i18n('Search a report, an indicator or an observable')} />
            <ComboboxControls>
              <ComboboxClear />
            </ComboboxControls>
          </ComboboxField>
          <ComboboxContent
            emptyMessage={t_i18n('No report, indicator or observable matches')}
            loadingMessage={t_i18n('Searching…')}
            listAriaLabel={t_i18n('What to hunt')}
          />
        </Combobox>
        <Text variant="content-caption" as="p" className="mt-2 text-default-secondary">
          {t_i18n('A report or a case brings the IP addresses, domains, URLs and hashes it contains.')}
        </Text>
        {selected.length === 0 && (
          <Box sx={{ mt: 3 }}>
            <Suspense fallback={null}>
              <HuntSuggestionList onLaunched={onClose} />
            </Suspense>
          </Box>
        )}
      </DialogBody>
      <DialogFooter>
        <Button variant="secondary" onClick={onClose}>{t_i18n('Cancel')}</Button>
        <Button onClick={() => onContinue(selected.map((option) => option.id))} disabled={selected.length === 0}>{t_i18n('Continue')}</Button>
      </DialogFooter>
    </>
  );
};

export default HuntEntityPicker;
