/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import React, { useRef, useState, useEffect } from 'react';
import { styled } from '@mui/material/styles';
import FormControlLabel from '@mui/material/FormControlLabel';
import Alert from '@mui/material/Alert';
import { CSVLink } from 'react-csv';
import { graphql } from 'react-relay';
import ListLines from '../../../../../components/list_lines/ListLines';
import { usePaginationLocalStorage } from '../../../../../utils/hooks/useLocalStorage';
import useEntityToggle from '../../../../../utils/hooks/useEntityToggle';
import { AuditLinesPaginationQuery, AuditLinesPaginationQuery$variables } from './__generated__/AuditLinesPaginationQuery.graphql';
import useQueryLoading from '../../../../../utils/hooks/useQueryLoading';
import AuditLines, { AuditLinesQuery } from './AuditLines';
import { AuditLine_node$data } from './__generated__/AuditLine_node.graphql';
import { AuditLineDummy } from './AuditLine';
import useAuth from '../../../../../utils/hooks/useAuth';
import useHistoryFormatting from '../../../../../utils/hooks/useHistoryFormatting';
import { useFormatter } from '../../../../../components/i18n';
import { emptyFilterGroup } from '../../../../../utils/filters/filtersUtils';
import { fetchQuery } from '../../../../../relay/environment';
import Breadcrumbs from '../../../../../components/Breadcrumbs';
import useGranted, { KNOWLEDGE, SETTINGS_SECURITYACTIVITY } from '../../../../../utils/hooks/useGranted';
import useConnectedDocumentModifier from '../../../../../utils/hooks/useConnectedDocumentModifier';
import { Checkbox } from '@filigran/design-system';

const Container = styled('div')({
  margin: 0,
  padding: '0 200px 50px 0',
});

const LOCAL_STORAGE_KEY = 'audit';

export const AuditCSVQuery = graphql`
  query AuditCSVQuery(
    $search: String
    $types: [String!]
    $first: Int!
    $orderBy: LogsOrdering
    $orderMode: OrderingMode
    $filters: FilterGroup
    $tz: String
    $locale: String
    $unit_system: String
    $date_format: DateFormat
    $time_format: TimeFormat
  ) {
    audits(
      search: $search
      types: $types
      first: $first
      orderBy: $orderBy
      orderMode: $orderMode
      filters: $filters
    ) {
      edges {
        node {
          id
          entity_type
          event_type
          event_scope
          event_status
          timestamp
          context_uri
          user {
            id
            name
          }
          user_metadata
          context_data(tz: $tz, locale: $locale, unit_system: $unit_system, date_format: $date_format, time_format: $time_format) {
            entity_id
            entity_type
            entity_name
            message
            from_id
            to_id
            changes {
              field
              changes_added
              changes_removed
            }
          }
        }
      }
    }
  }
`;

type AuditCsvNode = {
  id: string;
  entity_type?: string | null;
  event_type: string;
  event_scope?: string | null;
  event_status: string;
  timestamp: unknown;
  context_uri?: string | null;
  user?: { id: string; name: string } | null;
  user_metadata?: unknown;
  context_data?: {
    entity_id?: string | null;
    entity_type?: string | null;
    entity_name?: string | null;
    message: string;
    from_id?: string | null;
    to_id?: string | null;
    changes?: ReadonlyArray<{
      field: string;
      changes_added?: ReadonlyArray<string> | null;
      changes_removed?: ReadonlyArray<string> | null;
    } | null> | null;
  } | null;
};

type AuditCsvRow = {
  id: string;
  entity_type?: string | null;
  event_type: string;
  event_scope?: string | null;
  event_status: string;
  timestamp: unknown;
  context_uri?: string | null;
  user_id: string;
  user_name: string;
  context_data_id: string;
  context_data_entity_type: string;
  context_data_entity_name: string;
  context_data_message: string;
  user_metadata: string;
  context_data_from_id: string;
  context_data_to_id: string;
  context_data_changes: string;
};

// react-csv wraps values in quotes but never escapes quotes within them (no RFC4180 support),
// so every string value must go through this before being handed to CSVLink, otherwise the row breaks and columns shift.
export const escapeCsvValue = <T,>(value: T): T | string => (typeof value === 'string' ? value.replace(/"/g, '""') : value);

export const toCsvSafeJson = (value: unknown): string => {
  if (value === null || value === undefined) return 'undefined';
  // JSON.stringify returns undefined for non-serializable inputs such as functions or symbols.
  const serialized = JSON.stringify(value);
  return serialized === undefined ? 'undefined' : escapeCsvValue(serialized);
};

// Column order is a public contract: consumers (SIEM, scripts, spreadsheets) may read the export by position,
// so new columns must only be appended after the existing ones.
export const buildAuditCsvData = (nodes: Array<{ node: AuditCsvNode }>): AuditCsvRow[] => nodes.map(({ node }) => ({
  id: escapeCsvValue(node.id),
  entity_type: escapeCsvValue(node.entity_type),
  event_type: escapeCsvValue(node.event_type),
  event_scope: escapeCsvValue(node.event_scope),
  event_status: escapeCsvValue(node.event_status),
  timestamp: escapeCsvValue(node.timestamp),
  context_uri: escapeCsvValue(node.context_uri),
  user_id: escapeCsvValue(node.user?.id ?? 'undefined'),
  user_name: escapeCsvValue(node.user?.name ?? 'undefined'),
  context_data_id: escapeCsvValue(node.context_data?.entity_id ?? 'undefined'),
  context_data_entity_type: escapeCsvValue(node.context_data?.entity_type ?? 'undefined'),
  context_data_entity_name: escapeCsvValue(node.context_data?.entity_name ?? 'undefined'),
  context_data_message: escapeCsvValue(node.context_data?.message ?? 'undefined'),
  user_metadata: toCsvSafeJson(node.user_metadata),
  context_data_from_id: escapeCsvValue(node.context_data?.from_id ?? 'undefined'),
  context_data_to_id: escapeCsvValue(node.context_data?.to_id ?? 'undefined'),
  context_data_changes: toCsvSafeJson(node.context_data?.changes),
}));

const Audit = () => {
  const csvLink = useRef<
  CSVLink & HTMLAnchorElement & { link: HTMLAnchorElement }
  >(null);
  const hasPageRendered = useRef(false);
  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<AuditCsvRow[]>([]);
  const { settings } = useAuth();
  const hasBothCapabilities = useGranted(
    [SETTINGS_SECURITYACTIVITY, KNOWLEDGE],
    true,
  );
  const { t_i18n } = useFormatter();
  const { setTitle } = useConnectedDocumentModifier();
  setTitle(t_i18n('Events | Activity | Settings'));

  const {
    viewStorage,
    paginationOptions,
    helpers: storageHelpers,
  } = usePaginationLocalStorage<AuditLinesPaginationQuery$variables>(
    LOCAL_STORAGE_KEY,
    {
      numberOfElements: { number: 0, symbol: '', original: 0 },
      filters: emptyFilterGroup,
      searchTerm: '',
      sortBy: 'timestamp',
      orderAsc: false,
      openExports: false,
      types: ['Activity'],
      count: 25,
    },
  );
  const { numberOfElements, filters, searchTerm, sortBy, orderAsc, types } = viewStorage;
  // The messages are written in the user's time zone, language and unit system, which are not stored with the view.
  const queryPaginationOptions = { ...paginationOptions, ...useHistoryFormatting() };
  const { selectedElements, deSelectedElements, selectAll, onToggleEntity } = useEntityToggle<AuditLine_node$data>(LOCAL_STORAGE_KEY);
  const dataColumns = {
    timestamp: {
      label: 'Timestamp',
      width: '15%',
      isSortable: true,
    },
    user: {
      label: 'User',
      width: '15%',
      isSortable: false,
    },
    event_type: {
      label: 'Event type',
      width: '10%',
      isSortable: true,
    },
    event_scope: {
      label: 'Event scope',
      width: '10%',
      isSortable: true,
    },
    message: {
      label: 'Message',
      width: '50%',
      isSortable: false,
    },
  };
  const queryRef = useQueryLoading<AuditLinesPaginationQuery>(
    AuditLinesQuery,
    queryPaginationOptions,
  );
  useEffect(() => {
    if (!loading && hasPageRendered.current) {
      csvLink?.current?.link?.click();
    }
    hasPageRendered.current = true;
  }, [loading]);
  const handleExportCsv = async () => {
    setLoading(true);
    await fetchQuery(AuditCSVQuery, { ...queryPaginationOptions, first: 5000 })
      .toPromise()
      .then((result) => {
        // eslint-disable-next-line @typescript-eslint/ban-ts-comment
        // @ts-ignore
        const { audits } = result;
        // eslint-disable-next-line @typescript-eslint/ban-ts-comment
        // @ts-ignore
        const csvData = buildAuditCsvData(audits.edges);
        setData(csvData);
        setLoading(false);
      });
  };

  const extraFields = hasBothCapabilities ? (
    <div style={{ marginLeft: 10 }}>
      <FormControlLabel
        value="start"
        control={(
          <Checkbox
            aria-label={t_i18n('Include knowledge')}
            onCheckedChange={() => {
              const newTypes = types?.length === 1 ? ['History', 'Activity'] : ['Activity'];
              storageHelpers.handleAddProperty('types', newTypes);
            }}
            checked={types?.length === 2}
          />
        )}
        label={t_i18n('Include knowledge')}
        labelPlacement="end"
        sx={{ '& .MuiFormControlLabel-label': { ml: 1 } }}
      />
    </div>
  ) : <></>;
  return (
    <Container data-testid="audit-page">
      <Breadcrumbs elements={[
        { label: t_i18n('Settings') },
        { label: t_i18n('Activity') },
        { label: t_i18n('Events'), current: true },
      ]}
      />
      {settings.platform_demo && (
        <Alert severity="info" variant="outlined" style={{ marginBottom: 30 }}>
          {t_i18n(
            'This platform is running in demo mode, all names in the activity and audit logs are redacted.',
          )}
        </Alert>
      )}
      <ListLines
        helpers={storageHelpers}
        sortBy={sortBy}
        orderAsc={orderAsc}
        dataColumns={dataColumns}
        handleSort={storageHelpers.handleSort}
        handleSearch={storageHelpers.handleSearch}
        handleAddFilter={storageHelpers.handleAddFilter}
        handleRemoveFilter={storageHelpers.handleRemoveFilter}
        handleSwitchGlobalMode={storageHelpers.handleSwitchGlobalMode}
        handleSwitchLocalMode={storageHelpers.handleSwitchLocalMode}
        selectAll={selectAll}
        extraFields={extraFields}
        keyword={searchTerm}
        filters={filters}
        paginationOptions={paginationOptions}
        numberOfElements={numberOfElements}
        handleExportCsv={handleExportCsv}
        entityTypes={types}
        iconExtension
      >
        {queryRef && (
          <React.Suspense
            fallback={(
              <>
                {Array(20)
                  .fill(0)
                  .map((_, idx) => (
                    <AuditLineDummy key={idx} dataColumns={dataColumns} />
                  ))}
              </>
            )}
          >
            <AuditLines
              queryRef={queryRef}
              paginationOptions={queryPaginationOptions}
              dataColumns={dataColumns}
              onLabelClick={storageHelpers.handleAddFilter}
              selectedElements={selectedElements}
              deSelectedElements={deSelectedElements}
              onToggleEntity={onToggleEntity}
              selectAll={selectAll}
              setNumberOfElements={storageHelpers.handleSetNumberOfElements}
            />
          </React.Suspense>
        )}
      </ListLines>
      <CSVLink filename={`${t_i18n('Audit logs')}.csv`} ref={csvLink} data={data} />
    </Container>
  );
};

export default Audit;
