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

import React, { Suspense } from 'react';
import { graphql, useLazyLoadQuery } from 'react-relay';
import MarkdownDisplay from '../../../components/markdownDisplay/MarkdownDisplay';
import { pirHistoryEntry } from './pir-page-utils';
import { PirHistoryMessageRemovedQuery } from './__generated__/PirHistoryMessageRemovedQuery.graphql';
import { displayEntityTypeForTranslation } from '../../../utils/String';
import { isNotEmptyField } from '../../../utils/utils';
import { useFormatter } from '../../../components/i18n';

export interface PirLog {
  readonly context_data: {
    readonly entity_id: string | null | undefined;
    readonly from_id: string | null | undefined;
    readonly entity_name: string | null | undefined;
    readonly entity_type: string | null | undefined;
    readonly message: string;
    readonly pir_score: number | null | undefined;
    readonly pir_changed_fields?: readonly string[] | null | undefined;
    readonly pir_removed_count?: number | null | undefined;
    readonly pir_removed_ids?: readonly string[] | null | undefined;
  } | null | undefined;
  readonly entity_type: string | null | undefined;
  readonly event_scope: string | null | undefined;
  readonly user: {
    readonly name: string;
  } | null | undefined;
}

// How many removed entities a history entry names, the others are counted.
const REMOVED_NAMES_SHOWN = 10;

// The names of the entities a look-back check removed, resolved at once.
const removedQuery = graphql`
  query PirHistoryMessageRemovedQuery($filters: FilterGroup, $count: Int) {
    stixCoreObjects(filters: $filters, first: $count) {
      edges {
        node {
          id
          representative {
            main
          }
        }
      }
    }
  }
`;

/**
 * Names the first entities a look-back check removed, the others (and the ones the user can't see) counted.
 *
 * @param props.ids The ids of the removed entities, as stored.
 * @param props.count How many entities the check removed.
 */
const PirHistoryRemovedEntities = ({ ids, count }: { ids: string[]; count: number }) => {
  const { t_i18n } = useFormatter();
  const shownIds = ids.slice(0, REMOVED_NAMES_SHOWN);
  const data = useLazyLoadQuery<PirHistoryMessageRemovedQuery>(removedQuery, {
    filters: { mode: 'and', filterGroups: [], filters: [{ key: ['ids'], values: shownIds }] },
    count: shownIds.length,
  });
  const names = (data.stixCoreObjects?.edges ?? []).map(({ node }) => node.representative.main);
  if (names.length === 0) return null;
  const others = count - names.length;
  return (
    <div>
      {others > 0
        ? t_i18n('Removed: {names} and {n} more', { values: { names: names.join(', '), n: others } })
        : t_i18n('Removed: {names}', { values: { names: names.join(', ') } })}
    </div>
  );
};

interface PirHistoryMessageProps {
  log: PirLog;
  pirName: string;
}

const PirHistoryMessage = ({ log }: PirHistoryMessageProps) => {
  const { t_i18n } = useFormatter();
  const { context_data, event_scope, user } = log;

  // An entry about the PIR itself: an edit, or the end of a look-back check.
  const pirEntry = pirHistoryEntry(context_data);
  if (pirEntry?.kind === 'edit') {
    const fields = pirEntry.fields.map((field) => t_i18n(field)).join(', ');
    return (
      <MarkdownDisplay
        commonmark
        remarkGfmPlugin
        content={`\`${user?.name}\` ${t_i18n('updated the PIR: {fields}', { values: { fields } })}`}
      />
    );
  }
  if (pirEntry?.kind === 'check') {
    let summary = t_i18n('Look-back check finished: {n} entities removed', { values: { n: pirEntry.count } });
    if (pirEntry.count === 0) summary = t_i18n('Look-back check finished: no entities removed');
    if (pirEntry.count === 1) summary = t_i18n('Look-back check finished: 1 entity removed');
    return (
      <div>
        <div>{summary}</div>
        {pirEntry.ids.length > 0 && (
          <Suspense fallback={null}>
            <PirHistoryRemovedEntities ids={pirEntry.ids} count={pirEntry.count} />
          </Suspense>
        )}
      </div>
    );
  }

  const getHistoryMessage = () => {
    const message = context_data?.message ?? '';
    const entityType = t_i18n(displayEntityTypeForTranslation(context_data?.entity_type ?? ''));

    const isUpdate = event_scope === 'update' && isNotEmptyField(context_data?.entity_name);

    if (context_data?.entity_type === 'in-pir') {
      if (event_scope === 'create') {
        return `${message} (score: ${context_data?.pir_score})`;
      }
      if (isUpdate) {
        return `${message} for \`${context_data?.entity_name?.split('in-pir')[0]}\``;
      }
      return message;
    }

    // Default message
    return `\`${user?.name}\` ${message} ${isUpdate ? `for \`${context_data?.entity_name}\` (${entityType})` : ''}`;
  };

  return (
    <MarkdownDisplay
      commonmark
      remarkGfmPlugin
      content={getHistoryMessage()}
    />
  );
};

export default PirHistoryMessage;
