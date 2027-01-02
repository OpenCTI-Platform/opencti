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

import React from 'react';
import { Link } from 'react-router';
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { useTheme } from '@mui/material/styles';
import ItemIcon from '../../../../components/ItemIcon';
import { Theme } from '../../../../components/Theme';
import { useFormatter } from '../../../../components/i18n';
import { filterOperatorLabel } from '../../../../components/filters/fields/filterOperatorLabels';
import { useBuildFilterKeysMapFromEntityType } from '../../../../utils/filters/filtersUtils';
import Drawer from '../../common/drawer/Drawer';

export interface PlaybookSkippedEventItem {
  readonly event_id: string;
  readonly event_date: string;
  readonly event_type: string;
  readonly entity_id: string;
  readonly entity_type: string;
  readonly entity_name?: string | null;
  readonly reason: string;
  readonly filter_key?: string | null;
  readonly filter_operator?: string | null;
}

type Translate = (key: string, options?: { values?: Record<string, string> }) => string;

// The filter keys a playbook entry filter can use: the label of the false filter is read from them.
const SKIPPED_EVENT_FILTER_ENTITY_TYPES = ['Stix-Core-Object', 'stix-core-relationship', 'stix-sighting-relationship'];

// The i18n key of each stream event type, so the sentence never shows the raw event code.
const SKIPPED_EVENT_TYPE_LABELS: Record<string, string> = {
  create: 'Creation',
  update: 'Modification',
  delete: 'Deletion',
};

// The reason of a skip as a sentence: the event type the entry does not listen to, or the entry filter that was false
// (its translated label and operator, never the raw attribute key or operator code).
// filterLabel is the i18n key of the filter's label, when its definition is known. Exported for the unit test.
export const describeSkipReason = (t_i18n: Translate, event: PlaybookSkippedEventItem, filterLabel?: string | null) => {
  if (event.reason === 'event_type_disabled') {
    const eventTypeLabel = SKIPPED_EVENT_TYPE_LABELS[event.event_type] ?? event.event_type;
    return t_i18n('The entry does not listen to {eventType} events', { values: { eventType: t_i18n(eventTypeLabel) } });
  }
  if (event.reason === 'filter_mismatch' && event.filter_key) {
    return t_i18n('Entry filter {key} ({operator}) was false', {
      values: {
        key: t_i18n(filterLabel ?? event.filter_key),
        operator: t_i18n(filterOperatorLabel(event.filter_operator ?? 'eq')),
      },
    });
  }
  return t_i18n('The entry filters were false');
};

// True when the entry node of the playbook is "Listen knowledge events", the only entry that records skipped events.
// Exported for the unit test.
export const isStreamEntryPlaybook = (playbookDefinition?: string | null) => {
  if (!playbookDefinition) return false;
  try {
    const definition = JSON.parse(playbookDefinition) as { nodes?: Array<{ component_id?: string }> };
    return (definition.nodes ?? []).some((node) => node.component_id === 'PLAYBOOK_INTERNAL_DATA_STREAM');
  } catch {
    return false;
  }
};

interface PlaybookSkippedEventsProps {
  open: boolean;
  onClose: () => void;
  skippedEvents: ReadonlyArray<PlaybookSkippedEventItem>;
}

// The ids of the elements a delete event of the list names: they have no page left to open. Exported for the unit test.
export const deletedEntityIds = (events: ReadonlyArray<PlaybookSkippedEventItem>) => new Set(
  events.filter((event) => event.event_type === 'delete').map((event) => event.entity_id),
);

// An element is linked to its page unless it was deleted: by this event, or by a delete event of the same element
// elsewhere in the list (its earlier create or update rows would open a page that no longer exists). Exported for the unit test.
export const isSkippedEventLinked = (event: PlaybookSkippedEventItem, deletedIds: ReadonlySet<string>) => {
  return event.event_type !== 'delete' && !deletedIds.has(event.entity_id);
};

// The element of a skipped event, by name and linked to its page; an element without a name reads "Unknown",
// never its id. A deleted element has no page left to open, so it is not linked.
const SkippedEventElement = ({ event, linked }: { event: PlaybookSkippedEventItem; linked: boolean }) => {
  const { t_i18n } = useFormatter();
  const name = event.entity_name || t_i18n('Unknown');
  if (!linked) {
    return <>{name}</>;
  }
  return <Link to={`/dashboard/id/${event.entity_id}`}>{name}</Link>;
};

const PlaybookSkippedEvents = ({ open, onClose, skippedEvents }: PlaybookSkippedEventsProps) => {
  const { t_i18n, nsdt } = useFormatter();
  const theme = useTheme<Theme>();
  const filterKeysMap = useBuildFilterKeysMapFromEntityType(SKIPPED_EVENT_FILTER_ENTITY_TYPES);
  const deletedIds = deletedEntityIds(skippedEvents);
  return (
    <Drawer open={open} onClose={onClose} title={t_i18n('Skipped events')}>
      <List data-testid="playbook-skipped-events">
        {skippedEvents.map((event) => (
          <ListItem key={`${event.event_id}-${event.entity_id}`} dense={true} divider={true}>
            <ListItemIcon style={{ marginLeft: 10 }}>
              <ItemIcon type={event.entity_type} color={theme.palette.primary.main} />
            </ListItemIcon>
            <ListItemText
              primary={(
                <>
                  <SkippedEventElement event={event} linked={isSkippedEventLinked(event, deletedIds)} />
                  {` \u00b7 ${t_i18n(`entity_${event.entity_type}`)}`}
                </>
              )}
              secondary={`${nsdt(event.event_date)} \u00b7 ${describeSkipReason(
                t_i18n,
                event,
                event.filter_key ? filterKeysMap.get(event.filter_key)?.label : null,
              )}`}
            />
          </ListItem>
        ))}
        <div style={{ paddingTop: 10 }}>
          {skippedEvents.length > 0
            ? t_i18n('The last 50 events of the playbook entity types that did not start it, kept 7 days')
            : t_i18n('No event of the playbook entity types was skipped in the last 7 days')}
        </div>
      </List>
    </Drawer>
  );
};

export default PlaybookSkippedEvents;
