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
import List from '@mui/material/List';
import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { useTheme } from '@mui/material/styles';
import ItemIcon from '../../../../components/ItemIcon';
import { Theme } from '../../../../components/Theme';
import { useFormatter } from '../../../../components/i18n';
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

// The reason of a skip as a sentence: the event type the entry does not listen to, the entry filter that was false,
// or an element the playbook user cannot see. Exported for the unit test.
export const describeSkipReason = (t_i18n: Translate, event: PlaybookSkippedEventItem) => {
  if (event.reason === 'event_type_disabled') {
    return t_i18n('The entry does not listen to {eventType} events', { values: { eventType: event.event_type } });
  }
  if (event.reason === 'access_denied') {
    return t_i18n('The playbook cannot access this element');
  }
  if (event.reason === 'filter_mismatch' && event.filter_key) {
    return t_i18n('Entry filter {key} ({operator}) was false', {
      values: { key: event.filter_key, operator: event.filter_operator ?? 'eq' },
    });
  }
  return t_i18n('The entry filters were false');
};

interface PlaybookSkippedEventsProps {
  open: boolean;
  onClose: () => void;
  skippedEvents: ReadonlyArray<PlaybookSkippedEventItem>;
}

const PlaybookSkippedEvents = ({ open, onClose, skippedEvents }: PlaybookSkippedEventsProps) => {
  const { t_i18n, nsdt } = useFormatter();
  const theme = useTheme<Theme>();
  return (
    <Drawer open={open} onClose={onClose} title={t_i18n('Skipped events')}>
      <List data-testid="playbook-skipped-events">
        {skippedEvents.map((event) => (
          <ListItem key={`${event.event_id}-${event.entity_id}`} dense={true} divider={true}>
            <ListItemIcon style={{ marginLeft: 10 }}>
              <ItemIcon type={event.entity_type} color={theme.palette.primary.main} />
            </ListItemIcon>
            <ListItemText
              primary={`${event.entity_name ?? event.entity_id} \u00b7 ${t_i18n(event.entity_type)}`}
              secondary={`${nsdt(event.event_date)} \u00b7 ${describeSkipReason(t_i18n, event)}`}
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
