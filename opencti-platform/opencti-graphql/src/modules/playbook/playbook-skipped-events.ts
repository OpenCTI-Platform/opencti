import { getPlaybookSkippedEvents, type PlaybookSkippedEvent } from '../../database/redis';
import { getEntityFromCache } from '../../database/cache';
import { checkUserCanAccessStixElement } from '../../utils/access';
import { ENTITY_TYPE_SETTINGS } from '../../schema/internalObject';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';
import type { StixObject } from '../../types/stix-2-1-common';
import type { BasicStoreSettings } from '../../types/settings';
import type { AuthContext, AuthUser } from '../../types/user';

export type PlaybookSkippedEventView = Omit<PlaybookSkippedEvent, 'object_marking_refs' | 'granted_refs' | 'authorized_members'>;

// The element as the access check reads it: its markings, organizations and authorized members as recorded with the skip.
const skippedEventAsStix = (event: PlaybookSkippedEvent) => ({
  id: event.entity_id,
  type: event.entity_type,
  object_marking_refs: event.object_marking_refs,
  extensions: {
    [STIX_EXT_OCTI]: {
      type: event.entity_type,
      granted_refs: event.granted_refs ?? [],
      authorized_members: event.authorized_members ?? [],
    },
  },
}) as unknown as StixObject;

/**
 * The skipped events a reader may see: the entry is evaluated as SYSTEM_USER, so the list holds elements of every
 * marking; a row is returned only when the reader can access its element, and never with its access fields.
 * A row without access fields (written before they were recorded) is not returned.
 */
export const filterPlaybookSkippedEventsForUser = (
  context: AuthContext,
  user: AuthUser,
  events: PlaybookSkippedEvent[],
  hasPlatformOrg: boolean,
): PlaybookSkippedEventView[] => {
  return events
    .filter((event) => Array.isArray(event.object_marking_refs))
    .filter((event) => checkUserCanAccessStixElement(context, user, skippedEventAsStix(event), hasPlatformOrg))
    .map(({ object_marking_refs: _markings, granted_refs: _orgs, authorized_members: _members, ...view }) => view);
};

export const findPlaybookSkippedEvents = async (context: AuthContext, user: AuthUser, playbookId: string) => {
  const events = await getPlaybookSkippedEvents(playbookId);
  if (events.length === 0) return [];
  const settings = await getEntityFromCache<BasicStoreSettings>(context, user, ENTITY_TYPE_SETTINGS);
  return filterPlaybookSkippedEventsForUser(context, user, events, !!settings.platform_organization);
};
