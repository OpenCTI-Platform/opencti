import * as R from 'ramda';
import type { AuthContext, AuthUser } from '../../types/user';
import type { EditInput, MemberAccessInput } from '../../generated/graphql';
import { MEMBER_ACCESS_RIGHT_VIEW } from '../../utils/access';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import {
  CONFIG_IMPORT_UNCHANGED_REASON,
  configImportReasonValue,
  configImportValidationReason,
  freeConfigImportName,
  joinConfigImportReasons,
} from '../configImport/configImport-utils';
import { CONFIG_IMPORT_MEMBERS_NOT_FOUND_REASON, type ConfigImportMembersOptions, membersKeptByOverwrite, resolveConfigImportMembers } from '../configImport/configImport-members';
import type { ConfigPresetImportCredential } from '../configPreset/import/configPreset-import-types';
import { addNotifier, findNotifiersByName, normalizeNotifierConfiguration, notifierEdit, validateNotifier } from './notifier-domain';
import { NOTIFIER_DESTINATION_CHANGED_REASON, notifierConfigurationWithCredentials, notifierCredentials, parseNotifierConfiguration } from './notifier-credentials';
import { NOTIFIER_NAME_MAX_LENGTH, type NotifierImportConfiguration, notifierImportSchema } from './notifier-import-schema';
import type { BasicStoreEntityNotifier } from './notifier-types';

export interface NotifierImportOptions extends ConfigImportOptions, ConfigImportMembersOptions {
  // The names the earlier items of the same dry run take: the notifier of a name is imported once per import
  reservedNames?: Set<string>;
  // The values the user gives for the credentials the bundle does not carry, by credential key
  credentials?: Record<string, string>;
}

export type NotifierImportCode = 'invalid' | 'exists' | 'unchanged' | 'ambiguous' | 'duplicate' | 'name_conflict' | 'credentials_required';

export type NotifierImportResult = ConfigImportResult<NotifierImportConfiguration, NotifierImportCode> & { credentials?: ConfigPresetImportCredential[] };

const refused = (
  status: 'failed' | 'skipped',
  code: NotifierImportCode,
  reason: string,
  exists: boolean,
  configuration?: NotifierImportConfiguration,
  credentials?: ConfigPresetImportCredential[],
): NotifierImportResult => ({ status, code, reason, exists, configuration, credentials });

const listReason = (prefix: string, values: string[]) => (values.length > 0 ? `${prefix}: ${configImportReasonValue(values.join(', '))}` : undefined);

const errorReason = (error: unknown) => {
  const data = (error as { data?: { reason?: string } })?.data;
  return data?.reason ?? (error instanceof Error ? error.message : String(error));
};

// The configuration as the platform stores it, validated by the schema of its connector: undefined with the reason when it is refused
const storedConfigurationOf = (connectorId: string, configuration: Record<string, unknown>) => {
  const notifier = { notifier_connector_id: connectorId, notifier_configuration: JSON.stringify(configuration) };
  try {
    validateNotifier(notifier);
    return { stored: normalizeNotifierConfiguration(notifier) };
  } catch (error) {
    return { error: errorReason(error) };
  }
};

const sameConfiguration = (current: string, next: string) => {
  const a = parseNotifierConfiguration(current);
  const b = parseNotifierConfiguration(next);
  return !!a && !!b && R.equals(a, b);
};

// A notifier is only shared to view it: the bundle can say more, the platform writes view
const toNotifierMembers = (members: MemberAccessInput[]) => members.map(({ id }) => ({ id, access_right: MEMBER_ACCESS_RIGHT_VIEW }));

// The one place where a notifier is imported from a configuration bundle: validates, finds the notifier by its name and writes it through the domain,
// which checks the configuration against the schema of its connector. A refusal is a result, not an error; a dry run decides the same result and
// writes nothing. The standard id of a notifier is random, so its name is its identity: overwrite patches the notifier that has it, else creates it,
// several of them are refused. Copy creates it under a free name. A webhook comes without its url and its secrets: the user gives them, else the
// notifier an overwrite targets keeps its own, else the item is refused.
export const importNotifier = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  options: NotifierImportOptions,
): Promise<NotifierImportResult> => {
  const { mode, dryRun = false, reservedNames, credentials: givenValues = {} } = options;
  const liveContext = { ...context, draft_context: '' };
  const parsed = notifierImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return refused('failed', 'invalid', configImportValidationReason(parsed.error), false);
  }
  const { data } = parsed;
  const connectorId = data.notifier_connector_id;
  const sameName = await findNotifiersByName(liveContext, user, data.name);
  const { members, missing: missingMembers } = await resolveConfigImportMembers(liveContext, data.authorized_members, options);
  const membersReason = listReason(CONFIG_IMPORT_MEMBERS_NOT_FOUND_REASON, missingMembers);

  // The configuration to write for a target (none for a new notifier), or the refusal
  const prepare = (target: BasicStoreEntityNotifier | undefined, shown: ConfigPresetImportCredential[]) => {
    const credentials = notifierCredentials(connectorId, data.notifier_configuration, target);
    const filled = notifierConfigurationWithCredentials(connectorId, data.notifier_configuration, credentials, givenValues, target);
    const destinationReason = filled.destinationChanged ? NOTIFIER_DESTINATION_CHANGED_REASON : undefined;
    if (filled.missing.length > 0) {
      const missingReason = `Configuration to provide: ${filled.missing.join(', ')}`;
      return { refusal: refused('failed', 'credentials_required', joinConfigImportReasons([destinationReason, missingReason]) as string, sameName.length > 0, data, shown) };
    }
    const { stored, error } = storedConfigurationOf(connectorId, filled.configuration);
    if (stored === undefined) {
      return { refusal: refused('failed', 'invalid', error ?? 'This configuration is invalid', sameName.length > 0, data, shown) };
    }
    return { stored, destinationReason };
  };
  const create = (name: string, stored: string) => addNotifier(liveContext, user, {
    name,
    description: data.description ?? undefined,
    notifier_connector_id: connectorId,
    notifier_configuration: stored,
    authorized_members: toNotifierMembers(members),
  });

  if (mode === ConfigImportMode.Copy) {
    const shown = notifierCredentials(connectorId, data.notifier_configuration);
    const isTaken = async (candidate: string) => {
      if (reservedNames?.has(candidate)) {
        return true;
      }
      return (candidate === data.name ? sameName : await findNotifiersByName(liveContext, user, candidate)).length > 0;
    };
    const name = await freeConfigImportName(data.name, isTaken, { maxLength: NOTIFIER_NAME_MAX_LENGTH });
    if (!name) {
      return refused('failed', 'name_conflict', 'Notifier name already exists', sameName.length > 0, data, shown);
    }
    const prepared = prepare(undefined, shown);
    if (prepared.refusal) {
      return prepared.refusal;
    }
    if (dryRun) {
      reservedNames?.add(name);
    } else {
      await create(name, prepared.stored);
    }
    const copyReason = name === data.name ? undefined : `Added as "${configImportReasonValue(name)}"`;
    return { status: 'created', exists: sameName.length > 0, configuration: data, reason: joinConfigImportReasons([copyReason, membersReason]), credentials: shown };
  }

  const shown = notifierCredentials(connectorId, data.notifier_configuration, sameName.length === 1 ? sameName[0] : undefined);
  if (reservedNames?.has(data.name)) {
    return refused('failed', 'duplicate', 'Another notifier of the bundle has this name', false, data, shown);
  }
  if (dryRun) {
    reservedNames?.add(data.name);
  }
  if (sameName.length > 1) {
    return refused('failed', 'ambiguous', 'Several notifiers have this name', true, data, shown);
  }
  const [existing] = sameName;
  if (existing && mode === ConfigImportMode.Add) {
    return refused('failed', 'exists', 'Notifier already exists', true, data, shown);
  }
  const prepared = prepare(existing, shown);
  if (prepared.refusal) {
    return prepared.refusal;
  }
  if (!existing) {
    if (!dryRun) {
      await create(data.name, prepared.stored);
    }
    return { status: 'created', exists: false, configuration: data, reason: membersReason, credentials: shown };
  }
  const kept = await membersKeptByOverwrite(liveContext, existing.restricted_members ?? []);
  const nextMemberIds = [...new Set([...kept.map(({ id }) => id), ...members.map(({ id }) => id)])];
  const currentMemberIds = new Set((existing.restricted_members ?? []).map(({ id }) => id));
  const membersChanged = nextMemberIds.length !== currentMemberIds.size || nextMemberIds.some((id) => !currentMemberIds.has(id));
  const changes: EditInput[] = [];
  if (data.description !== undefined && data.description !== null && data.description !== (existing.description ?? '')) {
    changes.push({ key: 'description', value: [data.description] });
  }
  if (connectorId !== existing.notifier_connector_id || !sameConfiguration(existing.notifier_configuration, prepared.stored)) {
    changes.push({ key: 'notifier_configuration', value: [prepared.stored] });
  }
  if (membersChanged) {
    changes.push({ key: 'authorized_members', value: nextMemberIds });
  }
  if (changes.length === 0) {
    return refused('skipped', 'unchanged', joinConfigImportReasons([CONFIG_IMPORT_UNCHANGED_REASON, membersReason]) as string, true, data, shown);
  }
  if (!dryRun) {
    // The domain validates the connector and the configuration of every edit: both are always sent
    const input: EditInput[] = [
      { key: 'notifier_connector_id', value: [connectorId] },
      ...(changes.some(({ key }) => key === 'notifier_configuration') ? [] : [{ key: 'notifier_configuration', value: [prepared.stored] }]),
      ...changes,
    ];
    await notifierEdit(liveContext, user, existing.id, input);
  }
  const reason = joinConfigImportReasons([prepared.destinationReason, membersReason]);
  return { status: 'overwritten', exists: true, configuration: data, reason, credentials: shown };
};
