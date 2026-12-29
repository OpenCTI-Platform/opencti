import { FunctionalError } from '../../config/errors';
import type { AuthContext } from '../../types/user';
import { MEMBER_ACCESS_CREATOR, MEMBER_ACCESS_RIGHT_VIEW } from '../../utils/access';
import { type ConfigImportMember, exportConfigImportMembers } from '../configImport/configImport-members';
import { parseNotifierConfiguration, sanitizeExportedNotifierConfiguration } from './notifier-credentials';
import type { NotifierImportConfiguration } from './notifier-import-schema';
import type { BasicStoreEntityNotifier } from './notifier-types';

// A notifier shared with users only keeps a restriction: the importing user, never an empty list, which would open it to everyone
const exportNotifierMembers = async (context: AuthContext, notifier: BasicStoreEntityNotifier) => {
  const members = await exportConfigImportMembers(context, notifier.restricted_members);
  if (members.length === 0 && (notifier.restricted_members ?? []).length > 0) {
    return [{ id: MEMBER_ACCESS_CREATOR, access_right: MEMBER_ACCESS_RIGHT_VIEW as ConfigImportMember['access_right'] }];
  }
  return members;
};

// A notifier in the import format, without its secrets: the url of a webhook and the values of its sensitive headers and parameters are asked at import
export const exportNotifier = async (context: AuthContext, notifier: BasicStoreEntityNotifier): Promise<Required<NotifierImportConfiguration>> => {
  const configuration = parseNotifierConfiguration(notifier.notifier_configuration);
  if (!configuration) {
    throw FunctionalError('Notifier has an invalid configuration', { id: notifier.id });
  }
  return {
    name: notifier.name,
    description: notifier.description ?? '',
    notifier_connector_id: notifier.notifier_connector_id,
    notifier_configuration: sanitizeExportedNotifierConfiguration(notifier.notifier_connector_id, configuration),
    authorized_members: await exportNotifierMembers(context, notifier),
  };
};
