import { FunctionalError } from '../../config/errors';
import type { AuthContext } from '../../types/user';
import { exportConfigImportMembers } from '../configImport/configImport-members';
import { parseNotifierConfiguration, sanitizeExportedNotifierConfiguration } from './notifier-credentials';
import type { NotifierImportConfiguration } from './notifier-import-schema';
import type { BasicStoreEntityNotifier } from './notifier-types';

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
    authorized_members: await exportConfigImportMembers(context, notifier.restricted_members),
  };
};
