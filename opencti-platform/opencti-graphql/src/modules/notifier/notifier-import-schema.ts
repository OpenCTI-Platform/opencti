import { z } from 'zod';
import { configImportMemberSchema } from '../configImport/configImport-members';
import { BUILTIN_NOTIFIERS_CONNECTORS } from './notifier-statics';

export const NOTIFIER_NAME_MAX_LENGTH = 512;

// The configuration is an object here, the JSON the platform stores as a string: its rules are the ones of the schema of its connector,
// checked by the domain. A webhook has no url in a bundle, and its sensitive header and parameter values are blank: they are asked at import
export const notifierImportSchema = z.strictObject({
  name: z.string().trim()
    .min(2, 'Name must have at least 2 characters')
    .max(NOTIFIER_NAME_MAX_LENGTH, `Name must have at most ${NOTIFIER_NAME_MAX_LENGTH} characters`),
  description: z.string().trim().nullable().optional(),
  notifier_connector_id: z.string().refine((id) => !!BUILTIN_NOTIFIERS_CONNECTORS[id], 'Unknown notifier connector'),
  notifier_configuration: z.record(z.string(), z.unknown()),
  authorized_members: z.array(configImportMemberSchema).default([]),
});

export type NotifierImportConfiguration = z.infer<typeof notifierImportSchema>;
