import type { Resolvers, ResolversTypes } from '../../generated/graphql';
import { configPresetExport, findConfigPresetExportableItems, findConfigPresetExportableTypes } from './export/configPreset-export-domain';
import {
  configPresetImportUpload,
  findConfigPresetImportItems,
  findConfigPresetImportPreviewResult,
  findConfigPresetImportRun,
  configPresetImportPreviewStart,
} from './import/configPreset-import-domain';
import { configPresetImport, findConfigPresetImportDryRunResult, startConfigPresetImport, startConfigPresetImportDryRun } from './import/configPreset-import-engine';
import {
  backToConfigPresetImportSelection,
  clearConfigPresetImportSession,
  findConfigPresetImportSession,
  readConfigPresetImportResults,
  saveConfigPresetImportSession,
} from './import/configPreset-import-session-domain';
import { findConfigPresetImportRunning } from './import/configPreset-import-running';
import { configPresetPartialImport, configPresetPartialImportPreview } from './import/configPreset-partial-import';
import { getConfigPresetFamilyDisplay } from './configPreset-registry';

const configPresetResolvers: Resolvers = {
  // A result carries the bare family id: the type and the group come from the registry
  ConfigPresetImportResult: {
    label: ({ label, key }) => label ?? key,
    translatable: ({ translatable }) => translatable ?? false,
    type_label: ({ type }) => getConfigPresetFamilyDisplay(type).type_label,
    type_index: ({ type }) => getConfigPresetFamilyDisplay(type).type_index,
    group: ({ type }) => getConfigPresetFamilyDisplay(type).group,
  },
  // The counts of a type: its label, its place and its group come from the registry
  ConfigPresetImportTypeCounts: {
    type_label: ({ type }) => getConfigPresetFamilyDisplay(type).type_label,
    type_index: ({ type }) => getConfigPresetFamilyDisplay(type).type_index,
    group: ({ type }) => getConfigPresetFamilyDisplay(type).group,
  },
  // The results of every item are read when the query asks for them, not with every read of the session
  ConfigPresetImportSession: {
    results: (session, _, context) => readConfigPresetImportResults(context.user!, session),
  },
  Query: {
    configPresetExportableTypes: (_, __, context) => findConfigPresetExportableTypes(context, context.user!),
    configPresetExportableItems: (_, args, context) => findConfigPresetExportableItems(context, context.user!, args),
    configPresetImportItems: (_, args, context) => findConfigPresetImportItems(context, context.user!, args),
    configPresetImportRun: (_, { file_id, kind }, context) => findConfigPresetImportRun(context, context.user!, file_id, kind),
    configPresetImportPreviewResult: (_, { file_id, run_id }, context) => findConfigPresetImportPreviewResult(context, context.user!, file_id, run_id),
    configPresetImportDryRunResult: (_, { file_id, run_id }, context) => findConfigPresetImportDryRunResult(context, context.user!, file_id, run_id),
    configPresetImportSession: (_, __, context) => findConfigPresetImportSession(context, context.user!),
    configPresetImportRunning: (_, __, context) => findConfigPresetImportRunning(context, context.user!),
  },
  Mutation: {
    configPresetExport: async (_, { selections, bundle_name }, context) => {
      const file = await configPresetExport(context, context.user!, selections, bundle_name);
      return file as unknown as ResolversTypes['File'];
    },
    configPresetImport: (_, { file_id, selections, dry_run, credentials, service_accounts }, context) => {
      return configPresetImport(context, context.user!, file_id, selections, dry_run ?? false, credentials ?? [], service_accounts ?? []);
    },
    configPresetImportSessionSave: (_, { file_id, selections, revision }, context) => {
      return saveConfigPresetImportSession(context, context.user!, file_id, selections, revision);
    },
    configPresetImportSessionBackToSelection: (_, __, context) => backToConfigPresetImportSelection(context, context.user!),
    configPresetImportSessionClear: (_, { delete_file }, context) => clearConfigPresetImportSession(context, context.user!, delete_file ?? false),
    configPresetPartialImportPreview: (_, { file, type, scope }, context) => configPresetPartialImportPreview(context, context.user!, file, type, scope),
    configPresetPartialImport: (_, { file, type, items, item_modes, credentials, service_accounts, scope }, context) => {
      return configPresetPartialImport(context, context.user!, file, type, items, item_modes ?? [], credentials ?? [], service_accounts ?? [], scope);
    },
    configPresetImportPreviewStart: (_, { file_id, restart }, context) => {
      return configPresetImportPreviewStart(context, context.user!, file_id, restart ?? false);
    },
    configPresetImportStart: (_, { file_id, selections, credentials, service_accounts }, context) => {
      return startConfigPresetImport(context, context.user!, file_id, selections, credentials ?? [], service_accounts ?? []);
    },
    configPresetImportDryRunStart: (_, { file_id, selections, credentials, service_accounts }, context) => {
      return startConfigPresetImportDryRun(context, context.user!, file_id, selections, credentials ?? [], service_accounts ?? []);
    },
    configPresetImportUpload: async (_, { file }, context) => {
      const upload = await configPresetImportUpload(context, context.user!, file);
      return upload as unknown as ResolversTypes['File'];
    },
  },
};

export default configPresetResolvers;
