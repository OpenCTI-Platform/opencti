import { storeLoadById } from '../../database/middleware-loader';
import { addLabel, labelEditField } from '../../domain/label';
import { generateStandardId, normalizeName } from '../../schema/identifier';
import { ENTITY_TYPE_LABEL } from '../../schema/stixMetaObject';
import type { AuthContext, AuthUser } from '../../types/user';
import { ConfigImportMode, type ConfigImportOptions, type ConfigImportResult } from '../configImport/configImport-types';
import { configImportValidationReason } from '../configImport/configImport-utils';
import { type LabelImportConfiguration, labelImportSchema } from './label-import-schema';
import type { BasicStoreEntityLabel } from './label-types';

export type LabelImportCode = 'invalid' | 'exists' | 'copy_unsupported' | 'unchanged';

export type LabelImportResult = ConfigImportResult<LabelImportConfiguration, LabelImportCode>;

// The standard id of a label is derived from its value (case and surrounding spaces do not count): the same on every platform
export const getLabelStandardId = (value: string) => generateStandardId(ENTITY_TYPE_LABEL, { value: normalizeName(value) });

const refused = (status: 'failed' | 'skipped', code: LabelImportCode, reason: string, exists: boolean, configuration?: LabelImportConfiguration): LabelImportResult => {
  return { status, code, reason, exists, configuration };
};

// The one place where a label is imported: validates, finds the label by its value and writes it. A refusal is a result, not an error.
// A dry run decides the same result and writes nothing.
// add: the label must not exist yet. overwrite: a label with the same value is given the color of the configuration, else it is created;
// a color that is null or absent leaves the label untouched. A label is its value: it has no copy.
export const importLabel = async (
  context: AuthContext,
  user: AuthUser,
  configuration: unknown,
  { mode, dryRun = false, deferRefresh = false }: ConfigImportOptions,
  // The labels that exist, by standard id, when the caller read them all at once: a label that is not in it does not exist, with no lookup
  existingLabels?: Map<string, BasicStoreEntityLabel>,
): Promise<LabelImportResult> => {
  const parsed = labelImportSchema.safeParse(configuration);
  if (!parsed.success) {
    return refused('failed', 'invalid', configImportValidationReason(parsed.error), false);
  }
  const { value, color } = parsed.data;
  const standardId = getLabelStandardId(value);
  const existing = existingLabels
    ? existingLabels.get(standardId)
    : await storeLoadById<BasicStoreEntityLabel>(context, user, standardId, ENTITY_TYPE_LABEL);
  if (mode === ConfigImportMode.Copy) {
    return refused('failed', 'copy_unsupported', 'A label has no copy', !!existing, parsed.data);
  }
  // What an import does with a label that exists: add refuses it, overwrite gives it the color of the configuration
  const importExisting = async (label: BasicStoreEntityLabel): Promise<LabelImportResult> => {
    if (mode === ConfigImportMode.Add) {
      return refused('failed', 'exists', 'Label already exists', true, parsed.data);
    }
    if (!color || color.toLowerCase() === label.color?.toLowerCase()) {
      return refused('skipped', 'unchanged', 'Already up to date', true, parsed.data);
    }
    if (!dryRun) {
      await labelEditField(context, user, label.id, [{ key: 'color', value: [color] }]);
      // The next items of the import that are this label see its new color, as they would after a lookup
      existingLabels?.set(standardId, { ...label, color });
    }
    return { status: 'overwritten', exists: true, configuration: parsed.data };
  };
  if (existing) {
    return importExisting(existing);
  }
  if (!dryRun) {
    // addLabel gives a label without color the one it makes of its value. When the caller read the labels ahead (existingLabels), a label
    // that is not in the map does not exist: addLabel does not look it up again
    const added = await addLabel(context, user, { value, color }, { knownNotExisting: !!existingLabels, refresh: !deferRefresh });
    // The next items of the import see this label as an existing one, as they would after a lookup
    existingLabels?.set(standardId, added);
    // addLabel returns the label as it is when another one was created since the lookup above: it is an existing label.
    // Known limitation, left as it is: a label created by someone else between the lookup and its write is upserted by the
    // generic create path (with the color given, else the generated one) and reported as created. Fixing it needs a create-only creation in the middleware.
    // The window is the one of the read-ahead (a slice of the import) when existingLabels is given, a lookup when it is not.
    if (color && added.color?.toLowerCase() !== color.toLowerCase()) {
      return importExisting(added);
    }
  }
  return { status: 'created', exists: false, configuration: parsed.data };
};
