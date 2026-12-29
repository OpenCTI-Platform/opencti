import { z } from 'zod';
import { FilterMode, FilterOperator } from '../../generated/graphql';
import { configImportMemberSchema } from '../configImport/configImport-members';

// The name is indexed as a keyword up to 512 characters: a longer one could not be found again and would be added at every import
export const SAVED_FILTER_NAME_MAX_LENGTH = 512;

const filterSchema = z.object({
  key: z.union([z.string(), z.array(z.string())]),
  values: z.array(z.any()),
  operator: z.nativeEnum(FilterOperator).nullable().optional(),
  mode: z.nativeEnum(FilterMode).nullable().optional(),
});

type FilterGroupInput = { mode: FilterMode; filters: z.infer<typeof filterSchema>[]; filterGroups: FilterGroupInput[] };

const filterGroupSchema: z.ZodType<FilterGroupInput> = z.lazy(() => z.object({
  mode: z.nativeEnum(FilterMode),
  filters: z.array(filterSchema),
  filterGroups: z.array(filterGroupSchema),
}));

// The name and the scope (the list the filter belongs to) are the identity of a saved filter at import: its standard id is random
export const savedFilterImportSchema = z.strictObject({
  name: z.string().trim()
    .min(1, 'Name is required')
    .max(SAVED_FILTER_NAME_MAX_LENGTH, `Name must have at most ${SAVED_FILTER_NAME_MAX_LENGTH} characters`),
  scope: z.string().trim().min(1, 'Scope is required'),
  filters: filterGroupSchema,
  authorized_members: z.array(configImportMemberSchema).default([]),
});

export type SavedFilterImportConfiguration = z.infer<typeof savedFilterImportSchema>;

export { isAllMembers } from '../configImport/configImport-members';
