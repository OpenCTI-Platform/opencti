import { z } from 'zod';
import { FilterMode, FilterOperator } from '../../generated/graphql';
import { MEMBER_ACCESS_ALL, MEMBER_ACCESS_RIGHT_ADMIN, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_USE, MEMBER_ACCESS_RIGHT_VIEW } from '../../utils/access';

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

// A member is a group or an organization by standard id, or the whole platform, restricted or not to the users of some groups (by standard id)
const memberSchema = z.strictObject({
  id: z.string().trim().min(1),
  access_right: z.enum([MEMBER_ACCESS_RIGHT_VIEW, MEMBER_ACCESS_RIGHT_USE, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_ADMIN]),
  groups_restriction_ids: z.array(z.string().trim().min(1)).optional(),
});

// The name and the scope (the list the filter belongs to) are the identity of a saved filter at import: its standard id is random
export const savedFilterImportSchema = z.strictObject({
  name: z.string().trim()
    .min(1, 'Name is required')
    .max(SAVED_FILTER_NAME_MAX_LENGTH, `Name must have at most ${SAVED_FILTER_NAME_MAX_LENGTH} characters`),
  scope: z.string().trim().min(1, 'Scope is required'),
  filters: filterGroupSchema,
  authorized_members: z.array(memberSchema).default([]),
});

export type SavedFilterImportConfiguration = z.infer<typeof savedFilterImportSchema>;

export const isAllMembers = (id: string) => id === MEMBER_ACCESS_ALL;
