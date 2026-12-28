import { z } from 'zod';

const MAX_ENTITY_TYPE_LENGTH = 255;
const MAX_HIDDEN_ENTITY_TYPES = 1000;

// The hidden entity types of a configuration: the entity types hidden for the whole platform, as the export writes them.
// Unknown keys are rejected; which types can be hidden on this platform is decided by the import, not by the shape.
export const hiddenEntityTypesImportSchema = z.strictObject({
  hidden_entity_types: z.array(z.string().min(1).max(MAX_ENTITY_TYPE_LENGTH)).max(MAX_HIDDEN_ENTITY_TYPES),
});

export type HiddenEntityTypesImportConfiguration = z.infer<typeof hiddenEntityTypesImportSchema>;

const MAX_WIDGET_KEY_LENGTH = 255;
const MAX_OVERVIEW_WIDGETS = 100;

// Labels are not part of it: the import takes them from the widgets of the entity type on this platform
export const overviewLayoutImportSchema = z.strictObject({
  target_type: z.string().trim().min(1).max(MAX_ENTITY_TYPE_LENGTH),
  overview_layout_customization: z.array(z.strictObject({
    key: z.string().min(1).max(MAX_WIDGET_KEY_LENGTH),
    width: z.union([z.literal(6), z.literal(12)]),
  })).min(1).max(MAX_OVERVIEW_WIDGETS)
    .refine((widgets) => new Set(widgets.map(({ key }) => key)).size === widgets.length, { message: 'Duplicate widget keys' }),
});

export type OverviewLayoutImportConfiguration = z.infer<typeof overviewLayoutImportSchema>;

const MAX_ATTRIBUTES = 500;
const MAX_ATTRIBUTE_NAME_LENGTH = 255;
const MAX_DEFAULT_VALUES = 1000;
const MAX_DEFAULT_VALUE_LENGTH = 10000;
const MAX_SCALE_TICKS = 100;
const MAX_REFERENCES = 5000;

const scaleTickSchema = z.object({
  value: z.number(),
  color: z.string().regex(/#[a-zA-Z0-9]{6}/).max(MAX_ATTRIBUTE_NAME_LENGTH),
  label: z.string().min(1).max(MAX_ATTRIBUTE_NAME_LENGTH),
});

const authorizedMemberSchema = z.object({
  id: z.string().min(1).max(MAX_DEFAULT_VALUE_LENGTH),
  access_right: z.string().min(1).max(MAX_ATTRIBUTE_NAME_LENGTH),
  groups_restriction_ids: z.array(z.string().min(1).max(MAX_DEFAULT_VALUE_LENGTH)).max(MAX_DEFAULT_VALUES).optional(),
});

const isAuthorizedMember = (value: string) => {
  try {
    return authorizedMemberSchema.safeParse(JSON.parse(value)).success;
  } catch {
    return false;
  }
};

// The default values that are references hold standard ids, `references` gives their names for the report of the ones the import cannot find
export const attributesConfigurationImportSchema = z.strictObject({
  target_type: z.string().trim().min(1).max(MAX_ENTITY_TYPE_LENGTH),
  attributes_configuration: z.array(z.strictObject({
    name: z.string().min(1).max(MAX_ATTRIBUTE_NAME_LENGTH),
    mandatory: z.boolean(),
    default_values: z.array(z.string().max(MAX_DEFAULT_VALUE_LENGTH)).max(MAX_DEFAULT_VALUES).optional(),
    scale: z.object({
      local_config: z.object({
        better_side: z.string().max(MAX_ATTRIBUTE_NAME_LENGTH).optional(),
        min: scaleTickSchema,
        max: scaleTickSchema,
        ticks: z.array(scaleTickSchema).max(MAX_SCALE_TICKS).optional(),
      }),
    }).optional(),
  }).refine(({ name, default_values }) => name !== 'restricted_members' || (default_values ?? []).every(isAuthorizedMember), {
    message: 'Invalid default authorized members',
    path: ['default_values'],
  })).max(MAX_ATTRIBUTES)
    .refine((attributes) => new Set(attributes.map(({ name }) => name)).size === attributes.length, { message: 'Duplicate attribute names' }),
  references: z.record(z.string().max(MAX_DEFAULT_VALUE_LENGTH), z.string().max(MAX_DEFAULT_VALUE_LENGTH))
    .refine((references) => Object.keys(references).length <= MAX_REFERENCES, { message: 'Too many references' })
    .optional(),
});

export type AttributesConfigurationImportConfiguration = z.infer<typeof attributesConfigurationImportSchema>;
