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
