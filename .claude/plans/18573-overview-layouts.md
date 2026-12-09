# #18573 — Config preset: overview layouts (export, wizard import, partial import)

Branch: `issue/18573-config-preset-overview-layouts` (from `origin/master`, no upstream).
Specs: Notion TAS-1427 "[Domain-specific-platform] Export - Custom overview layout".

## Scope

- New config-preset family **Overview layouts** (`overviewLayouts`), group Customization, directory
  `customization/overview_layout`, one item per entity type, file `<entity_type>.json`.
- Custom views are already a family on master (`customViews-configPreset-registry.ts`): out of scope here.
- Feature flag: the whole config preset is already behind `CONFIG_PRESET` (BYPASS only). No new flag.

## Format

```json
{ "target_type": "Report", "overview_layout_customization": [{ "key": "details", "width": 6 }, ...] }
```

- Item id = entity type (portable). Labels are not exported: the import takes them from the platform defaults.
- Width is 6 or 12 (what the UI writes).

## Decisions

| Topic | Decision |
|---|---|
| Import modes | `OVERWRITE` only (like hidden entity types) |
| Global listing / export of all | Only the types whose stored layout differs from the default |
| Export from the type tab (ids given) | The effective layout, even the default one (reimporting it resets a customized target) |
| Widget unknown on the target | Left out, reported in the reason |
| Default widget absent from the bundle | Appended at its default width, reported (the UI cannot add back a widget absent from a layout) |
| Already the same layout | `skipped` / `unchanged` |
| Item label | The entity type as is, `translatable: false` |
| Partial import scope | `scopeKey: 'target_type'` |

## Backend (`opencti-graphql`)

1. `modules/entitySetting/entitySetting-import-schema.ts`: `overviewLayoutImportSchema` (strict, unique keys).
2. `modules/entitySetting/entitySetting-import.ts`: `exportOverviewLayout`, `isOverviewLayoutCustomized`,
   `importOverviewLayout(context, user, configuration, { mode, dryRun })` → `ConfigImportResult`,
   codes `invalid | not_overwrite | unknown_type | unchanged`. Writes with `entitySettingEditField`.
3. `modules/configPreset/registry/overviewLayouts-configPreset-registry.ts`: family + importer
   (id/target_type consistency check, preview field).
4. `configPreset-registry.ts`: register before `customViewsFamily`.
5. Tests: unit importer (mock module like hidden entity types), unit module import, registry test family list,
   integration partial import.

## Frontend (`opencti-front`)

1. `EntitySettingCustomOverview.tsx`: Export button (`configPresetExport` with `[{ type: 'overviewLayouts', items: [subType.id] }]`,
   download `/storage/get/<id>`), Import button opening the partial import dialog scoped to `subType.id`.
   Gated by `useConfigPresetExportAccess` / `useConfigPresetPartialImportAccess`.
2. `ConfigPresetPartialImportDialog.tsx`: `onChooseFile` optional; without it, no "Method" step.
3. After import: refetch the entity setting (fragment) so the tab and `useAuth().entitySettings` update.
4. i18n keys in `lang/front/*.json`, tests.

## Verify

- `yarn lint`, `yarn check-ts` both packages, vitest unit tests of configPreset, front tests,
  `node fds-migration/scripts/check-mui-regression.mjs` for the new UI.
