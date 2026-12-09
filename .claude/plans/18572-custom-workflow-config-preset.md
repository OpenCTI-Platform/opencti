# #18572 — Custom workflows in the configuration preset

Branch `issue/18572-custom-workflow-config-preset`, from master (includes esrevi's background wizard run, c6a8f84cf9).
Issue: https://github.com/OpenCTI-Platform/opencti/issues/18572. Reference PR for the entity-type tab buttons: #20635 (overview layouts, not merged).

## Decisions (user, 2026-12-07)

- Import mode **OVERWRITE only**: one definition per (entity type, scope), a copy makes no sense.
- The **published version** is exported; the import **publishes directly**.
- Validation errors are **not fixable in the import drawer**: the item is not imported, `failed` with its errors in the recap.
- Every internal id goes through its **standard id**; a reference missing on the target fails the item.

## Data model recap

- `WorkflowDefinition` (`modules/workflow/storage/workflow-definition-entity.ts`): `name`, `description`, `published_version`, `draft_version`, `all_versions`; each version holds `content` (JSON string, `workflowDefinitionSchema` in `workflow-validation.ts`).
- Linked from the entity setting of the type: `workflow_id` (scope GLOBAL) or `request_access_workflow.workflow_definition_id` (scope REQUEST_ACCESS, Case-Rfi only). See `resolveScopedDefinitionId`, `assertScopeAllowed`, `resolveDefinitionEntityName` in `domain/workflow-domain.ts`.
- Write path: `setWorkflowDefinition` (draft, validates, EE check) then `publishWorkflowDefinition` (re-validates, request-access outcome checks, status mapping). `restorePublishedWorkflowDefinition` drops a draft.

### Internal ids inside `content`

| Where | What | Export as |
|---|---|---|
| `initialState`, `states[].statusId`, `transitions[].from/to` | StatusTemplate internal id | template standard id (`getStatusTemplateStandardId(name)`) + `dependsOn` statusTemplates |
| `updateAuthorizedMembers.params.authorized_members[].id`, `groups_restriction_ids` | user / group / organization ids (dynamic members like creator stay as is, see `resolveDynamicAuthorizedMembers`) | standard id |
| `asyncBulkAction.params.actions[].context.values` (SHARE/UNSHARE…) | organization ids (or other ids per action) | standard id |
| `transitions[].conditions.filters` values | ids of filtered entities | standard id |
| `shareRequestedEntities.params.organizations` | organization ids | standard id |

Model to follow: `modules/playbook/playbook-references.ts` (`exportPlaybookUserReferences`, `importPlaybookUserReferences`, `missingPlaybookReferences` with its generic `collectIds`).

## Backend

1. `modules/workflow/workflow-export.ts` — `exportConfigPresetWorkflow(context, user, entityType, scope)`:
   reads the published version, converts the ids above, returns
   `{ target_type, scope, name, description, definition }` (`definition` = JSON object, not a string).
2. `modules/workflow/workflow-import-schema.ts` — zod schema of that configuration (reuse `workflowDefinitionSchema`).
3. `modules/workflow/workflow-import.ts` — `importConfigPresetWorkflow(context, user, configuration, { mode, dryRun, createdStatusTemplates })`, same result shape as the other `importX` (status / code / reason / exists):
   - schema invalid → failed `invalid`;
   - entity type unknown, scope not allowed (`assertScopeAllowed`), setting not workflow-capable (`validateSetting`) → failed;
   - resolve standard ids → internal ids; a status template created earlier in the same import (dry run: `configPresetCreated(plan, STATUS_TEMPLATES_FAMILY_ID)`) counts as found; anything else missing → failed `missing_references`, listed in the reason;
   - EE-only actions/conditions on a CE platform → failed (per item; the family does NOT set `requiresEnterpriseEdition`);
   - published content equal to the resolved one → skipped `unchanged`;
   - `validateWorkflowDefinitionData` errors (includes STATE_IN_USE / STATUS_IN_USE) → failed, errors in the reason;
   - not dry run: `setWorkflowDefinition` then `publishWorkflowDefinition` under the existing locks; if the publish is refused, `restorePublishedWorkflowDefinition` so no draft is left, then failed with the refusal errors.
   - exists = the type already has a definition for that scope.
4. `modules/configPreset/registry/workflows-configPreset-registry.ts` — family `workflows`:
   - group `customizationGroup`, directory `customization/workflows`, label `Workflows`, description `Workflows of the entity types, published on import`;
   - no `importModes` (OVERWRITE default); `scopeKey: 'target_type'`;
   - item id `<entity_type>` (GLOBAL) and `<entity_type>.request_access` (REQUEST_ACCESS), label = entity type (+ "request access");
   - `listItems` / `resolveItems`: types with a published definition (`listTypesWithPublishedWorkflow` + Case-Rfi request access); in-memory paging via `pageConfigPresetItems` / `matchesListArgs`;
   - `dependsOn`: the status templates of the definition (and the groups referenced by authorized members, `GROUPS_FAMILY_ID`);
   - importer `compute` (dry run) / `apply`, like `customViews-configPreset-registry.ts`.
5. Register in `configPreset-registry.ts` after `customViewsFamily` (status templates and groups come earlier, so they are written first).
6. Back i18n: family label + description in `opencti-front/lang/back/*.json` (9 languages).

## Frontend

- Workflow tab of an entity type (`settings/sub_types/SubTypeWorkflow.tsx` / `workflow/Workflow.tsx`): **Export** and **Import** buttons, gated like #20635: BYPASS + `CONFIG_PRESET` (`useConfigPresetPartialImportAccess`) + `isFeatureEnable('CONFIG_PRESET_V2')` checked in the front only. Minimal JSX change in the existing toolbar.
  - Export: a bundle with the item of the type (and its scope), same mutation as the overview layout export in #20635 (`EntitySettingCustomOverview.tsx` there).
  - Import: `ConfigPresetPartialImportDialog` with `type="workflows"`, `scope={entityType}`, refetch the workflow query on `onBundleImported`.
- `ConfigPresetPartialImportDialog`: on master `onChooseFile` is required; the workflow tab has no legacy file import. #20635 makes it optional — either wait for its merge and rebase, or carry the same change (expect a trivial conflict).
- Front i18n keys in the 9 languages.
- Check `node fds-migration/scripts/check-mui-regression.mjs --explain` before adding UI.

## Tests

- Unit: reference conversion round trip (export → import maps back), schema.
- Integration: `workflow-import-test.ts` (each failure code, unchanged, publish, publish refused → no draft left), `configPreset-import-workflows-test.ts` (wizard with status templates created in the same bundle), `configPreset-partial-import-workflows-test.ts` (scoped to a type), registry test count.
- Front: buttons shown/hidden by flag and BYPASS.

## Open points (to confirm with product)

- Legacy statuses (types still on the old Status set, no WorkflowDefinition) are out of scope.
- Request access: only the definition is exported, not the rest of `request_access_workflow` (approval admin, approved/declined statuses) — confirm.
