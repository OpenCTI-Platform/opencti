# JSON mapper compatibility

Use `simple` attributes to read values from JSONPath expressions and `base`
attributes to reference other representations. Default values and independent
paths remain supported. JSON feed query parameters and pagination state are
separate from mapper variables.

## Default behavior

Formula processing is disabled by default. Mappers with `complex` attributes,
a non-null `complex_path`, or non-empty mapper-level `variables` cannot be
saved, imported, previewed, or executed while the setting is off.
A feed using such a mapper stops before requesting records. Existing mapper
configurations remain available for inspection and export. Editing a legacy
mapper is blocked even if the submitted fields are simple: the editor cannot
preserve the original formulas. With the setting on, a stored mapper can be edited
even if one of its formulas is invalid, but the submitted fields are still checked.

A configuration preset reports an unsupported JSON feed as invalid without
aborting the preview of other feeds. This applies both to the embedded mapper
and to a stored mapper the feed would reuse by name. An exact supported match
takes precedence over other mappers with the same name.

## Enable formulas for existing deployments

If existing feeds depend on formulas, set `JSON_MAPPER__ENABLE_FORMULAS=true`
on every OpenCTI backend instance that handles API requests or ingestion,
then restart those instances. The equivalent configuration is:

```json
{ "json_mapper": { "enable_formulas": true } }
```

This setting applies to all JSON mappers, including mapper-level variables.
Only enable it for trusted configurations. Formula validation and execution
limits still apply. The setting does not add a formula editor to the UI.
Keep a backup before editing a mapper with formulas.

To disable formulas again, set the value to `false` and restart. No data
migration is required. Convert dependent feeds first to avoid interrupting them.

## Convert an existing mapper

1. Export it and keep the original as a backup.
2. In a copy, replace calculated attributes with simple paths or references.
   If a value needs a transformation, produce it in the source data first.
   Remove obsolete `complex_path` fields and set mapper `variables` to `[]`.
3. Import the copy under a new name, preview it against representative input,
   and verify identifiers, required fields and relationships.
4. Point dependent feeds at the converted mapper. For exported feed bundles,
   update the embedded `json_mapper` and its name as well.

For example, if the source already supplies a calculated score, map it
directly instead of calculating it in the mapper:

```json
{ "key": "x_opencti_score", "mode": "simple", "attr_path": { "path": "$.score" } }
```
