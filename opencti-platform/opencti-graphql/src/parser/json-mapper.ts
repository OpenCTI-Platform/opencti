/*
Copyright (c) 2021-2025 Filigran SAS

This file is part of the OpenCTI Enterprise Edition ("EE") and is
licensed under the OpenCTI Enterprise Edition License (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://github.com/OpenCTI-Platform/opencti/blob/master/LICENSE

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*/

import { v4 as uuidv4 } from 'uuid';
import type { StixObject } from '../types/stix-2-1-common';
import { logApp } from '../config/conf';
import { UnsupportedError } from '../config/errors';
import { isNotEmptyField } from '../database/utils';
import { handleInnerType } from '../domain/stixDomainObject';
import '../modules';
import { getEntitySettingFromCache } from '../modules/entitySetting/entitySetting-utils';
import { getHashesNames } from '../modules/internal/csvMapper/csvMapper-utils';
import {
  type AttributeBasedOnIdentifierComplex,
  type BasedRepresentationAttribute,
  type ComplexAttributePath,
  type BasicStoreEntityJsonMapper,
  type JsonMapperParsed,
  type JsonMapperRepresentation,
  JsonMapperRepresentationType,
  type RepresentationAttribute,
  type SimpleAttributePath,
} from '../modules/internal/jsonMapper/jsonMapper-types';
import { createStixPatternSync } from '../python/pythonBridge';
import { type AttributeDefinition, entityType, id as idType, type ObjectAttribute, relationshipType } from '../schema/attribute-definition';
import { INPUT_MARKINGS } from '../schema/general';
import { generateStandardId } from '../schema/identifier';
import { schemaAttributesDefinition } from '../schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../schema/schema-relationsRef';
import { fromRef, toRef } from '../schema/stixRefRelationship';
import { isStixRelationshipExceptRef } from '../schema/stixRelationship';
import type { BasicStoreObject, StoreCommon } from '../types/store';
import type { AuthContext, AuthUser } from '../types/user';
import { SYSTEM_USER } from '../utils/access';
import { assertSupportedJsonMapper } from '../modules/internal/jsonMapper/jsonMapper-validation';
import { safeRender } from '../utils/safeEjs.client';
import { registerSafeEjsHostCall } from '../utils/safeEjs.pool';
import { checkJsonMapperFormula } from './json-mapper-formula';
import { queryJsonPath } from '../utils/jsonPath.client';
import { computeDefaultValue, formatValue, handleDefaultMarkings, handleRefEntities, type InputType } from './csv-mapper';
import { getCustomFieldAttributeDefinitions, moveCustomFieldValuesToInput } from '../modules/customField/custom-field-attributes';
import { convertStoreToStix_2_1 } from '../database/stix-2-1-converter';
import { pushAll } from '../utils/arrayUtil';

registerSafeEjsHostCall('patternFromValue', (k, value) => {
  try {
    return createStixPatternSync(k, value);
  } catch {
    return 'invalid';
  }
});

const format = (value: string | string[], def: AttributeDefinition, attribute: SimpleAttributePath | ComplexAttributePath | undefined) => {
  if (Array.isArray(value)) {
    if (def.multiple) {
      return value.map((val) => formatValue(val, def.type, attribute));
    }
    if (value.length > 1) {
      throw UnsupportedError('Only one value expected as attribute definition is not multiple', { value });
    }
    return formatValue(value[0], def.type, attribute);
  }
  return formatValue(value, def.type, attribute);
};

// The base document of one mapping execution. An independent path does not depend on the record:
// it is evaluated once per execution instead of once per record, and its result is reused.
interface MappingBase {
  json: JSON;
  independentResults: Map<string, Promise<unknown>>;
}

const queryRecordOrBase = (base: MappingBase, record: JSON, path: string, independent: boolean | undefined, wrap: boolean) => {
  if (independent !== true) {
    return queryJsonPath({ path, json: record, wrap, flatten: true });
  }
  const key = JSON.stringify([path, wrap]);
  let result = base.independentResults.get(key);
  if (!result) {
    result = queryJsonPath({ path, json: base.json, wrap, flatten: true });
    base.independentResults.set(key, result);
  }
  return result;
};

const extractComplexPathFromJson = async (
  base: MappingBase,
  metaData: Record<string, any>,
  record: JSON,
  attribute: ComplexAttributePath,
  attrDef?: AttributeDefinition,
) => {
  const { variables, formula } = attribute;
  checkJsonMapperFormula(formula);
  const data: any = { ...metaData };
  for (let i = 0; i < (variables ?? []).length; i += 1) {
    const variable = (variables ?? [])[i];
    data[variable.variable] = await queryRecordOrBase(base, record, variable.path, variable.independent, attrDef?.multiple ?? false);
  }
  // Rendered in the worker pool like other templates, see withJsonMapperHelpers
  const val = await safeRender(`<?- ${formula} ?>`, data, {
    delimiter: '?',
    async: true,
    maxExecutedStatementCount: 10000,
    maxExecutionDuration: 5000,
    timeout: 5000,
    useJsonMapperHelpers: true,
  });
  return attrDef ? format(val, attrDef, attribute) : val;
};

const extractSimpleMultiPathFromJson = async (
  base: MappingBase,
  record: JSON,
  attribute: SimpleAttributePath,
  attrDef: AttributeDefinition,
) => {
  const val = await queryRecordOrBase(base, record, attribute.path, attribute.independent, attrDef.multiple ?? false) as string | string[];
  if (Array.isArray(val)) {
    const formattedValues = val.map((value) => {
      const formatedData = format(value, attrDef, attribute);
      return formatedData ? String(formatedData).trim() : '';
    });
    if (attrDef.multiple) {
      return formattedValues;
    }
    return formattedValues.join(',');
  }
  const formattedValue = format(val, attrDef, attribute);
  if (attrDef.multiple) {
    return [formattedValue];
  }
  return formattedValue;
};

const extractSimpleIdentifierFromJson = async (
  base: MappingBase,
  record: JSON,
  attribute: SimpleAttributePath,
  attrDef: AttributeDefinition,
) => {
  const value = await extractSimpleMultiPathFromJson(base, record, attribute, attrDef);
  return Array.isArray(value) ? value.join('-') : value;
};

const extractIdentifierFromJson = async (base: MappingBase, record: JSON, identifier: string, attrDef: AttributeDefinition) => {
  const identifiers = identifier.split(',');
  const values = [];
  for (let i = 0; i < identifiers.length; i += 1) {
    values.push(await extractSimpleIdentifierFromJson(base, record, { path: identifiers[i] }, attrDef));
  }
  return values.join('-');
};

const orderedIdentifiersCombinations = <T>(arrays: T[][]): T[][] => {
  if (!arrays.length) {
    return [[]];
  }
  const firstArray = arrays[0];
  const restOfArrays = arrays.slice(1);
  const restCombinations = orderedIdentifiersCombinations(restOfArrays);
  const result: T[][] = [];
  for (let i = 0; i < firstArray.length; i += 1) {
    const item = firstArray[i];
    for (let i1 = 0; i1 < restCombinations.length; i1 += 1) {
      const combination = restCombinations[i1];
      result.push([item, ...combination]);
    }
  }
  return result;
};

const extractTargetIdentifierFromJson = async (base: MappingBase, record: JSON, identifier: string, attrDef: AttributeDefinition): Promise<string[]> => {
  const identifiers = identifier.split(',');
  const arrayOfMappedIdentifiers = [];
  for (let i = 0; i < identifiers.length; i += 1) {
    const id = identifiers[i];
    const value = await extractSimpleMultiPathFromJson(base, record, { path: id }, attrDef);
    arrayOfMappedIdentifiers.push(Array.isArray(value) ? value : [value]);
  }
  return orderedIdentifiersCombinations(arrayOfMappedIdentifiers).map((comb) => comb.join('-'));
};

const handleDirectAttribute = async (
  base: MappingBase,
  metaData: Record<string, any>,
  attribute: RepresentationAttribute,
  input: Record<string, InputType>,
  record: JSON,
  definition: AttributeDefinition,
  hashesNames: string[],
) => {
  const isAttributeHash = hashesNames.includes(attribute.key);
  if (attribute.default_values !== null && attribute.default_values !== undefined && !isAttributeHash) {
    const computedDefault = computeDefaultValue(attribute.default_values, attribute, definition);
    if (computedDefault !== null && computedDefault !== undefined) {
      input[attribute.key] = computedDefault;
    }
  }
  if (attribute.mode === 'simple' && attribute.attr_path) {
    const computedValue: InputType | null | undefined = await extractSimpleMultiPathFromJson(base, record, attribute.attr_path, definition);
    if (isNotEmptyField(computedValue)) {
      if (isAttributeHash) {
        const values = (input.hashes ?? {}) as Record<string, any>;
        input.hashes = { ...values, [attribute.key]: computedValue };
      } else {
        input[attribute.key] = computedValue as InputType;
      }
    }
  }
  if (attribute.mode === 'complex' && attribute.complex_path) {
    const computedValue: InputType | null | undefined = await extractComplexPathFromJson(base, metaData, record, attribute.complex_path, definition);
    if (isNotEmptyField(computedValue)) {
      if (isAttributeHash) {
        const values = (input.hashes ?? {}) as Record<string, any>;
        input.hashes = { ...values, [attribute.key]: computedValue };
      } else {
        input[attribute.key] = computedValue as InputType;
      }
    }
  }
};

const handleBasedOnAttribute = async (
  context: AuthContext,
  user: AuthUser,
  base: MappingBase,
  attribute: BasedRepresentationAttribute,
  input: Record<string, InputType>,
  record: JSON,
  definition: AttributeDefinition,
  otherEntities: Map<string, Map<string, Record<string, InputType>>>,
  refEntities: Record<string, BasicStoreObject>,
  representation: JsonMapperRepresentation,
  chosenMarkings: string[],
) => {
  // region take care of default values
  if (definition && attribute.default_values && attribute.default_values.length > 0) {
    if (attribute.key !== INPUT_MARKINGS) {
      if (definition.multiple) {
        input[attribute.key] = attribute.default_values.flatMap((id) => {
          const entity = refEntities[id];
          if (!entity) return [];
          return [entity];
        });
      } else {
        const entity = refEntities[attribute.default_values[0]];
        if (entity) {
          input[attribute.key] = entity;
        }
      }
    } else {
      const entitySetting = await getEntitySettingFromCache(context, representation.target.entity_type);
      handleDefaultMarkings(entitySetting, representation, input, refEntities, chosenMarkings, user);
    }
  }
  // endregion
  // region bind the value and override default if needed
  if (attribute.based_on && attribute.based_on.representations) {
    const entities: Record<string, InputType>[] = [];
    const ident = attribute.based_on.identifier;
    const isRetroCompatibilityIdentifier = typeof ident === 'string' && isNotEmptyField(ident);
    for (let index = 0; index < attribute.based_on.representations.length; index += 1) {
      const representation = attribute.based_on.representations[index];
      let emptyMatching = true;
      let mappedIdentifiers: string[] = [];
      if (isRetroCompatibilityIdentifier) {
        emptyMatching = false;
        mappedIdentifiers = await extractTargetIdentifierFromJson(base, record, ident, definition);
      } else {
        const identifiers = (attribute.based_on.identifier ?? []) as AttributeBasedOnIdentifierComplex[];
        const targetIdentifier = identifiers.find((ident) => ident.representation === representation);
        if (targetIdentifier?.identifier) {
          emptyMatching = false;
          mappedIdentifiers = await extractTargetIdentifierFromJson(base, record, targetIdentifier.identifier, definition);
        }
      }
      const byRepresentation = otherEntities.get(representation);
      const elementsByRepresentation = Array.from(byRepresentation?.values() ?? []);
      if (!emptyMatching) {
        pushAll(entities, elementsByRepresentation.filter((e) => e !== undefined
          && mappedIdentifiers.includes(e.__identifier as string)) as Record<string, InputType>[]);
      } else {
        pushAll(entities, elementsByRepresentation
          .filter((e) => e !== undefined) as Record<string, InputType>[]);
      }
    }

    if (entities.length > 0) {
      const entity_type = input[entityType.name] as string;
      // Is relation from or to (stix-core || stix-sighting)
      if (isStixRelationshipExceptRef(entity_type) && ['from', 'to'].includes(attribute.key)) {
        if (attribute.key === 'from') {
          input.__froms = entities.map((e) => ({
            from: e,
            fromType: e[entityType.name],
          }));
        }
        if (attribute.key === 'to') {
          input.__tos = entities.map((e) => ({
            to: e,
            toType: e[entityType.name],
          }));
        }
        // Is relation ref
      } else if (definition) {
        if (!definition.multiple && entities.length > 1) {
          throw UnsupportedError('Too many entities found for the mapping');
        }
        const refs = definition.multiple ? entities : entities[0];
        if (isNotEmptyField(refs)) {
          input[attribute.key] = refs;
        }
      }
    }
  }
  // endregion
};

const computeOrderedRepresentations = (representations: JsonMapperRepresentation[]) => {
  const relationships = representations.filter((r) => r.type === JsonMapperRepresentationType.Relationship);
  const baseEntities = representations.filter((r) => {
    const isEntity = r.type === JsonMapperRepresentationType.Entity;
    const entityHasRefToRelations = !r.attributes.some((a) => {
      // Check for each attribute of entity if it has based_on representations
      return a.mode === 'base' && a.based_on?.representations?.some((b) => {
        // Check if at least one of based_on ref is a relation in CSV Mapper
        return relationships.some((rel) => rel.id === b);
      });
    });
    return isEntity && entityHasRefToRelations;
  }).sort((r1, r2) => r1.attributes.filter((attr) => attr.mode === 'base' && attr.based_on).length
    - r2.attributes.filter((attr) => attr.mode === 'base' && attr.based_on).length);
  // representations thar are not in representationEntitiesWithoutBasedOnRelationships
  const basedOnEntities = representations
    .filter((r) => r.type === JsonMapperRepresentationType.Entity && !baseEntities.some((r1) => r1.id === r.id));
  return [baseEntities, basedOnEntities, relationships];
};

// Limits for mapping a sample, as in the JSON mapper test mode: every representation gets a bounded share of the work
type JsonMappingSampleLimits = {
  // Only the first records of each representation path are mapped
  maxBaseRecords?: number;
  // A representation stops once it has produced this many objects (bounds the from x to expansion of relationships)
  maxObjectsPerRepresentation?: number;
};

const jsonMappingExecution = async (
  context: AuthContext,
  user: AuthUser,
  data: string | object,
  mapper: JsonMapperParsed,
  maxRecords = 0,
  variables: Record<string, unknown> = {},
  sampleLimits: JsonMappingSampleLimits = {},
) => {
  const { maxBaseRecords = 0, maxObjectsPerRepresentation = 0 } = sampleLimits;
  // Objects produced per representation, to stop a representation once it reaches maxObjectsPerRepresentation
  const producedByRepresentation = new Map<string, number>();
  const isRepresentationFull = (representation: JsonMapperRepresentation) => {
    return maxObjectsPerRepresentation !== 0 && (producedByRepresentation.get(representation.id) ?? 0) >= maxObjectsPerRepresentation;
  };
  const refEntities = await handleRefEntities(context, SYSTEM_USER, mapper);
  const chosenMarkings = mapper.user_chosen_markings ?? [];
  const results = new Map<string, Map<string, Record<string, InputType>>>();

  const finalObjects: StixObject[] = [];
  const seenIds = new Set<string>();

  const processInput = (representation: JsonMapperRepresentation, input: any) => {
    producedByRepresentation.set(representation.id, (producedByRepresentation.get(representation.id) ?? 0) + 1);
    let stixObject: StixObject | undefined;
    let continueProcessing = true;
    try {
      stixObject = convertStoreToStix_2_1(input as unknown as StoreCommon);
    } catch (e) {
      logApp.error('JSON mapper convert error', { cause: e });
    }

    if (stixObject && !seenIds.has(stixObject.id)) {
      seenIds.add(stixObject.id);
      finalObjects.push(stixObject);
      if (maxRecords !== 0 && finalObjects.length >= maxRecords) {
        continueProcessing = false;
      }
    }

    if (representation.type === JsonMapperRepresentationType.Relationship) {
      // We can discard relationships from/to references to free some memory.
      // We need to store the relationship in results (below) so other objects can reference it (for example, sighting-of),
      // but those references only need the ID, not the heavy source/target objects
      delete input.from;
      delete input.to;
      delete input.__froms;
      delete input.__tos;
    }

    const current = results.get(representation.id);
    if (current) {
      if (!current.has(input.__identifier)) {
        current.set(input.__identifier, input);
      }
    } else {
      results.set(representation.id, new Map([[input.__identifier, input]]));
    }
    return continueProcessing;
  };

  const baseJson = typeof data === 'string' ? JSON.parse(data) : data;
  const mappingBase: MappingBase = { json: baseJson, independentResults: new Map() };
  const baseArray = [baseJson]; // Wrapping in array for base JSON to have JsonPath base array compatibility
  for (let index = 0; index < baseArray.length; index += 1) {
    const element = baseArray[index];
    // region variables
    const dataVars: any = { ...variables };
    for (let indexVar = 0; indexVar < (mapper.variables ?? []).length; indexVar += 1) {
      const variable = (mapper.variables ?? [])[indexVar];
      dataVars[variable.name] = await extractComplexPathFromJson(mappingBase, {}, element, variable.path);
    }
    // endregion
    // region representations
    const orderedRepresentations = computeOrderedRepresentations(mapper.representations);
    for (let orderIndex = 0; orderIndex < orderedRepresentations.length; orderIndex += 1) {
      const representationsArray = orderedRepresentations[orderIndex];
      for (let i = 0; i < representationsArray.length; i += 1) {
        const representation = representationsArray[i];
        const { entity_type, path: base_path } = representation.target;
        const hashesNames = getHashesNames(entity_type);
        const customFieldAttributes = await getCustomFieldAttributeDefinitions(context, user, entity_type, representation.attributes.map((a) => a.key));
        const baseData = await queryJsonPath({ path: base_path, json: element, flatten: true });
        const allBaseDatas = (Array.isArray(baseData) ? baseData : [baseData]);
        // Only the first records of each representation path are mapped, so every representation (relationships included) gets a sample
        const baseDatas = maxBaseRecords === 0 ? allBaseDatas : allBaseDatas.slice(0, maxBaseRecords);
        for (let baseInfo = 0; baseInfo < baseDatas.length && !isRepresentationFull(representation); baseInfo += 1) {
          let input: any = {};
          input[entityType.name] = entity_type;
          if (representation.type === JsonMapperRepresentationType.Relationship) {
            input[relationshipType.name] = entity_type;
          }
          input = handleInnerType(input, entity_type);
          const baseDatum = baseDatas[baseInfo];
          for (let attr = 0; attr < representation.attributes.length; attr += 1) {
            const attribute = representation.attributes[attr];
            let attributeKey = attribute.key;
            if (hashesNames.includes(attribute.key)) {
              attributeKey = 'hashes';
            }
            const refDef = schemaRelationsRefDefinition.getRelationRef(entity_type, attributeKey);
            if (attribute.mode === 'simple' || attribute.mode === 'complex') {
              const attributeDef = schemaAttributesDefinition.getAttribute(entity_type, attributeKey) ?? customFieldAttributes.get(attribute.key);
              if (attributeDef) {
                if (hashesNames.includes(attribute.key)) {
                  const definitionHash = (attributeDef as ObjectAttribute).mappings.find((definition) => (definition.name === attribute.key));
                  if (definitionHash) {
                    await handleDirectAttribute(mappingBase, dataVars, attribute, input, baseDatum, attributeDef, hashesNames);
                  }
                } else {
                  await handleDirectAttribute(mappingBase, dataVars, attribute, input, baseDatum, attributeDef, []);
                }
              } else {
                throw UnsupportedError('Unknown schema for attribute:', { attribute });
              }
            } else if (attribute.mode === 'base') {
              if (refDef) {
                await handleBasedOnAttribute(context, user, mappingBase, attribute, input, baseDatum, refDef, results, refEntities, representation, chosenMarkings);
              } else if (attribute.key === 'from') {
                await handleBasedOnAttribute(context, user, mappingBase, attribute, input, baseDatum, fromRef, results, refEntities, representation, chosenMarkings);
              } else if (attribute.key === 'to') {
                await handleBasedOnAttribute(context, user, mappingBase, attribute, input, baseDatum, toRef, results, refEntities, representation, chosenMarkings);
              } else {
                throw UnsupportedError('Unknown schema for attribute:', { attribute });
              }
            } else {
              throw UnsupportedError('Unknown schema for attribute:', { attribute });
            }
          }
          await moveCustomFieldValuesToInput(context, user, input, customFieldAttributes, entity_type);
          // Take care of explicit relations cardinality
          if (input.__froms && input.__tos) {
            for (let fromIndex = 0; fromIndex < input.__froms.length && !isRepresentationFull(representation); fromIndex += 1) {
              const { from, fromType } = input.__froms[fromIndex];
              for (let toIndex = 0; toIndex < input.__tos.length && !isRepresentationFull(representation); toIndex += 1) {
                const { to, toType } = input.__tos[toIndex];
                const inputNew = structuredClone(input);
                inputNew.__identifier = uuidv4();
                inputNew.from = from;
                inputNew.fromType = fromType;
                inputNew.to = to;
                inputNew.toType = toType;
                inputNew.standard_id = generateStandardId(inputNew.entity_type, inputNew);
                const continueProcessing = processInput(representation, inputNew);
                if (!continueProcessing) {
                  return finalObjects;
                }
              }
            }
          } else {
            input.standard_id = generateStandardId(entity_type, input);
            if (representation.identifier) {
              const identifier = await extractIdentifierFromJson(mappingBase, baseDatum, representation.identifier, idType);
              input.__identifier = identifier ? identifier.trim() : identifier;
            } else {
              input.__identifier = uuidv4();
            }
            const continueProcessing = processInput(representation, input);
            if (!continueProcessing) {
              return finalObjects;
            }
          }
        }
      }
    }
    // endregion
  }
  return finalObjects;
};

// Validate once before reading an upload or fetching a feed, including all its pages.
const prepareJsonMapper = (mapper: JsonMapperParsed | BasicStoreEntityJsonMapper, variables: Record<string, unknown> = {}) => {
  const parsed = { ...mapper, ...assertSupportedJsonMapper(mapper) };
  return (context: AuthContext, user: AuthUser, data: string | object, maxRecords?: number, sampleLimits?: JsonMappingSampleLimits) => (
    jsonMappingExecution(context, user, data, parsed, maxRecords, variables, sampleLimits)
  );
};

export default prepareJsonMapper;
