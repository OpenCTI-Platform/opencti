import { checkJsonMapperFormula, jsonMapperFormulasEnabled } from '../../../parser/json-mapper-formula';
import { FunctionalError } from '../../../config/errors';
import type { JsonMapperParsed, JsonMapperRepresentation } from './jsonMapper-types';

type MapperFields = { representations?: unknown; variables?: unknown };

// Stored fields and patches are serialized; exports contain arrays. Return the decoded
// values so the importer uses exactly what was checked, without double-encoding them.
export const checkJsonMapper = (mapper: MapperFields) => {
  const enabled = jsonMapperFormulasEnabled();
  let { representations = [], variables = [] } = mapper;
  try {
    if (typeof representations === 'string') representations = JSON.parse(representations);
    if (typeof variables === 'string') variables = variables ? JSON.parse(variables) : [];
  } catch {
    return { error: 'Invalid JSON mapper configuration' };
  }
  variables ??= [];
  if (!Array.isArray(variables)) {
    return { error: 'Invalid JSON mapper variables' };
  }
  if (!enabled && variables.length > 0) {
    return { error: 'JSON mapper variables are disabled. Use simple paths instead.' };
  }
  if (!Array.isArray(representations)) {
    return { error: 'Invalid JSON mapper representations' };
  }
  try {
    for (const variable of variables) {
      if (!variable?.path || !variable.name) {
        return { error: 'Invalid JSON mapper variable' };
      }
      checkJsonMapperFormula(variable.path.formula);
    }
    for (const representation of representations) {
      if (!Array.isArray(representation?.attributes)) {
        return { error: 'Invalid JSON mapper attributes' };
      }
      for (const attribute of representation.attributes) {
        if (attribute == null || typeof attribute !== 'object' || Array.isArray(attribute)) {
          return { error: 'Invalid JSON mapper attribute' };
        }
        if (attribute.mode === 'complex' || attribute.complex_path != null) {
          if (!enabled) {
            return { error: 'Complex JSON mapper attributes are disabled. Use simple paths or references instead.' };
          }
          checkJsonMapperFormula(attribute.complex_path?.formula);
        }
      }
    }
  } catch (error) {
    return { error: error instanceof Error ? error.message : 'Invalid JSON mapper formula' };
  }
  return { representations: representations as JsonMapperRepresentation[], variables: variables as JsonMapperParsed['variables'] };
};

export const assertSupportedJsonMapper = (mapper: MapperFields) => {
  const result = checkJsonMapper(mapper);
  if (result.error !== undefined) {
    throw FunctionalError(result.error);
  }
  return result;
};
