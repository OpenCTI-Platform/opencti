import type { FileHandle } from 'fs/promises';
import type { AuthContext, AuthUser } from '../../../types/user';
import { type EditInput, FilterMode, type JsonMapperAddInput, type QueryJsonMappersArgs } from '../../../generated/graphql';
import { fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../../database/middleware-loader';
import { type BasicStoreEntityJsonMapper, ENTITY_TYPE_JSON_MAPPER, type JsonMapperRepresentation, type StoreEntityJsonMapper } from './jsonMapper-types';
import { extractContentFrom } from '../../../utils/fileToContent';
import { createEntity } from '../../../database/middleware';
import { publishUserAction } from '../../../listener/UserActionListener';
import pjson from '../../../../package.json';
import { type BasicStoreEntityIngestionJson, ENTITY_TYPE_INGESTION_JSON } from '../../ingestion/ingestion-types';
import { FunctionalError } from '../../../config/errors';
import { createInternalObject, deleteInternalObject, editInternalObject } from '../../../domain/internalObject';
import { jsonMapperFormulasEnabled } from '../../../parser/json-mapper-formula';
import { assertSupportedJsonMapper } from './jsonMapper-validation';
import { parseJsonMapper, parseJsonMapperWithDefaultValues, validateJsonMapper } from './jsonMapper-utils';
import type { FileUploadData } from '../../../database/file-storage';
import { streamConverter } from '../../../database/file-storage';
import prepareJsonMapper from '../../../parser/json-mapper';
import { convertRepresentationsIds } from '../mapper-utils';
import { isCompatibleVersionWithMinimal } from '../../../utils/version';

const MINIMAL_COMPATIBLE_VERSION = '6.6.0';
// When testing a JSON mapper: number of records of each representation path mapped,
// and number of objects each representation can produce (bounds the from x to expansion of relationships)
export const JSON_MAPPER_TEST_MAX_RECORDS = 50;
export const JSON_MAPPER_TEST_MAX_OBJECTS_PER_REPRESENTATION = 50;

export const findById = async (context: AuthContext, user: AuthUser, jsonMapperId: string) => {
  return storeLoadById<BasicStoreEntityJsonMapper>(context, user, jsonMapperId, ENTITY_TYPE_JSON_MAPPER);
};

export const findJsonMapperPaginated = (context: AuthContext, user: AuthUser, opts: QueryJsonMappersArgs) => {
  return pageEntitiesConnection<BasicStoreEntityJsonMapper>(context, user, [ENTITY_TYPE_JSON_MAPPER], opts);
};

export const jsonMapperTest = async (context: AuthContext, user: AuthUser, configuration: string, fileUpload: Promise<FileUploadData>) => {
  let parsedConfiguration;
  try {
    parsedConfiguration = JSON.parse(configuration);
  } catch (error) {
    throw FunctionalError('Could not parse JSON mapper configuration', { error });
  }
  const mapSample = prepareJsonMapper(parseJsonMapper(parsedConfiguration));
  const { createReadStream } = await fileUpload;
  const data: string = await streamConverter(createReadStream());
  // Limit each representation, not the whole mapping: a global cap on objects stops the mapping before the representations processed last (relationships)
  const allObjects = await mapSample(context, user, data, 0, {
    maxBaseRecords: JSON_MAPPER_TEST_MAX_RECORDS,
    maxObjectsPerRepresentation: JSON_MAPPER_TEST_MAX_OBJECTS_PER_REPRESENTATION,
  });
  return {
    objects: JSON.stringify(allObjects, null, 2),
    nbRelationships: allObjects.filter((object) => object.type === 'relationship').length,
    nbEntities: allObjects.filter((object) => object.type !== 'relationship').length,
    state: '-',
  };
};

export const getParsedRepresentations = async (context: AuthContext, user: AuthUser, jsonMapper: BasicStoreEntityJsonMapper) => {
  const parsedMapper = await parseJsonMapperWithDefaultValues(context, user, jsonMapper);
  return parsedMapper.representations;
};

// Creates a JSON mapper from an exported mapper configuration ({ name,
// representations, variables }). Shared by the standalone mapper import and
// the JSON feed configuration import (which embeds the mapper).
export const createJsonMapperFromConfiguration = async (
  context: AuthContext,
  user: AuthUser,
  configuration: { name: string; representations: unknown; variables: unknown },
) => {
  const { representations, variables } = assertSupportedJsonMapper(configuration);
  // Exported representations reference entities (default values) by STIX
  // standard id: convert them back to internal ids so they resolve here.
  await convertRepresentationsIds(context, user, representations, 'stix');
  const importData = {
    name: configuration.name,
    representations: JSON.stringify(representations),
    variables: JSON.stringify(variables),
  };
  const importMapper = await createEntity(context, user, importData, ENTITY_TYPE_JSON_MAPPER);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'create',
    event_access: 'extended',
    message: `import ${importMapper.name} json mapper`,
    context_data: {
      id: importMapper.id,
      entity_type: ENTITY_TYPE_JSON_MAPPER,
      input: importMapper,
    },
  });
  return importMapper as BasicStoreEntityJsonMapper;
};

export const jsonMapperImport = async (context: AuthContext, user: AuthUser, file: Promise<FileHandle>) => {
  const parsedData = await extractContentFrom(file);
  // check platform version compatibility
  if (!isCompatibleVersionWithMinimal(parsedData.openCTI_version, MINIMAL_COMPATIBLE_VERSION)) {
    throw FunctionalError(
      `Invalid version of the platform. Please upgrade your OpenCTI. Minimal version required: ${MINIMAL_COMPATIBLE_VERSION}`,
      { reason: parsedData.openCTI_version },
    );
  }
  const importMapper = await createJsonMapperFromConfiguration(context, user, parsedData.configuration);
  return importMapper.id;
};

export const jsonMapperExport = async (context: AuthContext, user: AuthUser, jsonMapper: BasicStoreEntityJsonMapper) => {
  const { name, representations, variables } = jsonMapper;
  const parsedRepresentations: JsonMapperRepresentation[] = JSON.parse(representations);
  await convertRepresentationsIds(context, user, parsedRepresentations, 'internal');
  return JSON.stringify({
    openCTI_version: pjson.version,
    type: 'jsonMapper',
    configuration: {
      name,
      variables: variables ? JSON.parse(variables) : [],
      representations: parsedRepresentations,
    },
  });
};

export const deleteJsonMapper = async (context: AuthContext, user: AuthUser, jsonMapperId: string) => {
  const opts = {
    filters: {
      mode: FilterMode.Or,
      filterGroups: [],
      filters: [{ key: ['json_mapper_id'], values: [jsonMapperId] }],
    },
  };
  const ingesters = await fullEntitiesList<BasicStoreEntityIngestionJson>(context, user, [ENTITY_TYPE_INGESTION_JSON], opts);
  // prevent deletion if an ingester uses the mapper
  if (ingesters.length > 0) {
    throw FunctionalError('Cannot delete this JSON Mapper: it is used by one or more IngestionJson ingester(s)', { id: jsonMapperId });
  }

  return deleteInternalObject(context, user, jsonMapperId, ENTITY_TYPE_JSON_MAPPER);
};

export const createJsonMapper = async (context: AuthContext, user: AuthUser, jsonMapperInput: JsonMapperAddInput) => {
  // attempt to parse and validate the mapper representations ; this can throw errors
  const parsedMapper = parseJsonMapper(jsonMapperInput);
  await validateJsonMapper(context, user, parsedMapper);

  return createInternalObject<StoreEntityJsonMapper>(context, user, jsonMapperInput, ENTITY_TYPE_JSON_MAPPER);
};

export const fieldPatchJsonMapper = async (context: AuthContext, user: AuthUser, jsonMapperId: string, input: EditInput[]) => {
  for (const { key, value } of input) {
    if (key === 'representations' || key === 'variables') {
      for (const entry of value) {
        assertSupportedJsonMapper({ [key]: entry });
      }
    }
  }
  // While formulas are disabled, an edit could drop the ones already stored
  return editInternalObject<StoreEntityJsonMapper>(context, user, jsonMapperId, ENTITY_TYPE_JSON_MAPPER, input, {
    validateExisting: jsonMapperFormulasEnabled() ? undefined : assertSupportedJsonMapper,
  });
};
