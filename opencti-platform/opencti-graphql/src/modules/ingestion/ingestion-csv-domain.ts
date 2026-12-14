import type { Readable } from 'node:stream';
import { StringDecoder } from 'node:string_decoder';
import { v4 as uuid } from 'uuid';
import type { FileHandle } from 'fs/promises';
import type { AuthContext, AuthUser } from '../../types/user';
import { fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { type BasicStoreEntityIngestionCsv, ENTITY_TYPE_INGESTION_CSV, type StoreEntityIngestionCsv } from './ingestion-types';
import { createEntity, deleteElementById, patchAttribute, updateAttribute } from '../../database/middleware';
import { publishUserAction } from '../../listener/UserActionListener';
import {
  type CsvMapperTestResult,
  type EditInput,
  IngestionAuthType,
  type IngestionCsvAddAutoUserInput,
  type IngestionCsvAddInput,
  IngestionCsvMapperType,
} from '../../generated/graphql';
import { notify, redisDeleteIngestionLogHistory } from '../../database/redis';
import { BUS_TOPICS, PLATFORM_VERSION } from '../../config/conf';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import {
  type BasicStoreEntityCsvMapper,
  type CsvMapperParsed,
  type CsvMapperRepresentation,
  type CsvMapperResolved,
  ENTITY_TYPE_CSV_MAPPER,
} from '../internal/csvMapper/csvMapper-types';
import { type CsvBundlerTestOpts, getCsvTestObjects, removeHeaderFromFullFile } from '../../parser/csv-bundler';
import { findById as findCsvMapperById, transformCsvMapperConfig } from '../internal/csvMapper/csvMapper-domain';
import { parseCsvMapper } from '../internal/csvMapper/csvMapper-utils';
import { contentLengthExceededError, type GetHttpClient, getHttpClient, HttpClientError, OpenCTIHeaders } from '../../utils/http-client';
import {
  addAuthenticationCredentials,
  verifyIngestionAuthenticationContent,
  encryptIngestionCredential,
  decryptIngestionCredential,
  verifyIngestionUri,
  FEED_MAX_RESPONSE_SIZE,
  FEED_REQUEST_TIMEOUT,
  runFeedTest,
} from './ingestion-common';
import { isConfigPresetFeedFile, resolveFeedFileMarkings } from './ingestion-file-import';
import { registerConnectorForIngestion, unregisterConnectorForIngestion } from '../../domain/connector';
import type { StixObject } from '../../types/stix-2-1-common';
import { extractContentFrom } from '../../utils/fileToContent';
import { isCompatibleVersionWithMinimal } from '../../utils/version';
import { FunctionalError } from '../../config/errors';
import { convertRepresentationsIds } from '../internal/mapper-utils';
import { SYSTEM_USER } from '../../utils/access';
import { regenerateCsvMapperUUID } from './ingestion-converter';
import { findDefaultIngestionGroups } from '../../domain/group';
import {
  createIngestionAutomaticUser,
  validateIngestionExecutionIdentity,
  validateIngestionExecutionIdentityFromEditInputs,
  validateStoredIngestionExecutionIdentity,
} from './ingestion-execution-identity';

const MINIMAL_CSV_FEED_COMPATIBLE_VERSION = '6.6.0';

export const findById = async (context: AuthContext, user: AuthUser, ingestionId: string) => {
  return storeLoadById<BasicStoreEntityIngestionCsv>(context, user, ingestionId, ENTITY_TYPE_INGESTION_CSV);
};

// findLastCSVIngestion

export const findCsvIngestionPaginated = async (context: AuthContext, user: AuthUser, opts = {}) => {
  return pageEntitiesConnection<BasicStoreEntityIngestionCsv>(context, user, [ENTITY_TYPE_INGESTION_CSV], opts);
};

export const findAllCsvIngestion = async (context: AuthContext, user: AuthUser, opts = {}) => {
  return fullEntitiesList<BasicStoreEntityIngestionCsv>(context, user, [ENTITY_TYPE_INGESTION_CSV], opts);
};

export const findCsvMapperForIngestionById = (context: AuthContext, user: AuthUser, csvMapperId: string) => {
  return storeLoadById<BasicStoreEntityCsvMapper>(context, user, csvMapperId, ENTITY_TYPE_CSV_MAPPER);
};

export const defaultIngestionGroupsCount = async (context: AuthContext) => {
  // We use SYSTEM_USER because manage ingestion should be enough to create an ingestion Feed
  const defaultGroupLength = await findDefaultIngestionGroups(context, SYSTEM_USER);
  return defaultGroupLength.length ?? 0;
};

export const addIngestionCsv = async (context: AuthContext, user: AuthUser, input: IngestionCsvAddInput) => {
  verifyIngestionUri(input.uri);
  if (input.authentication_value) {
    verifyIngestionAuthenticationContent(input.authentication_type, input.authentication_value);
  }
  if (input.user_id.length < 2) {
    throw FunctionalError('You have not chosen a user responsible for data creation', {});
  }

  let onTheFlyCreatedUser;
  let finalInput;
  if (input.automatic_user) {
    onTheFlyCreatedUser = await createIngestionAutomaticUser(context, user, { userName: input.user_id, confidenceLevel: input.confidence_level, serviceAccount: true });
    finalInput = {
      ...((({ automatic_user: _, confidence_level: __, ...inputWithoutAutomaticFields }) => inputWithoutAutomaticFields)(input)),
      user_id: onTheFlyCreatedUser.id,
    };
  } else {
    await validateIngestionExecutionIdentity(context, user, input.user_id);
    finalInput = {
      ...((({ automatic_user: _, confidence_level: __, ...inputWithoutAutomaticFields }) => inputWithoutAutomaticFields)(input)),
    };
  }

  finalInput = {
    ...finalInput,
    csv_mapper: input.csv_mapper ? JSON.stringify({
      ...JSON.parse(input.csv_mapper),
      id: uuid(),
    }) : input.csv_mapper,
  };

  if (finalInput.authentication_value) {
    finalInput.authentication_value = await encryptIngestionCredential(finalInput.authentication_value);
  }

  const { element, isCreation } = await createEntity(
    context,
    user,
    finalInput,
    ENTITY_TYPE_INGESTION_CSV,
    { complete: true },
  );
  if (isCreation) {
    await registerConnectorForIngestion(context, {
      id: element.id,
      type: 'CSV',
      name: element.name,
      is_running: element.ingestion_running ?? false,
      connector_user_id: input.automatic_user ? onTheFlyCreatedUser.id : finalInput.user_id,
    });
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: `creates csv ingestion \`${finalInput.name}\``,
      context_data: { id: element.id, entity_type: ENTITY_TYPE_INGESTION_CSV, input: finalInput as unknown }, // input was known as unknown
    });
  }
  return element;
};

export const patchCsvIngestion = async (context: AuthContext, user: AuthUser, id: string, patch: object) => {
  const patched = await patchAttribute<StoreEntityIngestionCsv>(context, user, id, ENTITY_TYPE_INGESTION_CSV, patch);
  return patched.element;
};

export const ingestionCsvEditField = async (context: AuthContext, user: AuthUser, ingestionId: string, input: EditInput[]) => {
  const uriField = input.find((editInput) => editInput.key === 'uri');
  if (uriField && uriField.value[0]) {
    verifyIngestionUri(uriField.value[0]);
  }
  const storedIngestion = await findById(context, user, ingestionId);
  await validateIngestionExecutionIdentityFromEditInputs(context, user, storedIngestion, input);

  const parsedInput = await Promise.all(input.map(async (editInput) => {
    if (editInput.key === 'csv_mapper') {
      if (!editInput.value) {
        return editInput.value;
      }
      const parseEditInput = JSON.parse(editInput.value[0]);
      return {
        ...editInput,
        value: [JSON.stringify({
          ...parseEditInput,
          id: parseEditInput.id ?? uuid(),
        })],
      };
    }
    if (editInput.key === 'authentication_value') {
      const { authentication_value: encrypted_value, authentication_type } = await findById(context, user, ingestionId);
      const authentication_value = await decryptIngestionCredential(encrypted_value);
      const authenticationValueField = input.find((oldEditInput) => oldEditInput.key === 'authentication_value');
      if (authenticationValueField && authenticationValueField.value[0]) {
        verifyIngestionAuthenticationContent(authentication_type, authenticationValueField.value[0]);
      }
      const updatedAuthenticationValue = addAuthenticationCredentials(
        authentication_value,
        authenticationValueField?.value[0],
        authentication_type,
      );
      const encryptedAuthenticationValue = await encryptIngestionCredential(updatedAuthenticationValue);
      return {
        ...editInput,
        value: [encryptedAuthenticationValue],
      };
    }
    return editInput;
  }));

  // Reset `authentication_value` on `authentication_type` change
  if (input.some((editInput) => editInput.key === 'authentication_type')) {
    const resetAuthenticationValue: EditInput = {
      key: 'authentication_value',
      value: [''],
    };
    parsedInput.push(resetAuthenticationValue);
  }

  const { element } = await updateAttribute<StoreEntityIngestionCsv>(context, user, ingestionId, ENTITY_TYPE_INGESTION_CSV, parsedInput);
  await registerConnectorForIngestion(context, {
    id: element.id,
    type: 'CSV',
    name: element.name,
    is_running: element.ingestion_running ?? false,
    connector_user_id: element.user_id,
  });
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${parsedInput.map((i) => i.key).join(', ')}\` for csv ingestion \`${element.name}\``,
    context_data: { id: ingestionId, entity_type: ENTITY_TYPE_INGESTION_CSV, input: parsedInput as unknown },
  });

  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, element, user);
};

export const ingestionCsvAddAutoUser = async (context: AuthContext, user: AuthUser, ingestionId: string, input: IngestionCsvAddAutoUserInput) => {
  // Create new user
  const onTheFlyCreatedUser = await createIngestionAutomaticUser(context, user, { userName: input.user_name, confidenceLevel: input.confidence_level, serviceAccount: true });

  // Associate this user to the CSVFeed
  return ingestionCsvEditField(context, user, ingestionId, [{ key: 'user_id', value: [onTheFlyCreatedUser.id] }]);
};

export const ingestionCsvResetState = async (context: AuthContext, user: AuthUser, ingestionId: string) => {
  // Resetting the state replays the source under the ingestion identity, which must stay within the editing user rights.
  const storedIngestion = await findById(context, user, ingestionId);
  await validateStoredIngestionExecutionIdentity(context, user, storedIngestion);
  await patchCsvIngestion(context, user, ingestionId, { current_state_hash: '' });
  const ingestionUpdated = await findById(context, user, ingestionId);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `reset state of csv ingestion ${ingestionUpdated.name}`,
    context_data: { id: ingestionId, entity_type: ENTITY_TYPE_INGESTION_CSV, input: ingestionUpdated },
  });
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, ingestionUpdated, user);
};

export const deleteIngestionCsv = async (context: AuthContext, user: AuthUser, ingestionId: string) => {
  const deleted = await deleteElementById<StoreEntityIngestionCsv>(context, user, ingestionId, ENTITY_TYPE_INGESTION_CSV);
  await unregisterConnectorForIngestion(context, deleted.id);
  await redisDeleteIngestionLogHistory(deleted.internal_id);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes csv ingestion \`${deleted.name}\``,
    context_data: { id: ingestionId, entity_type: ENTITY_TYPE_INGESTION_CSV, input: deleted },
  });
  return ingestionId;
};

interface CsvResponseData {
  csvLines: string[];
  addedLast: string | undefined | null;
}

const keepCsvLine = (csvMapper: CsvMapperParsed) => (line: string) => (
  (!!csvMapper.skipLineChar && !line.startsWith(csvMapper.skipLineChar))
  || (!csvMapper.skipLineChar && !!line)
);

// Reads the first `limit` kept lines of a CSV body, then stops the download. Same lines as splitting the whole body on /\r?\n/
export const readCsvLines = async (body: Readable, keepLine: (line: string) => boolean, limit: number, maxContentLength: number): Promise<string[]> => {
  const lines: string[] = [];
  // Returns true once enough lines are kept
  const addLine = (line: string) => {
    if (keepLine(line)) {
      lines.push(line);
    }
    return lines.length >= limit;
  };
  const decoder = new StringDecoder('utf8');
  let pending = '';
  let received = 0;
  try {
    if (limit <= 0) {
      return lines;
    }
    for await (const chunk of body) {
      received += chunk.length;
      if (received > maxContentLength) {
        throw contentLengthExceededError(maxContentLength);
      }
      const text = decoder.write(chunk);
      const parts = text.split(/\r?\n/);
      if (parts.length === 1) {
        pending += text;
      } else {
        // A \r at the end of the previous chunk belongs to the line break that starts this one
        const firstLine = pending + parts[0];
        if (addLine(text.startsWith('\n') && pending.endsWith('\r') ? firstLine.slice(0, -1) : firstLine)) {
          return lines;
        }
        for (let index = 1; index < parts.length - 1; index += 1) {
          if (addLine(parts[index])) {
            return lines;
          }
        }
        pending = parts[parts.length - 1];
      }
    }
    addLine(pending + decoder.end());
    return lines;
  } finally {
    body.destroy();
  }
};

export const fetchCsvFromUrl = async (
  csvMapper: CsvMapperParsed,
  ingestion: BasicStoreEntityIngestionCsv,
  opts: { limit?: number; timeout?: number } = {},
): Promise<CsvResponseData> => {
  const { limit = undefined, timeout = FEED_REQUEST_TIMEOUT } = opts;
  const headers = new OpenCTIHeaders();
  headers.Accept = 'application/csv';
  const decryptedAuthValue = await decryptIngestionCredential(ingestion.authentication_value);

  if (ingestion.authentication_type === IngestionAuthType.Basic) {
    const auth = Buffer.from(decryptedAuthValue || '', 'utf-8').toString('base64');
    headers.Authorization = `Basic ${auth}`;
  }
  if (ingestion.authentication_type === IngestionAuthType.Bearer) {
    headers.Authorization = `Bearer ${decryptedAuthValue}`;
  }
  let certificates;
  if (ingestion.authentication_type === IngestionAuthType.Certificate) {
    const [cert, key, ca] = (decryptedAuthValue || '').split(':');
    certificates = { cert, key, ca };
  }
  const httpClientOptions: GetHttpClient = {
    headers,
    rejectUnauthorized: ingestion.ssl_verify,
    timeout,
    // Only the first lines are needed with a limit: they are read as they arrive
    responseType: limit === undefined ? 'arraybuffer' : 'stream',
    certificates,
    beforeRedirect: verifyIngestionUri,
    feature: 'CSV feed',
    maxContentLength: FEED_MAX_RESPONSE_SIZE,
  };
  const httpClient = getHttpClient(httpClientOptions);
  const keepLine = keepCsvLine(csvMapper);
  if (limit !== undefined) {
    const { data, headers: resultHeaders } = await httpClient.get(ingestion.uri).catch((error) => {
      // The body of an error response is not read: release the connection
      if (error instanceof HttpClientError) {
        (error.response?.data as Readable | undefined)?.destroy?.();
      }
      throw error;
    });
    const csvLines = await readCsvLines(data, keepLine, limit, FEED_MAX_RESPONSE_SIZE);
    return { csvLines, addedLast: resultHeaders['x-csv-date-added-last'] };
  }
  const { data, headers: resultHeaders } = await httpClient.get(ingestion.uri);
  const csvLines = data.toString().split(/\r?\n/).filter(keepLine);
  return { csvLines, addedLast: resultHeaders['x-csv-date-added-last'] };
};

/**
 * Returns the CSV mapper of a feed, parsed for the bundler: the inline JSON mapper,
 * or the stored mapper referenced by `csv_mapper_id`.
 */
export const resolveCsvMapperParsed = async (
  context: AuthContext,
  user: AuthUser,
  feed: { csv_mapper_type?: IngestionCsvMapperType | null; csv_mapper?: string | null; csv_mapper_id?: string | null },
): Promise<CsvMapperParsed> => {
  const csvMapper = feed.csv_mapper_type === IngestionCsvMapperType.Inline
    ? JSON.parse(feed.csv_mapper ?? '') : await findCsvMapperById(context, user, feed.csv_mapper_id!);
  return parseCsvMapper(csvMapper);
};

export const testCsvIngestionMapping = async (context: AuthContext, user: AuthUser, input: IngestionCsvAddInput): Promise<CsvMapperTestResult> => {
  verifyIngestionUri(input.uri);
  if (input.authentication_value) {
    verifyIngestionAuthenticationContent(input.authentication_type, input.authentication_value);
  }
  const parsedMapper = await resolveCsvMapperParsed(context, user, input);
  const ingestion = {
    uri: input.uri,
    authentication_type: input.authentication_type,
    authentication_value: input.authentication_value ? await encryptIngestionCredential(input.authentication_value) : input.authentication_value,
  } as BasicStoreEntityIngestionCsv;
  // The downloaded lines stay in memory until they are mapped: the test slot covers both
  const allObjects = await runFeedTest(user, async () => {
    const { csvLines } = await fetchCsvFromUrl(parsedMapper, ingestion, { limit: 10 });
    if (parsedMapper.has_header) {
      removeHeaderFromFullFile(csvLines, parsedMapper.skipLineChar);
    }
    const bundlerOpts: CsvBundlerTestOpts = {
      applicantUser: user,
      csvMapper: parsedMapper,
    };
    return getCsvTestObjects(context, csvLines, bundlerOpts);
  });

  return {
    objects: JSON.stringify(allObjects, null, 2),
    nbRelationships: allObjects.filter((object: StixObject) => object.type === 'relationship').length,
    nbEntities: allObjects.filter((object: StixObject) => object.type !== 'relationship').length,
  };
};

export const csvFeedAddInputFromImport = async (context: AuthContext, user: AuthUser, file: Promise<FileHandle>) => {
  const parsedData = await extractContentFrom(file);

  // check platform version compatibility
  if (!isCompatibleVersionWithMinimal(parsedData.openCTI_version, MINIMAL_CSV_FEED_COMPATIBLE_VERSION)) {
    throw FunctionalError(
      `Invalid version of the platform. Please upgrade your OpenCTI. Minimal version required: ${MINIMAL_CSV_FEED_COMPATIBLE_VERSION}`,
      { reason: parsedData.openCTI_version },
    );
  }

  const configuration = isConfigPresetFeedFile(parsedData, 'csvFeeds') ? {
    ...parsedData.configuration,
    description: parsedData.configuration.description ?? '',
    authentication_value: '',
    markings: (await resolveFeedFileMarkings(context, parsedData.configuration.markings)).map(({ internal_id }) => internal_id),
    csv_mapper_type: 'inline',
    csv_mapper: { configuration: parsedData.configuration.csv_mapper },
  } : parsedData.configuration;
  const csvMapperResolved: CsvMapperResolved = await transformCsvMapperConfig(configuration.csv_mapper.configuration, context, user);
  return {
    markings: [], // On some config, marking is missing
    ...configuration,
    csvMapper: regenerateCsvMapperUUID(csvMapperResolved),
  };
};

export const csvFeedGetCsvMapper = async (context: AuthContext, user: AuthUser, ingestionCsv: BasicStoreEntityIngestionCsv) => {
  if (ingestionCsv.csv_mapper_type === 'inline') {
    return await transformCsvMapperConfig(JSON.parse(ingestionCsv.csv_mapper!), context, user) as unknown as Promise<BasicStoreEntityCsvMapper>;
  }

  return findCsvMapperForIngestionById(context, context.user!, ingestionCsv.csv_mapper_id!);
};

// In order to avoid conflic id between Inline CSV Mapper and existing CSV Mapper id we want to regenerate UUID
export const csvFeedGetNewDuplicatedCsvMapper = async (context: AuthContext, user: AuthUser, ingestionCsv: BasicStoreEntityIngestionCsv) => {
  if (ingestionCsv.csv_mapper_type === 'inline') {
    const csvMapper = await transformCsvMapperConfig(JSON.parse(ingestionCsv.csv_mapper!), context, user);
    return regenerateCsvMapperUUID(csvMapper) as unknown as BasicStoreEntityCsvMapper;
  }

  return findCsvMapperForIngestionById(context, context.user!, ingestionCsv.csv_mapper_id!);
};

const getCsvMapper = async (context: AuthContext, ingestionCsv: BasicStoreEntityIngestionCsv) => {
  if (ingestionCsv.csv_mapper_type === 'inline') {
    return {
      ...JSON.parse(ingestionCsv.csv_mapper!),
    };
  }
  const csvMapper = await findCsvMapperForIngestionById(context, context.user!, ingestionCsv.csv_mapper_id!);
  const {
    name,
    has_header,
    separator,
    representations,
    skipLineChar,
  } = csvMapper;
  return {
    name,
    has_header,
    separator,
    skipLineChar,
    representations: JSON.parse(representations),
  };
};

export const csvFeedMapperExport = async (context: AuthContext, user: AuthUser, ingestionCsv: BasicStoreEntityIngestionCsv) => {
  const {
    name,
    description,
    uri,
    authentication_type,
    markings,
    scheduling_period,
  } = ingestionCsv;
  const csv_mapper = await getCsvMapper(context, ingestionCsv);
  const parsedRepresentations: CsvMapperRepresentation[] = csv_mapper.representations;
  await convertRepresentationsIds(context, user, parsedRepresentations, 'internal');
  return JSON.stringify({
    openCTI_version: PLATFORM_VERSION,
    type: 'csvFeeds',
    configuration: {
      name,
      description,
      uri,
      authentication_type,
      authentication_value: '',
      markings,
      scheduling_period,
      csv_mapper_type: 'inline',
      csv_mapper: {
        configuration: {
          ...csv_mapper,
          representations: parsedRepresentations,
        },
      },
    },
  });
};
