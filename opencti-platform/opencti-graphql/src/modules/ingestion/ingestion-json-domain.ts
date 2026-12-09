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

import type { FileHandle } from 'fs/promises';
import type { AuthContext, AuthUser } from '../../types/user';
import { fullEntitiesList, pageEntitiesConnection, storeLoadById } from '../../database/middleware-loader';
import { type BasicStoreEntityIngestionJson, type DataParam, ENTITY_TYPE_INGESTION_JSON, type StoreEntityIngestionJson } from './ingestion-types';
import { addAuthenticationCredentials, runFeedTest, verifyIngestionAuthenticationContent, verifyIngestionUri } from './ingestion-common';
import { createEntity, deleteElementById, patchAttribute, updateAttribute } from '../../database/middleware';
import { connectorIdFromIngestId, registerConnectorForIngestion, unregisterConnectorForIngestion } from '../../domain/connector';
import { publishUserAction } from '../../listener/UserActionListener';
import { type BasicStoreEntityJsonMapper, ENTITY_TYPE_JSON_MAPPER, type JsonMapperParsed, type JsonMapperRepresentation } from '../internal/jsonMapper/jsonMapper-types';
import { type EditInput, FilterMode, IngestionAuthType, type IngestionJsonAddInput, type JsonMapperTestResult } from '../../generated/graphql';
import { notify, redisDeleteIngestionLogHistory } from '../../database/redis';
import { BUS_TOPICS, logApp, PLATFORM_VERSION } from '../../config/conf';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { getHttpClient, type GetHttpClient, OpenCTIHeaders } from '../../utils/http-client';
import { isEmptyField, isNotEmptyField, wait } from '../../database/utils';
import { createJsonMapperFromConfiguration, findById as findJsonMapperById } from '../internal/jsonMapper/jsonMapper-domain';
import { SYSTEM_USER } from '../../utils/access';
import jsonMappingExecution from '../../parser/json-mapper';
import { queryJsonPath } from '../../utils/jsonPath.client';
import type { StixObject } from '../../types/stix-2-1-common';
import { getEntitiesMapFromCache } from '../../database/cache';
import { ENTITY_TYPE_CONNECTOR, ENTITY_TYPE_USER } from '../../schema/internalObject';
import { encryptIngestionCredential, decryptIngestionCredential, FEED_MAX_RESPONSE_SIZE, FEED_REQUEST_TIMEOUT } from './ingestion-common';
import { extractContentFrom } from '../../utils/fileToContent';
import { isSameUriDestination, isSensitiveParameterName, uriOrigin } from './ingestion-uri-credentials';
import { isCompatibleVersionWithMinimal } from '../../utils/version';
import { FunctionalError } from '../../config/errors';
import { convertRepresentationsIds } from '../internal/mapper-utils';
import { validateIngestionExecutionIdentity, validateIngestionExecutionIdentityFromEditInputs, validateStoredIngestionExecutionIdentity } from './ingestion-execution-identity';
import { isConfigPresetFeedFile, resolveFeedFileMarkings } from './ingestion-file-import';

const MINIMAL_JSON_FEED_COMPATIBLE_VERSION = '7.260722.0';

interface JsonQueryFetchOpts {
  maxResults?: number;
  timeout?: number;
  // Checked before each sub page is fetched: when it answers true, the pagination stops and the result is marked aborted.
  isStopped?: () => Promise<boolean>;
}

const getValueFromPath = (path: string, json: any) => {
  return queryJsonPath({ path, json, wrap: false, flatten: true });
};
const buildQueryObject = async (queryParamsAttributes: Array<DataParam> | undefined, requestData: Record<string, any>, withDefault = true) => {
  const params: Record<string, object | string> = {};
  if (queryParamsAttributes) {
    for (let attrIndex = 0; attrIndex < queryParamsAttributes.length; attrIndex += 1) {
      const queryParamsAttribute = queryParamsAttributes[attrIndex];
      let attrValue;
      if (queryParamsAttribute.type === 'data') {
        let valueFromPath = await getValueFromPath(queryParamsAttribute.from, requestData);
        if (queryParamsAttribute.data_operation === 'count' && valueFromPath) {
          valueFromPath = Array.isArray(valueFromPath) ? valueFromPath.length : 1;
        }
        attrValue = valueFromPath;
      } else {
        attrValue = requestData[queryParamsAttribute.from];
      }
      if (isNotEmptyField(attrValue)) {
        params[queryParamsAttribute.to] = attrValue;
      } else if (isNotEmptyField(queryParamsAttribute.default) && withDefault) {
        params[queryParamsAttribute.to] = queryParamsAttribute.default;
      }
    }
  }
  return params;
};

/**
 * Computes the state to save after a JSON feed execution, used as variables by the next execution.
 * Only the attributes declared in the feed's query attributes are kept, each according to its `state_operation`:
 * - `sum`: previous and new values are added up (as integers, a missing side counts as 0), e.g. a pagination offset.
 * - `replace`: the new value is kept, unless it is empty, then the previous one is kept, e.g. a cursor.
 * @param queryParamsAttributes the feed's query attributes
 * @param previousState the variables used for this execution
 * @param newState the values extracted from this execution's response
 */
export const mergeIngestionJsonState = (queryParamsAttributes: Array<DataParam> | undefined, previousState: Record<string, any>, newState: Record<string, any>) => {
  const state: Record<string, any> = {};
  const queryParams = queryParamsAttributes ?? [];
  for (let attrIndex = 0; attrIndex < queryParams.length; attrIndex += 1) {
    const queryParamsAttribute = queryParams[attrIndex];
    if (queryParamsAttribute.state_operation === 'sum') {
      state[queryParamsAttribute.to] = parseInt(previousState[queryParamsAttribute.to] ?? 0, 10) + parseInt(newState[queryParamsAttribute.to] ?? 0, 10);
    } else {
      state[queryParamsAttribute.to] = isNotEmptyField(newState[queryParamsAttribute.to]) ? newState[queryParamsAttribute.to] : previousState[queryParamsAttribute.to];
    }
  }
  return state;
};

/**
 * Normalises the result of getValueFromPath (typed as unknown) to a string or null.
 * JSONPath can return an array — in that case the first element is used.
 * Non-string, non-array values (objects, numbers, …) are rejected (return null).
 */
const toUrlString = (value: unknown): string | null => {
  const candidate = Array.isArray(value) ? value[0] : value;
  return typeof candidate === 'string' ? candidate : null;
};

const replaceVariables = (body: string | undefined | null, variables: Record<string, object | string>) => {
  if (body == null) return '';
  const regex = /\$\w+/g;
  return body.replace(regex, (match) => {
    const variableName = match.substring(1);
    if (Object.prototype.hasOwnProperty.call(variables, variableName)) {
      // If found, return the corresponding value
      // Ensure the returned value is converted to a string if it's not already
      return String(variables[variableName]);
    }
    return match;
  });
};

const filterVariablesForAttributes = (attributes: Array<DataParam>, variables: Record<string, object | string>, exposed: 'body' | 'query_param' | 'header') => {
  const params: Record<string, object | string> = {};
  const paramAttributes = attributes.filter((query) => query.exposed === exposed);
  for (let attrIndex = 0; attrIndex < paramAttributes.length; attrIndex += 1) {
    const queryParamsAttribute = paramAttributes[attrIndex];
    params[queryParamsAttribute.to] = variables[queryParamsAttribute.to];
  }
  return params;
};

export const executeJsonQuery = async (context: AuthContext, ingestion: BasicStoreEntityIngestionJson, opts: JsonQueryFetchOpts = {}) => {
  const { maxResults = 0, timeout = FEED_REQUEST_TIMEOUT, isStopped } = opts;
  let aborted = false;
  let certificates;
  const headers = new OpenCTIHeaders();
  headers.Accept = 'application/json';
  const headerOptions = ingestion.headers ?? [];
  for (let index = 0; index < headerOptions.length; index += 1) {
    const h = headerOptions[index];
    headers[h.name] = h.value;
  }
  // Prepare headers
  const variables = isEmptyField(ingestion.ingestion_json_state) ? await buildQueryObject(ingestion.query_attributes, {}) : ingestion.ingestion_json_state;
  const headerVariables = filterVariablesForAttributes(ingestion.query_attributes ?? [], variables, 'header');
  Object.entries(headerVariables).forEach(([k, v]) => {
    headers[k] = String(v);
  });
  const decryptedAuthValue = await decryptIngestionCredential(ingestion.authentication_value);
  if (ingestion.authentication_type === IngestionAuthType.Basic) {
    const basicAuthenticationValue = decryptedAuthValue as string;
    const auth = Buffer.from(basicAuthenticationValue, 'utf-8').toString('base64');
    headers.Authorization = `Basic ${auth}`;
  }
  if (ingestion.authentication_type === IngestionAuthType.Bearer) {
    headers.Authorization = `Bearer ${decryptedAuthValue}`;
  }
  if (ingestion.authentication_type === IngestionAuthType.Certificate) {
    const certificateAuthenticationValue = decryptedAuthValue as string;
    certificates = {
      cert: certificateAuthenticationValue.split(':')[0],
      key: certificateAuthenticationValue.split(':')[1],
      ca: certificateAuthenticationValue.split(':')[2],
    };
  }
  const httpClientOptions: GetHttpClient = {
    headers,
    // JSON feeds without ssl_verify have always been verified, unlike the other feed types.
    // Keep it until tls:reject_unauthorized defaults to true, then follow it with ingestion.ssl_verify.
    rejectUnauthorized: ingestion.ssl_verify ?? true,
    timeout,
    responseType: 'json',
    certificates,
    beforeRedirect: (redirectUrl) => verifyIngestionUri(redirectUrl),
    feature: 'JSON feed',
    maxContentLength: FEED_MAX_RESPONSE_SIZE,
  };
  const httpClient = getHttpClient(httpClientOptions);
  // Prepare query params
  const queryVariables = filterVariablesForAttributes(ingestion.query_attributes ?? [], variables, 'query_param');
  const parsedUri = replaceVariables(ingestion.uri, queryVariables);
  // Re-validate after variable substitution to prevent placeholder bypass of deny list
  verifyIngestionUri(parsedUri);
  // The credentials and headers of the feed go to its own server only: a variable must not change the server the URI points to
  if (uriOrigin(parsedUri) !== uriOrigin(ingestion.uri)) {
    throw FunctionalError('The URI of the feed points to another server once its variables are replaced', { uri: ingestion.uri });
  }
  // A next page on another server (a CDN) is fetched without the credentials nor the sensitive headers of the feed
  let publicHttpClient: ReturnType<typeof getHttpClient> | undefined;
  const subPageClient = (url: string) => {
    if (isSameUriDestination(parsedUri, url)) {
      return httpClient;
    }
    if (!publicHttpClient) {
      const publicHeaders = new OpenCTIHeaders();
      Object.entries(headers)
        .filter(([name]) => name.toLowerCase() !== 'authorization' && !isSensitiveHeaderName(name))
        .forEach(([name, value]) => {
          publicHeaders[name] = value;
        });
      publicHttpClient = getHttpClient({ ...httpClientOptions, headers: publicHeaders, certificates: undefined });
    }
    return publicHttpClient;
  };
  // Prepare body
  const bodyVariables = filterVariablesForAttributes(ingestion.query_attributes ?? [], variables, 'body');
  const parsedBody = replaceVariables(ingestion.body, bodyVariables);
  // Execute the http query
  logApp.info(`> Main query: ${parsedUri}`, { body: parsedBody });
  const { data: requestData, headers: responseHeaders } = await httpClient.request({
    method: ingestion.verb,
    url: parsedUri,
    data: parsedBody,
  });
  const jsonMapper = await findJsonMapperById(context, SYSTEM_USER, ingestion.json_mapper_id);
  const jsonMapperParsed: JsonMapperParsed = {
    ...jsonMapper,
    representations: JSON.parse(jsonMapper.representations),
    variables: jsonMapper.variables ? JSON.parse(jsonMapper.variables) : [],
  };
  const platformUsers = await getEntitiesMapFromCache<AuthUser>(context, SYSTEM_USER, ENTITY_TYPE_USER);
  const ingestionUser = ingestion.user_id ? platformUsers.get(ingestion.user_id) : null;
  let objects = await jsonMappingExecution(context, ingestionUser || SYSTEM_USER, requestData, jsonMapperParsed, maxResults);
  let nextExecutionState = await buildQueryObject(ingestion.query_attributes, { ...requestData, ...responseHeaders }, false);
  // region Try to paginate with next page style
  if (ingestion.pagination_with_sub_page && isNotEmptyField(ingestion.pagination_with_sub_page_attribute_path)) {
    let url = toUrlString(await getValueFromPath(ingestion.pagination_with_sub_page_attribute_path, requestData));
    while (isNotEmptyField(url) && (maxResults === 0 || objects.length < maxResults)) {
      if (isStopped && await isStopped()) {
        logApp.info('> Sub query stopped: the feed is no longer running');
        aborted = true;
        break;
      }
      verifyIngestionUri(url);
      logApp.info(`> Sub query: ${url}`);
      await wait(100); // Wait 100 ms between 2 calls
      const { data: paginationData } = await subPageClient(url).request({
        method: ingestion.pagination_with_sub_page_query_verb ?? ingestion.verb,
        url,
        data: ingestion.body,
      });
      const paginationVariables = await buildQueryObject(ingestion.query_attributes, { ...paginationData, ...responseHeaders }, false);
      nextExecutionState = { ...nextExecutionState, ...paginationVariables };
      const maxObjects = maxResults === 0 ? 0 : maxResults - objects.length;
      const paginationObjects = await jsonMappingExecution(context, ingestionUser || SYSTEM_USER, paginationData, jsonMapperParsed, maxObjects);
      if (paginationObjects.length > 0) {
        objects = objects.concat(paginationObjects);
      }
      url = toUrlString(await getValueFromPath(ingestion.pagination_with_sub_page_attribute_path, paginationData));
    }
  }
  // endregion
  // In case of limitation, ensure to not return too many elements
  if (maxResults > 0) {
    objects = objects.slice(0, maxResults);
  }
  return { objects, variables, nextExecutionState, aborted };
};

export const findById = async (context: AuthContext, user: AuthUser, ingestionId: string) => {
  return storeLoadById<BasicStoreEntityIngestionJson>(context, user, ingestionId, ENTITY_TYPE_INGESTION_JSON);
};

export const findJsonIngestionPaginated = async (context: AuthContext, user: AuthUser, opts = {}) => {
  return pageEntitiesConnection<BasicStoreEntityIngestionJson>(context, user, [ENTITY_TYPE_INGESTION_JSON], opts);
};

export const findAllJsonIngestion = async (context: AuthContext, user: AuthUser, opts = {}) => {
  return fullEntitiesList<BasicStoreEntityIngestionJson>(context, user, [ENTITY_TYPE_INGESTION_JSON], opts);
};

export const findJsonMapperForIngestionById = (context: AuthContext, user: AuthUser, jsonMapperId: string) => {
  return storeLoadById<BasicStoreEntityJsonMapper>(context, user, jsonMapperId, ENTITY_TYPE_JSON_MAPPER);
};

export const deleteIngestionJson = async (context: AuthContext, user: AuthUser, ingestionId: string) => {
  const deleted = await deleteElementById<StoreEntityIngestionJson>(context, user, ingestionId, ENTITY_TYPE_INGESTION_JSON);
  await unregisterConnectorForIngestion(context, deleted.id);
  await redisDeleteIngestionLogHistory(deleted.internal_id);
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'delete',
    event_access: 'administration',
    message: `deletes json ingestion \`${deleted.name}\``,
    context_data: { id: ingestionId, entity_type: ENTITY_TYPE_INGESTION_JSON, input: deleted },
  });
  return ingestionId;
};

// Header values commonly carry credentials (Authorization, API keys, cookies):
// like authentication_value, sensitive ones are blanked in the export and must
// be set again at import time.
const SENSITIVE_HEADER_NAME = /authorization|token|key|secret|password|cookie|credential/i;
export const isSensitiveHeaderName = (name: string) => SENSITIVE_HEADER_NAME.test(name);
export const sanitizeExportedHeaders = (headers: { name: string; value: string }[] | undefined) => {
  return headers?.map((header) => (isSensitiveHeaderName(header.name) ? { ...header, value: '' } : header));
};

// A query attribute sends its default value as a header, a query parameter or in the body: a sensitive one is a credential too.
// A header name is matched like the headers, so that a missed secret never goes out in clear; a parameter or body name by its words
export const isSensitiveQueryAttribute = (attribute: { exposed?: string | null; to?: string | null }) => {
  if (!attribute.to) {
    return false;
  }
  return attribute.exposed === 'header' ? isSensitiveHeaderName(attribute.to) : isSensitiveParameterName(attribute.to);
};
export const sanitizeExportedQueryAttributes = <T extends { exposed?: string | null; to?: string | null; default?: string | null }>(attributes: T[] | undefined) => {
  return attributes?.map((attribute) => (isSensitiveQueryAttribute(attribute) ? { ...attribute, default: '' } : attribute));
};

const auditSafeJsonFeedValue = (key: string, value: unknown) => {
  if (key === 'headers' && Array.isArray(value)) {
    return sanitizeExportedHeaders(value);
  }
  if (key === 'query_attributes' && Array.isArray(value)) {
    return sanitizeExportedQueryAttributes(value);
  }
  return value;
};
const auditSafeJsonFeedInput = <T extends object>(input: T) => {
  return Object.fromEntries(Object.entries(input).map(([key, value]) => [key, auditSafeJsonFeedValue(key, value)])) as T;
};
const auditSafeJsonFeedEditInputs = (inputs: EditInput[]) => inputs.map((input) => ({ ...input, value: auditSafeJsonFeedValue(input.key, input.value) as EditInput['value'] }));

// Exports the feed configuration with the JSON mapper embedded (a JSON feed
// references its mapper, so the export must be self-contained). Credentials,
// user and markings are platform-specific and are set again at import time.
export const jsonFeedExport = async (context: AuthContext, user: AuthUser, ingestionJson: BasicStoreEntityIngestionJson) => {
  const jsonMapper = await findJsonMapperById(context, user, ingestionJson.json_mapper_id);
  const parsedRepresentations: JsonMapperRepresentation[] = JSON.parse(jsonMapper.representations);
  await convertRepresentationsIds(context, user, parsedRepresentations, 'internal');
  const {
    name,
    description,
    scheduling_period,
    uri,
    verb,
    body,
    pagination_with_sub_page,
    pagination_with_sub_page_attribute_path,
    pagination_with_sub_page_query_verb,
    headers,
    query_attributes,
    authentication_type,
    ssl_verify,
  } = ingestionJson;
  return JSON.stringify({
    openCTI_version: PLATFORM_VERSION,
    type: 'jsonFeeds',
    configuration: {
      name,
      description,
      scheduling_period,
      uri,
      verb,
      body,
      pagination_with_sub_page,
      pagination_with_sub_page_attribute_path,
      pagination_with_sub_page_query_verb,
      headers: sanitizeExportedHeaders(headers),
      query_attributes: sanitizeExportedQueryAttributes(query_attributes),
      authentication_type,
      authentication_value: '',
      ssl_verify,
      json_mapper: {
        name: jsonMapper.name,
        variables: jsonMapper.variables ? JSON.parse(jsonMapper.variables) : [],
        representations: parsedRepresentations,
      },
    },
  });
};

export const jsonFeedAddInputFromImport = async (context: AuthContext, user: AuthUser, file: Promise<FileHandle>) => {
  const parsedData = await extractContentFrom(file);

  // check platform version compatibility
  if (!isCompatibleVersionWithMinimal(parsedData.openCTI_version, MINIMAL_JSON_FEED_COMPATIBLE_VERSION)) {
    throw FunctionalError(
      `Invalid version of the platform. Please upgrade your OpenCTI. Minimal version required: ${MINIMAL_JSON_FEED_COMPATIBLE_VERSION}`,
      { reason: parsedData.openCTI_version },
    );
  }

  const { json_mapper: jsonMapperConfiguration, ...configuration } = parsedData.configuration;
  if (isEmptyField(jsonMapperConfiguration?.name)) {
    throw FunctionalError('Invalid JSON feed configuration: missing embedded JSON mapper', {});
  }

  // Reuse an existing mapper with the same name, otherwise create it from the
  // embedded configuration (this is why the import is a mutation).
  const sameNameOpts = {
    filters: {
      mode: FilterMode.And,
      filterGroups: [],
      filters: [{ key: ['name'], values: [jsonMapperConfiguration.name] }],
    },
  };
  const existingMappers = await fullEntitiesList<BasicStoreEntityJsonMapper>(context, user, [ENTITY_TYPE_JSON_MAPPER], sameNameOpts);
  const jsonMapper = existingMappers.length > 0
    ? existingMappers[0]
    : await createJsonMapperFromConfiguration(context, user, jsonMapperConfiguration);

  // A feed taken from a configuration bundle references its markings by standard id
  const markings = isConfigPresetFeedFile(parsedData, 'jsonFeeds')
    ? (await resolveFeedFileMarkings(context, configuration.markings)).map(({ internal_id }) => internal_id)
    : [];
  return {
    ...configuration,
    markings,
    jsonMapper: { id: jsonMapper.id, name: jsonMapper.name },
  };
};

export const addIngestionJson = async (context: AuthContext, user: AuthUser, input: IngestionJsonAddInput) => {
  verifyIngestionUri(input.uri);
  if (input.authentication_value) {
    verifyIngestionAuthenticationContent(input.authentication_type, input.authentication_value);
  }
  await validateIngestionExecutionIdentity(context, user, input.user_id);
  const inputToCreate = { ...input };
  if (inputToCreate.authentication_value) {
    inputToCreate.authentication_value = await encryptIngestionCredential(inputToCreate.authentication_value);
  }
  const { element, isCreation } = await createEntity(context, user, inputToCreate, ENTITY_TYPE_INGESTION_JSON, { complete: true });
  if (isCreation) {
    await registerConnectorForIngestion(context, {
      id: element.id,
      type: 'JSON',
      name: element.name,
      is_running: element.ingestion_running ?? false,
      connector_user_id: input.user_id,
    });
    await publishUserAction({
      user,
      event_type: 'mutation',
      event_scope: 'create',
      event_access: 'administration',
      message: `creates json ingestion \`${input.name}\``,
      context_data: { id: element.id, entity_type: ENTITY_TYPE_INGESTION_JSON, input: auditSafeJsonFeedInput(input) },
    });
  }
  return element;
};

export const editIngestionJson = async (context: AuthContext, user: AuthUser, id: string, input: IngestionJsonAddInput) => {
  if (input.uri) {
    verifyIngestionUri(input.uri);
  }
  await validateIngestionExecutionIdentity(context, user, input.user_id);
  let authenticationValue = input.authentication_value;
  if (authenticationValue && input.authentication_type) {
    const { authentication_value: encrypted_value } = await findById(context, user, id);
    const authentication_value = await decryptIngestionCredential(encrypted_value);
    verifyIngestionAuthenticationContent(input.authentication_type, authenticationValue);
    authenticationValue = addAuthenticationCredentials(
      authentication_value,
      authenticationValue,
      input.authentication_type,
    );
  }
  const encryptedAuthenticationValue = await encryptIngestionCredential(authenticationValue);

  const { element } = await patchAttribute<StoreEntityIngestionJson>(context, user, id, ENTITY_TYPE_INGESTION_JSON, {
    ...input,
    authentication_value: encryptedAuthenticationValue,
  });
  return element;
};

export const ingestionJsonEditField = async (context: AuthContext, user: AuthUser, ingestionId: string, input: EditInput[]) => {
  const uriField = input.find((editInput) => editInput.key === 'uri');
  if (uriField && uriField.value[0]) {
    verifyIngestionUri(uriField.value[0]);
  }
  const storedIngestion = await findById(context, user, ingestionId);
  await validateIngestionExecutionIdentityFromEditInputs(context, user, storedIngestion, input);

  const patchInput = [...input];

  if (input.some((editInput) => editInput.key === 'authentication_value')) {
    const { authentication_value: encrypted_value, authentication_type } = await findById(context, user, ingestionId);
    const authentication_value = await decryptIngestionCredential(encrypted_value);
    const authenticationValueField = input.find((editInput) => editInput.key === 'authentication_value');
    if (authenticationValueField?.value[0]) {
      verifyIngestionAuthenticationContent(authentication_type, authenticationValueField?.value[0]);
    }
    const updatedAuthenticationValue = addAuthenticationCredentials(
      authentication_value,
      authenticationValueField?.value[0],
      authentication_type,
    );
    const encryptedAuthenticationValue = await encryptIngestionCredential(updatedAuthenticationValue);

    const updatedInput = patchInput.map((editInput) => {
      if (editInput.key === 'authentication_value') {
        return {
          ...editInput,
          value: [encryptedAuthenticationValue],
        };
      }
      return editInput;
    });

    patchInput.splice(0, patchInput.length, ...updatedInput);
  }

  // Reset `authentication_value` on `authentication_type` change
  if (input.some((editInput) => editInput.key === 'authentication_type')) {
    const resetAuthenticationValue: EditInput = {
      key: 'authentication_value',
      value: [''],
    };
    patchInput.push(resetAuthenticationValue);
  }

  const { element } = await updateAttribute<StoreEntityIngestionJson>(context, user, ingestionId, ENTITY_TYPE_INGESTION_JSON, patchInput);
  await registerConnectorForIngestion(context, {
    id: element.id,
    type: 'JSON',
    name: element.name,
    is_running: element.ingestion_running ?? false,
    connector_user_id: element.user_id,
  });
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `updates \`${input.map((i) => i.key).join(', ')}\` for json ingestion \`${element.name}\``,
    context_data: { id: ingestionId, entity_type: ENTITY_TYPE_INGESTION_JSON, input: auditSafeJsonFeedEditInputs(input) },
  });

  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, element, user);
};

export const patchJsonIngestion = async (context: AuthContext, user: AuthUser, id: string, patch: object) => {
  const patched = await patchAttribute(context, user, id, ENTITY_TYPE_INGESTION_JSON, patch);
  return patched.element;
};

export const ingestionJsonResetState = async (context: AuthContext, user: AuthUser, ingestionId: string) => {
  // Resetting the state replays the source under the ingestion identity, which must stay within the editing user rights.
  const storedIngestion = await findById(context, user, ingestionId);
  await validateStoredIngestionExecutionIdentity(context, user, storedIngestion);
  await patchJsonIngestion(context, user, ingestionId, { ingestion_json_state: null });
  const ingestion = await findById(context, user, ingestionId);
  const connectorId = connectorIdFromIngestId(ingestion.id);
  await patchAttribute(context, SYSTEM_USER, connectorId, ENTITY_TYPE_CONNECTOR, { connector_state: null });
  await publishUserAction({
    user,
    event_type: 'mutation',
    event_scope: 'update',
    event_access: 'administration',
    message: `reset state of json ingestion ${ingestion.name}`,
    context_data: { id: ingestionId, entity_type: ENTITY_TYPE_INGESTION_JSON, input: ingestion },
  });
  return notify(BUS_TOPICS[ABSTRACT_INTERNAL_OBJECT].EDIT_TOPIC, ingestion, user);
};

export const testJsonIngestionMapping = async (context: AuthContext, user: AuthUser, input: IngestionJsonAddInput): Promise<JsonMapperTestResult> => {
  verifyIngestionUri(input.uri);
  if (input.authentication_value) {
    verifyIngestionAuthenticationContent(input.authentication_type, input.authentication_value);
  }
  const inputToTest = {
    ...input,
    authentication_value: input.authentication_value ? await encryptIngestionCredential(input.authentication_value) : input.authentication_value,
  } as BasicStoreEntityIngestionJson;
  const { objects, nextExecutionState } = await runFeedTest(user, () => executeJsonQuery(context, inputToTest, { maxResults: 50 }));
  return {
    objects: JSON.stringify(objects, null, 2),
    nbRelationships: objects.filter((object: StixObject) => object.type === 'relationship').length,
    nbEntities: objects.filter((object: StixObject) => object.type !== 'relationship').length,
    state: JSON.stringify(nextExecutionState),
  };
};
