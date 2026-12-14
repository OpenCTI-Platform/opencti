import { Readable } from 'node:stream';
import mime from 'mime-types';
import { logApp } from '../config/conf';
import { FunctionalError } from '../config/errors';
import { loadFile, uploadToStorage } from './file-storage';
import { getDraftFilePrefix } from './draft-utils';
import { getDraftContext } from '../utils/draftContext';
import { getFileContent } from './raw-file-storage';
import { isFileRefusal } from './middlewareStixFiles';
import {
  ALLOWED_EMBEDDED_IMAGE_MIME_TYPES,
  type CollectedMarkdownDataUriImage,
  buildDataUriImage,
  collectDataUriImagesFromMarkdown,
  DEFAULT_MAX_EMBEDDED_IMAGE_SIZE_BYTES,
  DEFAULT_MAX_TOTAL_EMBEDDED_IMAGE_SIZE_BYTES,
  encodeEmbeddedStoragePathForMarkdownUrl,
  extractMarkdownImageReferences,
  isEmbeddedStoragePathContained,
  resolveEmbeddedStoragePathWithContext,
  rewriteMarkdownImageUrls,
  stripDraftFilePrefix,
} from './markdown-embedded-images';
import { UPDATE_OPERATION_REMOVE, wait } from './utils';
import type { AuthContext, AuthUser } from '../types/user';
import type { BasicStoreBase } from '../types/store';
import type { EditInput } from '../generated/graphql';
import type { InternalEditInput } from '../types/store';

export const MARKDOWN_FIELD_KEYS = ['description', 'x_opencti_description', 'content'];
const TEMP_IMAGE_TOKEN_REGEX = /([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})/;
const EMBEDDED_IMAGE_EXPORT_FETCH_ATTEMPTS = 5;
const EMBEDDED_IMAGE_EXPORT_FETCH_BASE_BACKOFF_MS = 200;
const EMBEDDED_IMAGE_EXPORT_FETCH_BACKOFF_MULTIPLIER = 2;
const EMBEDDED_IMAGE_EXPORT_FETCH_MAX_BACKOFF_MS = 1500;
const ALLOWED_EMBEDDED_IMAGE_MIME_TYPES_SET = new Set(ALLOWED_EMBEDDED_IMAGE_MIME_TYPES);
const MAX_EMBEDDED_IMAGE_BASENAME_LENGTH = 120;

const visitObjectGraph = (
  node: unknown,
  seen: Set<object>,
  visitor: (valueByKey: Record<string, unknown>) => void,
): void => {
  if (!node || typeof node !== 'object') {
    return;
  }
  if (seen.has(node as object)) {
    return;
  }
  seen.add(node as object);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      visitObjectGraph(node[i], seen, visitor);
    }
    return;
  }

  const valueByKey = node as Record<string, unknown>;
  visitor(valueByKey);

  const values = Object.values(valueByKey);
  for (let i = 0; i < values.length; i += 1) {
    visitObjectGraph(values[i], seen, visitor);
  }
};

const visitObjectGraphAsync = async (
  node: unknown,
  seen: Set<object>,
  visitor: (valueByKey: Record<string, unknown>) => Promise<void>,
): Promise<void> => {
  if (!node || typeof node !== 'object') {
    return;
  }
  if (seen.has(node as object)) {
    return;
  }
  seen.add(node as object);

  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      await visitObjectGraphAsync(node[i], seen, visitor);
    }
    return;
  }

  const valueByKey = node as Record<string, unknown>;
  await visitor(valueByKey);

  const values = Object.values(valueByKey);
  for (let i = 0; i < values.length; i += 1) {
    await visitObjectGraphAsync(values[i], seen, visitor);
  }
};

const sanitizeEmbeddedMarkdownImageBaseName = (rawName: string): string | undefined => {
  const trimmed = rawName.trim();
  if (!trimmed) {
    return undefined;
  }

  const pathLeaf = trimmed.split(/[\\/]/).pop() ?? trimmed;
  const withoutExtension = pathLeaf.replace(/\.[^./\\\s]{1,10}$/u, '');
  const normalized = withoutExtension
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[-._]+|[-._]+$/g, '');

  if (!normalized) {
    return undefined;
  }

  return normalized.slice(0, MAX_EMBEDDED_IMAGE_BASENAME_LENGTH);
};

const getEmbeddedMarkdownImageBaseName = (image: CollectedMarkdownDataUriImage): string => {
  for (let i = 0; i < image.occurrences.length; i += 1) {
    const occurrence = image.occurrences[i];
    const titleCandidate = sanitizeEmbeddedMarkdownImageBaseName(occurrence.title ?? '');
    if (titleCandidate) {
      return titleCandidate;
    }
    const altTextCandidate = sanitizeEmbeddedMarkdownImageBaseName(occurrence.altText);
    if (altTextCandidate) {
      return altTextCandidate;
    }
  }
  return `markdown-image-${image.dedupeKey.slice(0, 8)}`;
};

const buildEmbeddedMarkdownImageFilename = (
  image: CollectedMarkdownDataUriImage,
  usedLowercaseFilenames: Set<string>,
): string => {
  const extension = mime.extension(image.mimeType) || 'bin';
  const baseName = getEmbeddedMarkdownImageBaseName(image);

  let suffix = 1;
  let fileName = `${baseName}.${extension}`;
  while (usedLowercaseFilenames.has(fileName.toLowerCase())) {
    suffix += 1;
    fileName = `${baseName}-${suffix}.${extension}`;
  }
  usedLowercaseFilenames.add(fileName.toLowerCase());
  return fileName;
};

export type RewriteEmbeddedDataUriOptions = {
  entityType: string;
  entityId: string;
  entity: BasicStoreBase;
  fileMarkings: string[];
};

export type ResolveEmbeddedImagesForExportOptions = {
  entityType: string;
  entityId: string;
};

const extractTempTokenFromImageUrl = (imageUrl: string): string | null => {
  const match = TEMP_IMAGE_TOKEN_REGEX.exec(imageUrl);
  return match ? match[1] : null;
};

export const collectTempImageTokensFromDescriptionFields = (payload: unknown): string[] => {
  const tokens: string[] = [];
  const seenNodes = new Set<object>();
  const seenTokens = new Set<string>();

  const addTokensFromMarkdown = (markdown: string) => {
    const references = extractMarkdownImageReferences(markdown);
    for (let i = 0; i < references.length; i += 1) {
      const token = extractTempTokenFromImageUrl(references[i].url);
      if (!token || seenTokens.has(token)) {
        continue;
      }
      seenTokens.add(token);
      tokens.push(token);
    }
  };

  visitObjectGraph(payload, seenNodes, (valueByKey) => {
    for (let i = 0; i < MARKDOWN_FIELD_KEYS.length; i += 1) {
      const markdownField = MARKDOWN_FIELD_KEYS[i];
      const fieldValue = valueByKey[markdownField];
      if (typeof fieldValue === 'string') {
        addTokensFromMarkdown(fieldValue);
      }
    }
  });
  return tokens;
};

export const rewriteTempImageTokensInDescriptions = (
  payload: unknown,
  tokenToUrl: Map<string, string>,
): void => {
  const seen = new Set<object>();

  const rewriteMarkdown = (markdown: string): string => {
    const { markdown: rewritten } = rewriteMarkdownImageUrls(markdown, (reference) => {
      const token = extractTempTokenFromImageUrl(reference.url);
      if (!token) {
        return undefined;
      }
      return tokenToUrl.get(token);
    });
    return rewritten;
  };

  visitObjectGraph(payload, seen, (valueByKey) => {
    for (let i = 0; i < MARKDOWN_FIELD_KEYS.length; i += 1) {
      const markdownField = MARKDOWN_FIELD_KEYS[i];
      const fieldValue = valueByKey[markdownField];
      if (typeof fieldValue === 'string') {
        valueByKey[markdownField] = rewriteMarkdown(fieldValue);
      }
    }
  });
};

export const rewriteEmbeddedDataUriImagesInDescriptions = async (
  context: AuthContext,
  user: AuthUser,
  payload: unknown,
  options: RewriteEmbeddedDataUriOptions,
): Promise<void> => {
  const allowedMimeTypes = new Set(ALLOWED_EMBEDDED_IMAGE_MIME_TYPES);
  const uploadedUriByDedupeKey = new Map<string, string>();
  const usedLowercaseFilenames = new Set<string>();
  const seen = new Set<object>();
  let totalDataUriSizeBytes = 0;

  const rewriteMarkdownDataUris = async (markdown: string): Promise<string> => {
    if (!markdown.includes('data:')) {
      return markdown;
    }

    const collected = collectDataUriImagesFromMarkdown(markdown, {
      allowedMimeTypes: ALLOWED_EMBEDDED_IMAGE_MIME_TYPES,
      maxImageSizeBytes: DEFAULT_MAX_EMBEDDED_IMAGE_SIZE_BYTES,
      maxTotalSizeBytes: DEFAULT_MAX_TOTAL_EMBEDDED_IMAGE_SIZE_BYTES,
      currentTotalSizeBytes: totalDataUriSizeBytes,
    });

    if (collected.totalImagesDetected === 0) {
      return markdown;
    }

    const replacementByDataUri = new Map<string, string>();
    for (let i = 0; i < collected.images.length; i += 1) {
      const image = collected.images[i];
      let replacementUri = uploadedUriByDedupeKey.get(image.dedupeKey);

      if (!replacementUri) {
        if (!allowedMimeTypes.has(image.mimeType as typeof ALLOWED_EMBEDDED_IMAGE_MIME_TYPES[number])) {
          throw FunctionalError('Unsupported markdown embedded image mime type', {
            mimeType: image.mimeType,
            entityType: options.entityType,
            entityId: options.entityId,
          });
        }

        const fileName = buildEmbeddedMarkdownImageFilename(image, usedLowercaseFilenames);
        const fileUpload = {
          createReadStream: () => Readable.from(image.bytes),
          filename: fileName,
          mimeType: image.mimeType,
        };

        const uploadPath = `embedded/${options.entityType}/${options.entityId}`;

        const { upload: uploadedFile } = await uploadToStorage(
          context,
          user,
          uploadPath,
          fileUpload,
          {
            entity: options.entity,
            // The image keeps its own markings in addition to the ones of the entity
            file_markings: Array.from(new Set([...options.fileMarkings, ...image.fileMarkings])),
            noTriggerImport: true,
            meta: { mimetype: image.mimeType },
          },
        );
        replacementUri = `embedded/${encodeEmbeddedStoragePathForMarkdownUrl(uploadedFile.name)}`;
        uploadedUriByDedupeKey.set(image.dedupeKey, replacementUri);
      }
      for (let j = 0; j < image.occurrences.length; j += 1) {
        replacementByDataUri.set(image.occurrences[j].url, replacementUri);
      }
    }

    totalDataUriSizeBytes += collected.totalSizeBytes;
    const { markdown: rewrittenMarkdown } = rewriteMarkdownImageUrls(markdown, (reference) => {
      return replacementByDataUri.get(reference.url);
    });
    return rewrittenMarkdown;
  };

  try {
    await visitObjectGraphAsync(payload, seen, async (valueByKey) => {
      for (let i = 0; i < MARKDOWN_FIELD_KEYS.length; i += 1) {
        const key = MARKDOWN_FIELD_KEYS[i];
        const value = valueByKey[key];

        if (typeof value === 'string') {
          valueByKey[key] = await rewriteMarkdownDataUris(value);
        }
      }
    });
  } catch (error) {
    throw FunctionalError('Failed to process markdown embedded images in descriptions', {
      entityType: options.entityType,
      entityId: options.entityId,
      cause: error,
    });
  }
};

export const rewriteEmbeddedDataUriImagesInUpdateInputs = async (
  context: AuthContext,
  user: AuthUser,
  updates: EditInput[],
  options: RewriteEmbeddedDataUriOptions,
): Promise<void> => {
  const payloadByKey = new Map<string, unknown>();

  for (let i = 0; i < updates.length; i += 1) {
    const updateInput = updates[i];
    const { key, value, operation } = updateInput;
    if (!MARKDOWN_FIELD_KEYS.includes(key)) {
      continue;
    }
    if (operation === UPDATE_OPERATION_REMOVE || !Array.isArray(value) || value.length === 0) {
      continue;
    }
    if (typeof value[0] === 'string') {
      payloadByKey.set(key, value[0]);
    }
  }

  if (payloadByKey.size === 0) {
    return;
  }

  const payload = Object.fromEntries(payloadByKey.entries());
  await rewriteEmbeddedDataUriImagesInDescriptions(context, user, payload, options);

  for (let i = 0; i < updates.length; i += 1) {
    const updateInput = updates[i];
    if (!MARKDOWN_FIELD_KEYS.includes(updateInput.key)) {
      continue;
    }
    const rewrittenValue = payloadByKey.has(updateInput.key)
      ? (payload as Record<string, unknown>)[updateInput.key]
      : undefined;
    if (typeof rewrittenValue === 'string') {
      updateInput.value = [rewrittenValue];
    }
  }
};

const resolveEmbeddedImageDataUriForExport = async (
  context: AuthContext,
  user: AuthUser,
  storagePath: string,
  mimeType: string,
  fetchAttempts: number,
): Promise<string | null> => {
  let fileKey: string | undefined;
  let fileMarkings: string[] = [];

  for (let attempt = 1; attempt <= fetchAttempts; attempt += 1) {
    let fetchError: unknown;
    try {
      if (!fileKey) {
        // loadFile resolves the draft-prefixed document itself: the content is read from the key of the document it returned.
        // A refusal ends the lookup, any other error (database, cache...) is retried like a storage error.
        const readableFile = await loadFile(context, user, storagePath);
        if (!readableFile) {
          return null;
        }
        fileKey = readableFile.id;
        fileMarkings = readableFile.metaData?.file_markings ?? [];
      }
      const base64Data = await getFileContent(fileKey, 'base64');
      if (base64Data) {
        // The markings of the file travel with the image, so that they are kept when the image is stored again
        return buildDataUriImage(mimeType, base64Data, fileMarkings);
      }
    } catch (error) {
      if (!fileKey && isFileRefusal(error)) {
        return null;
      }
      fetchError = error;
    }

    const backoffMs = Math.min(
      EMBEDDED_IMAGE_EXPORT_FETCH_MAX_BACKOFF_MS,
      EMBEDDED_IMAGE_EXPORT_FETCH_BASE_BACKOFF_MS * (EMBEDDED_IMAGE_EXPORT_FETCH_BACKOFF_MULTIPLIER ** (attempt - 1)),
    );
    if (attempt < fetchAttempts) {
      if (fetchError) {
        logApp.warn('[OPENCTI] Embedded markdown image fetch failed, retrying', {
          storagePath,
          fileKey,
          attempt,
          attempts: fetchAttempts,
          backoffMs,
          cause: fetchError,
        });
      }
      if (backoffMs > 0) {
        await wait(backoffMs);
      }
    } else if (fetchError) {
      logApp.error('[OPENCTI] Unable to fetch embedded markdown image during STIX export', {
        storagePath,
        fileKey,
        attempt,
        attempts: fetchAttempts,
        cause: fetchError,
      });
    } else {
      logApp.error('[OPENCTI] Embedded markdown image content is empty during STIX export after retries', {
        storagePath,
        fileKey,
        attempt,
        attempts: fetchAttempts,
      });
    }
  }

  return null;
};

const resolveEmbeddedImagesInMarkdownDescriptionForExport = async (
  context: AuthContext,
  user: AuthUser,
  markdown: string,
  options: ResolveEmbeddedImagesForExportOptions,
): Promise<string> => {
  const embeddedReferences = extractMarkdownImageReferences(markdown)
    .filter((reference) => reference.isEmbeddedStorage && reference.embeddedStoragePath);

  if (embeddedReferences.length === 0) {
    return markdown;
  }

  const uniqueStoragePaths = Array.from(new Set(embeddedReferences.map((reference) => {
    return resolveEmbeddedStoragePathWithContext(reference.embeddedStoragePath as string, {
      entityType: options.entityType,
      entityId: options.entityId,
    });
  })));
  const uriByStoragePath = new Map<string, string | null>();

  for (let i = 0; i < uniqueStoragePaths.length; i += 1) {
    const storagePath = uniqueStoragePaths[i];
    // A draft-prefixed URL is accepted only for the current draft: the prefix is dropped for the containment check
    const draftId = getDraftContext(context, user);
    const currentDraftPrefix = draftId ? getDraftFilePrefix(draftId) : null;
    const isDraftPrefixed = stripDraftFilePrefix(storagePath) !== storagePath;
    const isContained = isEmbeddedStoragePathContained(storagePath, {})
      && (!isDraftPrefixed || (currentDraftPrefix !== null && storagePath.startsWith(currentDraftPrefix)))
      && isEmbeddedStoragePathContained(stripDraftFilePrefix(storagePath), { entityType: options.entityType, entityId: options.entityId });
    if (!isContained) {
      logApp.warn('[OPENCTI] Embedded markdown image path outside the entity prefix, keeping original URI', {
        storagePath,
      });
      uriByStoragePath.set(storagePath, null);
      continue;
    }
    const detectedMime = mime.lookup(storagePath);
    if (!detectedMime || !ALLOWED_EMBEDDED_IMAGE_MIME_TYPES_SET.has(detectedMime as typeof ALLOWED_EMBEDDED_IMAGE_MIME_TYPES[number])) {
      logApp.warn('[OPENCTI] Unsupported embedded markdown image mime type during STIX export, keeping original URI', {
        storagePath,
        mimeType: detectedMime || null,
      });
      uriByStoragePath.set(storagePath, null);
      continue;
    }

    const dataUri = await resolveEmbeddedImageDataUriForExport(
      context,
      user,
      storagePath,
      detectedMime as string,
      EMBEDDED_IMAGE_EXPORT_FETCH_ATTEMPTS,
    );
    if (!dataUri) {
      logApp.warn('[OPENCTI] Unable to resolve embedded markdown image during STIX export after retries, keeping original URI', {
        storagePath,
        attempts: EMBEDDED_IMAGE_EXPORT_FETCH_ATTEMPTS,
      });
      uriByStoragePath.set(storagePath, null);
      continue;
    }

    uriByStoragePath.set(storagePath, dataUri);
  }

  const { markdown: rewrittenMarkdown } = rewriteMarkdownImageUrls(markdown, (reference) => {
    if (!reference.embeddedStoragePath) {
      return undefined;
    }
    const resolvedStoragePath = resolveEmbeddedStoragePathWithContext(reference.embeddedStoragePath, {
      entityType: options.entityType,
      entityId: options.entityId,
    });
    const resolvedUri = uriByStoragePath.get(resolvedStoragePath);
    return resolvedUri ?? undefined;
  });

  return rewrittenMarkdown;
};

export const resolveEmbeddedImagesInDescriptionFieldsForExport = async <T extends object>(
  context: AuthContext,
  user: AuthUser,
  payload: T,
  options: ResolveEmbeddedImagesForExportOptions,
): Promise<T> => {
  const hasEmbeddedStorageRef = (s: string) => extractMarkdownImageReferences(s).some((reference) => reference.isEmbeddedStorage);
  const payloadByKey = payload as Record<string, unknown>;
  const nextPayload = { ...payload } as T;
  const nextPayloadByKey = nextPayload as Record<string, unknown>;

  for (let i = 0; i < MARKDOWN_FIELD_KEYS.length; i += 1) {
    const key = MARKDOWN_FIELD_KEYS[i];
    const value = payloadByKey[key];
    if (typeof value === 'string' && hasEmbeddedStorageRef(value)) {
      nextPayloadByKey[key] = await resolveEmbeddedImagesInMarkdownDescriptionForExport(context, user, value, options);
    }
  }

  return nextPayload;
};

export const rewriteMarkdownPatchUpdatesForExport = async (
  context: AuthContext,
  user: AuthUser,
  updates: InternalEditInput[],
  options: ResolveEmbeddedImagesForExportOptions,
): Promise<InternalEditInput[]> => {
  const rewrittenPatches = [];

  for (let i = 0; i < updates.length; i += 1) {
    const patch = updates[i];
    if (!MARKDOWN_FIELD_KEYS.includes(patch.key) || !Array.isArray(patch.value) || patch.value.length === 0) {
      rewrittenPatches.push(patch);
      continue;
    }

    // Only markdown strings are rewritten; non-string patch values are kept as-is.
    const rewrittenValues = await Promise.all(patch.value.map(async (currentValue) => {
      if (typeof currentValue !== 'string') {
        return currentValue;
      }

      const rewrittenPayload = await resolveEmbeddedImagesInDescriptionFieldsForExport(
        context,
        user,
        { [patch.key]: currentValue },
        options,
      );

      const rewrittenMarkdown = rewrittenPayload[patch.key];

      return typeof rewrittenMarkdown === 'string' ? rewrittenMarkdown : currentValue;
    }));

    rewrittenPatches.push({
      ...patch,
      value: rewrittenValues,
    });
  }

  return rewrittenPatches;
};
