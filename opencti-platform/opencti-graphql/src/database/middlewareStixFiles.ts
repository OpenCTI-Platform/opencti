import { loadFile } from './file-storage';
import { getFileContent } from './raw-file-storage';
import type { AuthContext, AuthUser } from '../types/user';

const STORAGE_GET_URI_PREFIX = '/storage/get/';

// On this branch loadFile refuses a missing or inaccessible file with a functional error carrying this message
const FILE_REFUSAL_MESSAGE = 'File not found or restricted';
export const isFileRefusal = (error: unknown): boolean => (error as { message?: string })?.message === FILE_REFUSAL_MESSAGE;

// Returns the file when the user can read it, undefined when it is missing or refused. Any other error is thrown.
export const loadReadableFile = async (context: AuthContext, user: AuthUser, filePath: string) => {
  try {
    return await loadFile(context, user, filePath);
  } catch (error) {
    if (isFileRefusal(error)) {
      return undefined;
    }
    throw error;
  }
};

// Attaches the content of the files the user can read. A file the user cannot read is dropped from the result.
export const resolveStixFilesContent = async <T extends { uri: string }>(
  context: AuthContext,
  user: AuthUser,
  stixFiles: T[],
): Promise<(T & { data?: string; no_trigger_import: boolean })[]> => {
  const resolvedFiles: (T & { data?: string; no_trigger_import: boolean })[] = [];
  for (let i = 0; i < stixFiles.length; i += 1) {
    const stixFile = stixFiles[i];
    const readableFile = await loadReadableFile(context, user, stixFile.uri.replace(STORAGE_GET_URI_PREFIX, ''));
    if (readableFile) {
      // The content is read from the key of the document the access check returned
      const data = await getFileContent(readableFile.id, 'base64');
      resolvedFiles.push({ ...stixFile, data, no_trigger_import: true });
    }
  }
  return resolvedFiles;
};
