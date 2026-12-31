import { readdir, readFile } from 'node:fs/promises';
import path from 'node:path';

const LISTED_KEYS_PER_FILE = 5;

/**
 * Order of the keys in the translation files: alphabetical, ignoring case, whatever the machine locale.
 */
export const compareTranslationKeys = (a: string, b: string) => a.toLowerCase().localeCompare(b.toLowerCase(), 'en');

/**
 * Returns a message if the file is not readable JSON or has unordered keys.
 */
const checkTranslationFile = async (filePath: string) => {
  let keys: string[];
  try {
    keys = Object.keys(JSON.parse(await readFile(filePath, 'utf8')));
  } catch (error) {
    return `${filePath}: ${error instanceof Error ? error.message : String(error)}`;
  }

  const misplaced = keys.flatMap((key, index) => (
    index > 0 && compareTranslationKeys(keys[index - 1], key) > 0
      ? [`  "${key}" should come before "${keys[index - 1]}"`]
      : []
  ));

  if (misplaced.length === 0) {
    return null;
  }

  return [
    `${filePath}: ${misplaced.length} misplaced keys`,
    ...misplaced.slice(0, LISTED_KEYS_PER_FILE),
  ].join('\n');
};

/**
 * Returns a message if the directory has no translation file to check, else the messages of its files.
 */
const checkTranslationDirectory = async (directory: string) => {
  let files: string[];
  try {
    files = (await readdir(directory)).filter((file) => file.endsWith('.json')).sort();
  } catch (error) {
    return [`${directory}: ${error instanceof Error ? error.message : String(error)}`];
  }

  if (files.length === 0) {
    return [`${directory}: no translation file found`];
  }

  const messages = await Promise.all(files.map((file) => checkTranslationFile(path.join(directory, file))));

  return messages.filter((message) => message !== null);
};

/**
 * Checks the key order of every translation file, returning one message per failure.
 */
export const checkTranslationDirectories = async (directories: string[]) => {
  const messages = await Promise.all(directories.map(checkTranslationDirectory));

  return messages.flat();
};
