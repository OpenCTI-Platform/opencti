import { readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { compareTranslationKeys } from './translation-order.ts';

const sortJSONKeys = (json: Record<string, unknown>) => {
  const sortedKeys = Object.keys(json).sort(compareTranslationKeys);
  const sortedJSON: Record<string, unknown> = {};
  sortedKeys.forEach((key) => {
    sortedJSON[key] = json[key];
  });
  return sortedJSON;
};

const sortJSONFile = async (filePath: string) => {
  try {
    // Read JSON file
    const jsonData = JSON.parse(await readFile(filePath, 'utf8'));

    // Sort JSON keys
    const sortedJSON = sortJSONKeys(jsonData);

    // Write back to the file
    await writeFile(filePath, JSON.stringify(sortedJSON, null, 2));

    console.log(`JSON file "${filePath}" has been sorted successfully.`);
  } catch (err) {
    console.error(`Error sorting JSON file "${filePath}":`, err);
  }
};

const sortAllJSONFiles = async (dirPath: string) => {
  try {
    // Get list of files in directory
    const files = await readdir(dirPath);

    // Iterate through files
    files.forEach((file) => {
      const filePath = path.join(dirPath, file);

      // Skip if not a JSON file or if it's en.json
      if (!file.endsWith('.json')) {
        return;
      }

      // Sort JSON file
      sortJSONFile(filePath);
    });
  } catch (err) {
    console.error('Error reading directory:', err);
  }
};

await sortAllJSONFiles('lang/front');
await sortAllJSONFiles('lang/back');
