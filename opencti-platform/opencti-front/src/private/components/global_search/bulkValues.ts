import { splitIntoLines } from '../../../utils/String';

/** Values the bulk search page would look for in this text. */
export const bulkValues = (text: string) => [
  ...new Set(splitIntoLines(text).split('\n').map((value) => value.trim()).filter((value) => value.length > 1)),
];

/** A pasted list ("1.2.3.4, evil.com"), as opposed to a sentence with a comma in it. */
export const isValueList = (values: string[]) => values.length > 1 && values.every((value) => !/\s/.test(value));

/** Pasted lines as one line: a text field would glue them together. */
export const joinLines = (text: string) => text.split(/[\r\n]+/).map((line) => line.trim()).filter(Boolean).join(', ');
