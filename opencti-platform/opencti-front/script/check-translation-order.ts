import { checkTranslationDirectories } from './translation-order.ts';

const messages = await checkTranslationDirectories(['lang/front', 'lang/back']);

if (messages.length > 0) {
  messages.forEach((message) => console.error(message));
  console.error('Run "yarn sort-translation" to fix the order.');
  process.exitCode = 1;
}
