import { describe, expect, it } from 'vitest';
import { queryChatGpt, queryMistralAi } from '../../../src/database/ai-llm';

const user = { id: 'user-id' } as any;
const configurationError = {
  message: 'Incorrect AI configuration',
  extensions: { code: 'CONFIGURATION_ERROR', data: { http_status: 500 } },
};

// Without an AI token no client is built: asking the AI is a configuration problem of the platform.
describe('AI queries without an AI configuration', () => {
  it('should answer a configuration error for MistralAI', async () => {
    await expect(queryMistralAi(null, 'system', 'question', user)).rejects.toMatchObject(configurationError);
  });

  it('should answer a configuration error for OpenAI', async () => {
    await expect(queryChatGpt(null, 'developer', 'question', user)).rejects.toMatchObject(configurationError);
  });
});
