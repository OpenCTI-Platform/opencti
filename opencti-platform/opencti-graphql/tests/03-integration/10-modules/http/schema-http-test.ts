import { describe, expect, it } from 'vitest';
import { API_URI, generateBasicAuth } from '../../../utils/testQuery';
import { basePath } from '../../../../src/config/conf';

const SCHEMA_PATH = `${API_URI}${basePath}/schema`;

describe('schema HTTP integration', () => {
  it('should return 403 when unauthenticated', async () => {
    const res = await fetch(SCHEMA_PATH);
    expect(res.status).toBe(403);
  });

  it('should return the schema with a private cache header when authenticated', async () => {
    const res = await fetch(SCHEMA_PATH, {
      headers: {
        authorization: generateBasicAuth(),
      },
    });
    expect(res.status).toBe(200);
    // The response requires authentication: a shared cache must not store it
    expect(res.headers.get('cache-control')).toBe('private, max-age=3600');
    const body = await res.json() as { schema: string };
    expect(body.schema).toContain('type Query');
  });
});
