import { describe, expect, it, vi } from 'vitest';
import { verifyIngestionRedirect } from '../../../../src/modules/ingestion/ingestion-common';

vi.mock('../../../../src/config/uriDenyList', () => ({ uriDenyList: () => ['*.denied.example'] }));

describe('Ingestion redirect deny list', () => {
  it('should reject a redirect to a denied URI', () => {
    expect(() => verifyIngestionRedirect({ href: 'http://feed.denied.example/rss' })).toThrow('This URI is not allowed for ingestion.');
  });

  it('should accept a redirect to another URI', () => {
    expect(() => verifyIngestionRedirect({ href: 'https://mirror.example.com/rss' })).not.toThrow();
  });
});
