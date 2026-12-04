import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { type GetObjectCommandOutput, S3Client, S3ServiceException } from '@aws-sdk/client-s3';
import { logApp } from '../../../src/config/conf';
import { downloadFile, getFileSize, initializeFileStorageClient } from '../../../src/database/raw-file-storage';

const user = { id: 'user-id' } as any;

// A storage that answers without the content, or fails to answer, is a platform failure: not an unsupported operation.
describe('raw file storage failures', () => {
  beforeAll(async () => {
    await initializeFileStorageClient();
  });

  beforeEach(() => {
    vi.spyOn(logApp, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should answer a filesystem error when a downloaded file has no body', async () => {
    vi.spyOn(S3Client.prototype, 'send').mockImplementation(async () => ({ $metadata: {} }) as GetObjectCommandOutput);
    await expect(downloadFile('import/global/file.pdf')).rejects.toMatchObject({
      message: 'File body is null or undefined',
      extensions: { code: 'FILESYSTEM_ERROR', data: { http_status: 500 } },
    });
  });

  it('should answer a filesystem error when the size of a file cannot be read', async () => {
    vi.spyOn(S3Client.prototype, 'send').mockImplementation(async () => {
      throw new S3ServiceException({ name: 'InternalError', $fault: 'server', $metadata: { httpStatusCode: 500 }, message: 'Storage failure' });
    });
    await expect(getFileSize(user, 'import/global/file.pdf')).rejects.toMatchObject({
      message: 'Load file from storage fail',
      extensions: { code: 'FILESYSTEM_ERROR' },
    });
  });
});
