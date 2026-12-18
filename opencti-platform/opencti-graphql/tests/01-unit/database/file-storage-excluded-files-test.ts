import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../src/database/raw-file-storage', () => ({
  rawCopyFile: vi.fn(),
  downloadFileWithoutLogging: vi.fn(),
  getFileSize: vi.fn(),
  deleteFileFromStorage: vi.fn(),
  rawListObjects: vi.fn(),
  rawUpload: vi.fn(),
}));
vi.mock('../../../src/modules/internal/document/document-domain', () => ({
  indexFileToDocument: vi.fn(),
  allFilesForPaths: vi.fn(),
  deleteDocumentIndex: vi.fn(),
  findById: vi.fn(),
}));
vi.mock('../../../src/lock/master-lock', () => ({
  lockResources: vi.fn(),
}));
vi.mock('../../../src/modules/connector/connector-domain', () => ({
  connectorsForImport: vi.fn(),
}));

// The excluded files are read once, when the module loads: each case loads it again with its own environment
const loadFileStorage = async (env: Record<string, string>) => {
  Object.keys(process.env).filter((name) => /^(s3|minio)__/i.test(name)).forEach((name) => vi.stubEnv(name, undefined));
  Object.entries(env).forEach(([name, value]) => vi.stubEnv(name, value));
  vi.resetModules();
  return import('../../../src/database/file-storage');
};

describe('Excluded files of the object storage', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('should exclude the default file without configuration', async () => {
    const { isFileObjectExcluded } = await loadFileStorage({});
    expect(isFileObjectExcluded('import/global/.DS_Store')).toBe(true);
    expect(isFileObjectExcluded('import/global/report.pdf')).toBe(false);
  });
  it('should read the former minio name', async () => {
    const { isFileObjectExcluded } = await loadFileStorage({ MINIO__EXCLUDED_FILES: '["legacy.bin"]' });
    expect(isFileObjectExcluded('import/global/legacy.bin')).toBe(true);
    expect(isFileObjectExcluded('import/global/.DS_Store')).toBe(false);
  });
  it('should read the s3 name', async () => {
    const { isFileObjectExcluded } = await loadFileStorage({ S3__EXCLUDED_FILES: '["new.bin"]' });
    expect(isFileObjectExcluded('import/global/new.bin')).toBe(true);
  });
  it('should prefer the s3 name when both are set in the environment', async () => {
    const { isFileObjectExcluded } = await loadFileStorage({ S3__EXCLUDED_FILES: '["new.bin"]', MINIO__EXCLUDED_FILES: '["legacy.bin"]' });
    expect(isFileObjectExcluded('import/global/new.bin')).toBe(true);
    expect(isFileObjectExcluded('import/global/legacy.bin')).toBe(false);
  });
});
