import gql from 'graphql-tag';
import { queryAsAdmin } from './testQueryHelper';

// The preview of a file as the wizard gets it: started again (restart), followed until it ends, then read with the fields asked.
// A run that fails answers its reason as an error, the way a refused request does.

const START_MUTATION = gql`
  mutation ConfigPresetTestPreviewStart($file_id: ID!) {
    configPresetImportPreviewStart(file_id: $file_id, restart: true) { run_id status error_reason error_message }
  }
`;
const RUN_QUERY = gql`
  query ConfigPresetTestPreviewRun($file_id: ID!) { configPresetImportRun(file_id: $file_id, kind: PREVIEW) { run_id status error_reason error_message } }
`;

interface PreviewRun {
  run_id: string;
  status: string;
  error_reason: string | null;
  error_message: string | null;
}

export interface ConfigPresetTestPreview {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  preview?: any;
  errors?: readonly { message: string; extensions?: Record<string, any> }[];
}

const POLL_MS = 100;
const TIMEOUT_MS = 60_000;

export const previewConfigPresetAsAdmin = async (fileId: string, fields: string): Promise<ConfigPresetTestPreview> => {
  const started = await queryAsAdmin({ query: START_MUTATION, variables: { file_id: fileId } });
  if (started.errors) {
    return { errors: started.errors };
  }
  let run: PreviewRun | null = started.data?.configPresetImportPreviewStart;
  const deadline = Date.now() + TIMEOUT_MS;
  while (run?.status === 'RUNNING' && Date.now() < deadline) {
    await new Promise((resolve) => {
      setTimeout(resolve, POLL_MS);
    });
    run = (await queryAsAdmin({ query: RUN_QUERY, variables: { file_id: fileId } })).data?.configPresetImportRun ?? null;
  }
  if (run?.status !== 'DONE') {
    return { errors: [{ message: run?.error_message ?? `The preview ended as ${run?.status ?? 'gone'}`, extensions: { data: { reason: run?.error_reason } } }] };
  }
  const resultQuery = gql`
    query ConfigPresetTestPreviewResult($file_id: ID!, $run_id: ID!) { configPresetImportPreviewResult(file_id: $file_id, run_id: $run_id) { ${fields} } }
  `;
  const result = await queryAsAdmin({ query: resultQuery, variables: { file_id: fileId, run_id: run.run_id } });
  return { preview: result.data?.configPresetImportPreviewResult, errors: result.errors };
};
