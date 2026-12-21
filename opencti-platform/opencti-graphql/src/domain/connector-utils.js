import { createParser } from 'eventsource-parser';
import { UnsupportedError } from '../config/errors';
import { now } from '../utils/format';
import { isEmptyField } from '../database/utils';
import { logApp } from '../config/conf';
import { getHttpClient } from '../utils/http-client';

// Feel free to migrate to typescript and move inside domain/connector.ts
export const httpBase = (baseUri) => (baseUri.endsWith('/') ? baseUri : `${baseUri}/`);

export const createSyncHttpUri = (sync, state, testMode) => {
  const { uri, stream_id: stream, no_dependencies: dep, listen_deletion: del } = sync;
  if (testMode) {
    logApp.debug(`[OPENCTI] Testing sync url with ${httpBase(uri)}stream/${stream}`);
    return `${httpBase(uri)}stream/${stream}`;
  }
  const from = isEmptyField(state) ? '0-0' : state;
  const recover = sync.recover ?? now();
  let streamUri = `${httpBase(uri)}stream/${stream}?from=${from}&listen-delete=${del}&no-dependencies=${dep}`;
  if (recover) {
    streamUri += `&recover=${recover}`;
  }
  return streamUri;
};

// The remote OpenCTI is a destination configured by users: internal networks are checked like the other synchronizer requests
const SYNC_FEATURE = 'Synchronizer';

// The shared HTTP client checks the remote OpenCTI, redirects included, and selects the proxy or direct agents
export const testSync = async (context, user, sync) => {
  const eventSourceUri = createSyncHttpUri(sync, now(), true);
  const { token } = sync;
  const headers = !isEmptyField(token) ? { authorization: `Bearer ${token}` } : undefined;
  const abortController = new AbortController();
  const streamClient = getHttpClient({ headers, rejectUnauthorized: sync.ssl_verify, responseType: 'stream', feature: SYNC_FEATURE });
  let connectedData;
  try {
    const response = await streamClient.get(eventSourceUri, { signal: abortController.signal });
    const parser = createParser({
      onEvent(event) {
        if (event.event === 'connected' && connectedData === undefined) {
          connectedData = event.data;
        }
      },
    });
    for await (const chunk of response.data) {
      parser.feed(chunk.toString());
      if (connectedData !== undefined) {
        break;
      }
    }
  } catch (error) {
    throw UnsupportedError(`Cant connect to remote opencti, ${error.message}`);
  } finally {
    abortController.abort();
  }
  if (connectedData === undefined) {
    throw UnsupportedError('Cant connect to remote opencti, check your configuration');
  }
  const { connectionId } = JSON.parse(connectedData);
  if (!connectionId) {
    throw UnsupportedError('Server cant generate connection id');
  }
  return 'Connection success';
};
