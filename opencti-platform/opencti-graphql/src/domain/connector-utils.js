import http from 'node:http';
import https from 'node:https';
import EventSource from 'eventsource';
import { UnsupportedError } from '../config/errors';
import { now } from '../utils/format';
import { isEmptyField } from '../database/utils';
import { getPlatformHttpProxyAgent, logApp, TLS_REJECT_UNAUTHORIZED } from '../config/conf';
import { buildDestinationLookup, checkUrlDestination } from '../utils/internal-destination';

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

// Without a proxy, the socket lookup checks every resolved address of the remote OpenCTI, redirects included
const buildSyncAgent = (eventSourceUri, ssl) => {
  const lookup = buildDestinationLookup(SYNC_FEATURE);
  return eventSourceUri.startsWith('https:') ? new https.Agent({ rejectUnauthorized: ssl, lookup }) : new http.Agent({ lookup });
};

export const testSync = async (context, user, sync) => {
  const eventSourceUri = createSyncHttpUri(sync, now(), true);
  const { token } = sync;
  const ssl = sync.ssl_verify ?? TLS_REJECT_UNAUTHORIZED;
  const proxyAgent = getPlatformHttpProxyAgent(eventSourceUri);
  // A host given as an IP address, or behind a proxy that resolves it, is not checked by the socket lookup
  try {
    await checkUrlDestination(new URL(eventSourceUri), SYNC_FEATURE, proxyAgent !== undefined);
  } catch (error) {
    throw UnsupportedError(`Cant connect to remote opencti, ${error.message}`);
  }
  return new Promise((resolve, reject) => {
    try {
      const eventSource = new EventSource(eventSourceUri, {
        rejectUnauthorized: ssl,
        headers: !isEmptyField(token) ? { authorization: `Bearer ${token}` } : undefined,
        agent: proxyAgent ?? buildSyncAgent(eventSourceUri, ssl),
      });
      eventSource.on('connected', (d) => {
        const { connectionId } = JSON.parse(d.data);
        if (connectionId) {
          eventSource.close();
          resolve('Connection success');
        } else {
          eventSource.close();
          reject(UnsupportedError('Server cant generate connection id'));
        }
      });
      eventSource.on('error', (e) => {
        eventSource.close();
        reject(UnsupportedError(`Cant connect to remote opencti, ${e.message}`));
      });
    } catch (_e) {
      reject(UnsupportedError('Cant connect to remote opencti, check your configuration'));
    }
  });
};
