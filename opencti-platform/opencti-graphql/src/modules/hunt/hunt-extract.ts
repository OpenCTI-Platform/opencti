import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreEntity } from '../../types/store';
import { storeLoadByIds, fullEntitiesThroughRelationsToList } from '../../database/middleware-loader';
import { ABSTRACT_STIX_CORE_OBJECT, ABSTRACT_STIX_CYBER_OBSERVABLE } from '../../schema/general';
import {
  ENTITY_DOMAIN_NAME,
  ENTITY_HASHED_OBSERVABLE_STIX_FILE,
  ENTITY_HOSTNAME,
  ENTITY_IPV4_ADDR,
  ENTITY_IPV6_ADDR,
  ENTITY_URL,
  isStixCyberObservable,
} from '../../schema/stixCyberObservable';
import { ENTITY_TYPE_INDICATOR } from '../indicator/indicator-types';
import { isStixDomainObjectContainer } from '../../schema/stixDomainObject';
import { RELATION_OBJECT } from '../../schema/stixRefRelationship';
import { extractObservablesFromIndicatorPattern } from '../../utils/syntax';
import { logApp } from '../../config/conf';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import type { HuntObservable, HuntObservableKind } from './hunt-types';

export const HUNT_MAX_OBSERVABLES = 1000;

const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const HEX_REGEX = /^[a-f0-9]+$/;
const HASH_KINDS: Record<string, HuntObservableKind> = { MD5: 'md5', 'SHA-1': 'sha1', 'SHA-256': 'sha256' };
const HASH_LENGTHS: Record<string, number> = { md5: 32, sha1: 40, sha256: 64 };

// A STIX object shape shared by stored observables and by observables read from an indicator pattern.
interface ObservableLike {
  type?: string;
  entity_type?: string;
  value?: string;
  hashes?: Record<string, string>;
}

const normalize = (kind: HuntObservableKind, raw: string): string | null => {
  const value = raw.trim();
  if (!value) return null;
  switch (kind) {
    case 'ipv4':
      return IPV4_REGEX.test(value) ? value : null; // CIDR ranges are not atomic values: left out in V1
    case 'ipv6':
      return value.includes(':') && !value.includes('/') ? value.toLowerCase() : null;
    case 'domain':
      return value.toLowerCase().replace(/\.$/, '');
    case 'url':
      return value;
    default: { // hashes
      const hash = value.toLowerCase();
      return HEX_REGEX.test(hash) && hash.length === HASH_LENGTHS[kind] ? hash : null;
    }
  }
};

// Turns one observable into the huntable values it carries: one for most types, up to three for a file.
export const huntableValuesOf = (observable: ObservableLike): Array<{ kind: HuntObservableKind; value: string }> => {
  const type = observable.entity_type ?? observable.type;
  const candidates: Array<{ kind: HuntObservableKind; value: string | undefined }> = [];
  switch (type) {
    case ENTITY_IPV4_ADDR:
      candidates.push({ kind: 'ipv4', value: observable.value });
      break;
    case ENTITY_IPV6_ADDR:
      candidates.push({ kind: 'ipv6', value: observable.value });
      break;
    case ENTITY_DOMAIN_NAME:
    case ENTITY_HOSTNAME:
      candidates.push({ kind: 'domain', value: observable.value });
      break;
    case ENTITY_URL:
      candidates.push({ kind: 'url', value: observable.value });
      break;
    case ENTITY_HASHED_OBSERVABLE_STIX_FILE:
      Object.entries(observable.hashes ?? {}).forEach(([algorithm, value]) => {
        const kind = HASH_KINDS[algorithm.toUpperCase()];
        if (kind) candidates.push({ kind, value });
      });
      break;
    default:
      break;
  }
  return candidates.flatMap(({ kind, value }) => {
    const normalized = value ? normalize(kind, value) : null;
    return normalized ? [{ kind, value: normalized }] : [];
  });
};

export const huntableValuesOfIndicator = (indicator: { pattern_type?: string; pattern?: string }) => {
  if (indicator.pattern_type !== 'stix' || !indicator.pattern) return [];
  try {
    return extractObservablesFromIndicatorPattern(indicator.pattern).flatMap((observable: ObservableLike) => huntableValuesOf(observable));
  } catch (err) {
    logApp.warn('[HUNT] Indicator pattern cannot be read', { cause: err });
    return [];
  }
};

// Deduplicates by kind and value, keeping the first entity a value was found in.
export const dedupeHuntObservables = (observables: HuntObservable[]): HuntObservable[] => {
  const seen = new Map<string, HuntObservable>();
  observables.forEach((observable) => {
    const key = `${observable.kind}:${observable.value}`;
    if (!seen.has(key)) seen.set(key, observable);
  });
  return Array.from(seen.values());
};

const valuesOfEntity = (entity: BasicStoreEntity): HuntObservable[] => {
  const values = entity.entity_type === ENTITY_TYPE_INDICATOR
    ? huntableValuesOfIndicator(entity as unknown as { pattern_type?: string; pattern?: string })
    : huntableValuesOf(entity as unknown as ObservableLike);
  const origin = { entity_id: entity.id, entity_type: entity.entity_type, entity_name: extractEntityRepresentativeName(entity) };
  return values.map((value) => ({ ...value, ...origin }));
};

// Resolves what a hunt was launched from into the values it will search. Observables and indicators give their
// own values; a container (report, grouping, case) gives the values of the observables and indicators it contains.
// Malware, campaigns or intrusion sets are not walked through in V1.
export const extractHuntObservables = async (context: AuthContext, user: AuthUser, inputIds: string[]) => {
  const inputs = await storeLoadByIds<BasicStoreEntity>(context, user, inputIds, ABSTRACT_STIX_CORE_OBJECT);
  const huntables: BasicStoreEntity[] = [];
  for (let i = 0; i < inputs.length; i += 1) {
    const input = inputs[i];
    if (input.entity_type === ENTITY_TYPE_INDICATOR || isStixCyberObservable(input.entity_type)) {
      huntables.push(input);
    } else if (isStixDomainObjectContainer(input.entity_type)) {
      const huntableTypes = [ENTITY_TYPE_INDICATOR, ABSTRACT_STIX_CYBER_OBSERVABLE];
      const contained = await fullEntitiesThroughRelationsToList<BasicStoreEntity>(context, user, input.id, RELATION_OBJECT, huntableTypes);
      huntables.push(...contained);
    }
  }
  // A value found both as an observable and in an indicator is credited to the indicator: it says more about why it is hunted.
  const indicatorsFirst = [...huntables].sort((a, b) => Number(b.entity_type === ENTITY_TYPE_INDICATOR) - Number(a.entity_type === ENTITY_TYPE_INDICATOR));
  return { inputs, observables: dedupeHuntObservables(indicatorsFirst.flatMap(valuesOfEntity)) };
};
