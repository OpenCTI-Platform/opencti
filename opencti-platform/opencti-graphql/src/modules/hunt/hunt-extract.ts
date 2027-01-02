import type { AuthContext, AuthUser } from '../../types/user';
import type { BasicStoreEntity, BasicStoreRelation } from '../../types/store';
import { storeLoadByIds, fullEntitiesThroughRelationsToList, fullRelationsList } from '../../database/middleware-loader';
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
import { ENTITY_TYPE_ATTACK_PATTERN, isStixDomainObjectContainer } from '../../schema/stixDomainObject';
import { RELATION_INDICATES } from '../../schema/stixCoreRelationship';
import { RELATION_OBJECT, RELATION_OBJECT_MARKING } from '../../schema/stixRefRelationship';
import { extractObservablesFromIndicatorPattern } from '../../utils/syntax';
import { logApp } from '../../config/conf';
import { FunctionalError } from '../../config/errors';
import { cleanMarkings } from '../../utils/markingDefinition-utils';
import { extractEntityRepresentativeName } from '../../database/entity-representative';
import {
  HUNT_NATIVE_LANGUAGES,
  HUNT_RULE_LANGUAGES,
  type HuntItem,
  type HuntItemSource,
  HuntItemType,
  type HuntObservableKind,
  type HuntRuleLanguage,
  HuntSkipReason,
  type HuntSkippedItem,
} from './huntRun/huntRun-types';

// The skipped objects are counted in full, and listed up to this many.
const MAX_SKIPPED_LISTED = 500;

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

export const isNativeLanguage = (kind: string) => (HUNT_NATIVE_LANGUAGES as readonly string[]).includes(kind);

interface IndicatorLike {
  pattern_type?: string;
  pattern?: string;
  revoked?: boolean;
  valid_until?: Date | string;
}

type Candidate = Pick<HuntItem, 'type' | 'kind' | 'value' | 'content'>;

const valueCandidates = (values: Array<{ kind: HuntObservableKind; value: string }>): Candidate[] => {
  return values.map(({ kind, value }) => ({ type: HuntItemType.Value, kind, value }));
};

// What one object gives to look for, or why it gives nothing.
export const huntCandidatesOf = (
  entity: Pick<BasicStoreEntity, 'entity_type'>,
  name: string,
  { nativeAllowed, now = new Date() }: { nativeAllowed: boolean; now?: Date },
): { candidates: Candidate[]; reason?: HuntSkipReason } => {
  if (entity.entity_type !== ENTITY_TYPE_INDICATOR) {
    const candidates = valueCandidates(huntableValuesOf(entity as unknown as ObservableLike));
    return candidates.length > 0 ? { candidates } : { candidates, reason: HuntSkipReason.Unsupported };
  }
  const indicator = entity as unknown as IndicatorLike;
  if (indicator.revoked) return { candidates: [], reason: HuntSkipReason.Revoked };
  if (indicator.valid_until && new Date(indicator.valid_until) < now) return { candidates: [], reason: HuntSkipReason.Expired };
  const language = (indicator.pattern_type ?? '').toLowerCase() as HuntRuleLanguage;
  if (HUNT_RULE_LANGUAGES.includes(language) && indicator.pattern?.trim()) {
    if (isNativeLanguage(language) && !nativeAllowed) return { candidates: [], reason: HuntSkipReason.NotAllowed };
    return { candidates: [{ type: HuntItemType.Rule, kind: language, value: name, content: indicator.pattern }] };
  }
  const candidates = valueCandidates(huntableValuesOfIndicator(indicator));
  return candidates.length > 0 ? { candidates } : { candidates, reason: HuntSkipReason.Unsupported };
};

export const huntItemKey = (item: Candidate) => `${item.type}|${item.kind}|${item.type === HuntItemType.Rule ? item.content?.trim() : item.value}`;

// The same value or rule is searched once, and stays linked to every object it comes from.
export const buildHuntItems = (found: Array<{ candidate: Candidate; source: HuntItemSource }>): HuntItem[] => {
  const items = new Map<string, HuntItem>();
  const counts = { [HuntItemType.Value]: 0, [HuntItemType.Rule]: 0 };
  found.forEach(({ candidate, source }) => {
    const key = huntItemKey(candidate);
    let item = items.get(key);
    if (!item) {
      counts[candidate.type] += 1;
      item = { id: `${candidate.type}-${counts[candidate.type]}`, ...candidate, sources: [] };
      items.set(key, item);
    }
    if (!item.sources.some(({ entity_id }) => entity_id === source.entity_id)) item.sources.push(source);
  });
  return Array.from(items.values());
};

// Resolves what a hunt was launched from into what it will search. Observables and indicators give their own
// values or rule; a container (report, grouping, case) gives those of the observables and indicators it contains.
// Malware, campaigns or intrusion sets are not walked through in V1.
export const extractHuntItems = async (context: AuthContext, user: AuthUser, inputIds: string[], { nativeAllowed }: { nativeAllowed: boolean }) => {
  const loaded = await storeLoadByIds<BasicStoreEntity>(context, user, inputIds, ABSTRACT_STIX_CORE_OBJECT);
  const inputs = loaded.filter((input) => !!input);
  // Refused rather than hunted in part. Deleted or restricted: the message does not say which.
  if (inputs.length < loaded.length) throw FunctionalError('Some of the objects to hunt cannot be found');
  const huntables = new Map<string, BasicStoreEntity>();
  for (let i = 0; i < inputs.length; i += 1) {
    const input = inputs[i];
    if (input.entity_type === ENTITY_TYPE_INDICATOR || isStixCyberObservable(input.entity_type)) {
      huntables.set(input.internal_id, input);
    } else if (isStixDomainObjectContainer(input.entity_type)) {
      const huntableTypes = [ENTITY_TYPE_INDICATOR, ABSTRACT_STIX_CYBER_OBSERVABLE];
      const contained = await fullEntitiesThroughRelationsToList<BasicStoreEntity>(context, user, input.id, RELATION_OBJECT, huntableTypes);
      contained.forEach((entity) => huntables.set(entity.internal_id, entity));
    }
  }
  const found: Array<{ candidate: Candidate; source: HuntItemSource }> = [];
  const skipped: HuntSkippedItem[] = [];
  // Indicators first: they say more about why a value is hunted.
  const entities = Array.from(huntables.values())
    .sort((a, b) => Number(b.entity_type === ENTITY_TYPE_INDICATOR) - Number(a.entity_type === ENTITY_TYPE_INDICATOR));
  entities.forEach((entity) => {
    const source = { entity_id: entity.internal_id, entity_type: entity.entity_type, entity_name: extractEntityRepresentativeName(entity) as string };
    const { candidates, reason } = huntCandidatesOf(entity, source.entity_name, { nativeAllowed });
    candidates.forEach((candidate) => found.push({ candidate, source }));
    if (reason) skipped.push({ ...source, reason });
  });
  // A run names everything it searched or skipped: it is at least as restricted as all of it.
  const markings = Array.from(new Set([...inputs, ...entities].flatMap((entity) => entity[RELATION_OBJECT_MARKING] ?? [])));
  return { inputs, markings, items: buildHuntItems(found), skipped: skipped.slice(0, MAX_SKIPPED_LISTED), skippedCount: skipped.length };
};

// The techniques the rules of a hunt look for: the attack patterns their indicators are linked to.
// The hunt is shared with its own markings: what comes from something more restricted is left out.
export const extractHuntTechniques = async (context: AuthContext, user: AuthUser, items: HuntItem[], huntMarkingIds: string[]): Promise<string[]> => {
  const ruleIds = items.filter(({ type }) => type === HuntItemType.Rule).flatMap(({ sources }) => sources.map(({ entity_id }) => entity_id));
  if (ruleIds.length === 0) return [];
  const isShareable = async (element: BasicStoreEntity | BasicStoreRelation) => {
    const together = await cleanMarkings(context, [...huntMarkingIds, ...(element[RELATION_OBJECT_MARKING] ?? [])]);
    return together.every((marking: BasicStoreEntity) => huntMarkingIds.includes(marking.internal_id));
  };
  const keepShareable = async <T extends BasicStoreEntity | BasicStoreRelation>(elements: T[]) => {
    const shareable = await Promise.all(elements.map(isShareable));
    return elements.filter((_, index) => shareable[index]);
  };
  const loadShareable = async (ids: string[], type: string) => {
    const loaded = await storeLoadByIds<BasicStoreEntity>(context, user, Array.from(new Set(ids)), type);
    return keepShareable(loaded.filter((entity) => !!entity));
  };
  const rules = await loadShareable(ruleIds, ENTITY_TYPE_INDICATOR);
  if (rules.length === 0) return [];
  const links = await keepShareable(await fullRelationsList<BasicStoreRelation>(context, user, RELATION_INDICATES, {
    fromId: rules.map(({ internal_id }) => internal_id), toTypes: [ENTITY_TYPE_ATTACK_PATTERN],
  }));
  const techniques = await loadShareable(links.map(({ toId }) => toId), ENTITY_TYPE_ATTACK_PATTERN);
  return techniques.map(({ internal_id }) => internal_id);
};
