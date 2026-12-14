// POC ingestion sequencer (plan 0009, Stage B). Eligibility = the bypass matrix (plan Part 1.4 /
// B1): ALL conditions required, anything else takes today's direct path. The same context marker
// covers re-entrancy (the loop applying an intent) and the denylist of lock-holding mutations
// that reach the boundary without opts.locks (stixCoreObjectImportPush): both set
// context.sequencer before calling into the boundary. A missed denylist member is caught by the
// batch-lock safety net (lock timeout -> worker retry), it never corrupts.
import { getDraftContext } from '../../utils/draftContext';
import { isStixObject } from '../../schema/stixCoreObject';
import { isStixRelationship } from '../../schema/stixRelationship';
import { SEQUENCER_CONFIG } from './sequencer-config';
import { sequencerIdentityMap } from './sequencer-identity-map';
import type { StrippedRef } from './sequencer-strip-sink';
import type { AuthContext, AuthUser } from '../../types/user';
import { isFileValue } from '../../intake/file-values';

// Worker origin (D2): only pycti's import_item_with_retries sets the opencti-retry-number header,
// read into user.origin.call_retry_number. It is a STRING, "0" on the first attempt: test
// presence, never truthiness.
export const isWorkerOrigin = (user: AuthUser) => {
  const retry = user.origin?.call_retry_number;
  return retry !== undefined && retry !== null;
};

export const isSequencerEligible = (
  context: AuthContext,
  user: AuthUser,
  type: string,
  opts: { fromRule?: string; locks?: string[]; restore?: boolean } = {},
) => {
  if (!SEQUENCER_CONFIG.enabled) return false;
  // 5/6. re-entrancy and denylist: a marked context always runs direct
  if (context.sequencer) return false;
  // 1. worker origin only
  if (!isWorkerOrigin(user)) return false;
  // 2. STIX types only: internal objects always take the direct path
  if (!isStixObject(type) && !isStixRelationship(type)) return false;
  // 3. no special write context
  if (getDraftContext(context, user)) return false;
  if (opts.fromRule) return false;
  if (user.origin?.socket === 'internal') return false;
  // 4. not inside a held lock or a restore
  if (opts.locks && opts.locks.length > 0) return false;
  if (opts.restore) return false;
  return true;
};

// Option B transport (plan 0009 s9.8.3, suffix form): the worker suffixes every ref id
// that points INSIDE the same bundle with ||M||. The marker is transport-only information
// ("this reference travels with me"): it MUST be stripped here, at the single convergence
// point of ingestion writes, BEFORE any id resolution, queue/map lookup, standard-id
// generation or storage: a marked id must never persist in ES. Unannotated traffic
// (external connectors, non-inline paths) carries no marker: everything then classifies
// as external, exactly today's behavior. Suffix (not prefix) so type-prefix routing
// (startsWith checks) still works on a not-yet-stripped id.
export const MEMBER_REF_MARK = '||M||';
export const stripMemberRefMarks = (value: any, collected: Set<string>): any => {
  // A file (in-process intake) is never walked: its Buffer would be, byte by byte
  if (isFileValue(value)) return value;
  if (typeof value === 'string') {
    if (value.endsWith(MEMBER_REF_MARK) && value.length > MEMBER_REF_MARK.length) {
      const stripped = value.slice(0, -MEMBER_REF_MARK.length);
      collected.add(stripped);
      return stripped;
    }
    return value;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      value[i] = stripMemberRefMarks(value[i], collected);
    }
    return value;
  }
  if (value !== null && typeof value === 'object') {
    Object.keys(value).forEach((k) => {
      value[k] = stripMemberRefMarks(value[k], collected);
    });
    return value;
  }
  return value;
};

// Marks a context so every boundary call below it runs direct. Used by the loop when applying an
// intent (re-entrancy) and by denylisted lock-holding mutations (stixCoreObjectImportPush).
// An 'applying' scope also carries the identity map (Stage C4): the read chokepoints
// (elFindByIds, storeLoadByIdsWithRefs) serve from it through context.sequencer.resolutions.
// The map itself refuses to serve outside batch mode, so pass-through semantics are untouched.
// It also carries the apply's strip sink, the loop's array by reference (sequencer-strip-sink.ts),
// kept when an already applying context is scoped again; its no-op and creation basis sinks likewise.
export const sequencerScopedContext = (
  context: AuthContext,
  scope: 'applying' | 'bypass',
  stripSink?: StrippedRef[],
  noopSink?: Map<string, object>,
  creationBasisSink?: Map<string, object>,
): AuthContext => {
  if (scope === 'applying') {
    return {
      ...context,
      sequencer: {
        scope,
        resolutions: sequencerIdentityMap,
        stripSink: stripSink ?? context.sequencer?.stripSink,
        noopSink: noopSink ?? context.sequencer?.noopSink,
        creationBasisSink: creationBasisSink ?? context.sequencer?.creationBasisSink,
      },
    };
  }
  return { ...context, sequencer: { scope } };
};
