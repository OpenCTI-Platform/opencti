// task 0050: the elements the running applies of a batch upsert. Two groups of one apply level share no candidate id
// (sequencer-apply-levels.ts), yet they may meet on one element found at apply time only (a name that is an alias of
// another entity, a hash): the batch lock makes the element locks no-ops and the batch guards see a write only once its
// apply has returned, so both would diff against the same basis. The first apply to reach the element claims it until
// the loop has settled it; another apply reaching it meanwhile is refused before any write and goes back to its lane.
// An apply is known by its strip sink, the one object the loop creates per apply and every nested context carries.
const claims = new Map<string, object>();

// false: another running apply holds the element
export const claimElement = (owner: object, internalId: string): boolean => {
  const holder = claims.get(internalId);
  if (holder && holder !== owner) return false;
  claims.set(internalId, owner);
  return true;
};

// the elements the apply held
export const releaseClaims = (owner: object): string[] => {
  const released: string[] = [];
  claims.forEach((holder, internalId) => {
    if (holder === owner) {
      claims.delete(internalId);
      released.push(internalId);
    }
  });
  return released;
};

export const clearClaims = () => claims.clear();
