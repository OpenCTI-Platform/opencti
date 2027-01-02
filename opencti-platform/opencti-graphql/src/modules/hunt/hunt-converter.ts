import { buildStixDomain } from '../../database/stix-2-1-converter';
import { buildStixDomain as buildStixDomain2 } from '../../database/stix-2-0-converter';
import { assertType, cleanObject } from '../../database/stix-converter-utils';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';
import {
  ATTRIBUTE_HUNT_LOOKS_FOR,
  ATTRIBUTE_HUNT_SCOPE,
  ATTRIBUTE_HUNT_STARTS_FROM,
  INPUT_HUNT_LOOKS_FOR,
  INPUT_HUNT_SCOPE,
  INPUT_HUNT_STARTS_FROM,
  ENTITY_TYPE_HUNT,
  type Stix2Hunt,
  type StixHunt,
  type StoreEntityHunt,
} from './hunt-types';

// Only the question: what its runs found is never exported.
const huntProperties = (instance: StoreEntityHunt) => ({
  name: instance.name,
  description: instance.description,
  hypothesis: instance.hypothesis,
  hunt_period_days: instance.hunt_period_days,
  [ATTRIBUTE_HUNT_STARTS_FROM]: (instance[INPUT_HUNT_STARTS_FROM] ?? []).map((entity) => entity.standard_id),
  [ATTRIBUTE_HUNT_LOOKS_FOR]: (instance[INPUT_HUNT_LOOKS_FOR] ?? []).map((technique) => technique.standard_id),
  [ATTRIBUTE_HUNT_SCOPE]: (instance[INPUT_HUNT_SCOPE] ?? []).map((platform) => platform.standard_id),
});

export const convertHuntToStix_2_1 = (instance: StoreEntityHunt): StixHunt => {
  const stixDomainObject = buildStixDomain(instance);
  return {
    ...stixDomainObject,
    ...huntProperties(instance),
    extensions: {
      [STIX_EXT_OCTI]: cleanObject({
        ...stixDomainObject.extensions[STIX_EXT_OCTI],
        extension_type: 'new-sdo',
      }),
    },
  };
};

export const convertHuntToStix_2_0 = (instance: StoreEntityHunt): Stix2Hunt => {
  assertType(ENTITY_TYPE_HUNT, instance.entity_type);
  return {
    ...buildStixDomain2(instance),
    ...huntProperties(instance),
  };
};
