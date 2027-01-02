import type { StixHuntRun, StoreEntityHuntRun } from './huntRun-types';
import { buildStixObject } from '../../../database/stix-2-1-converter';
import { STIX_EXT_OCTI } from '../../../types/stix-2-1-extensions';
import { cleanObject } from '../../../database/stix-converter-utils';

const convertHuntRunToStix = (instance: StoreEntityHuntRun): StixHuntRun => {
  const stixObject = buildStixObject(instance);
  return {
    ...stixObject,
    name: instance.name,
    extensions: {
      [STIX_EXT_OCTI]: cleanObject({
        ...stixObject.extensions[STIX_EXT_OCTI],
        extension_type: 'property-extension',
      }),
    },
  };
};

export default convertHuntRunToStix;
