import { describe, expect, it } from 'vitest';
import '../../../../src/modules/index';
import { registerModules } from '../../../../src/composition-root';
import { convertStoreToStix_2_1 } from '../../../../src/database/stix-2-1-converter';
import { ENTITY_TYPE_VOCABULARY, type StixVocabulary, type StoreEntityVocabulary } from '../../../../src/modules/vocabulary/vocabulary-types';
import { STIX_EXT_OCTI } from '../../../../src/types/stix-2-1-extensions';

registerModules();

const vocabularyInstance = (props: Partial<StoreEntityVocabulary>) => ({
  _index: 'opencti_stix_meta_objects-000001',
  id: '1d4e1a3f-0c8b-4ff0-9e57-6a3cd3b1a2f1',
  internal_id: '1d4e1a3f-0c8b-4ff0-9e57-6a3cd3b1a2f1',
  standard_id: 'vocabulary--11111111-1111-4111-8111-111111111111',
  entity_type: ENTITY_TYPE_VOCABULARY,
  parent_types: ['Basic-Object', 'Stix-Object', 'Stix-Meta-Object'],
  base_type: 'ENTITY',
  name: 'AI_GATEWAY',
  description: 'Gateway in front of AI models',
  category: 'system_subcategory_ov',
  created_at: '2026-11-30T00:00:00.000Z',
  updated_at: '2026-11-30T00:00:00.000Z',
  ...props,
});

// A synchronized platform imports a vocabulary entry from its STIX object only (#20377)
describe('Vocabulary STIX 2.1 converter', () => {
  it('should export the parent entry of a subcategory in the OpenCTI extension', () => {
    const stix = convertStoreToStix_2_1(vocabularyInstance({ parent_name: 'SECURITY_PLATFORM' }) as any) as StixVocabulary;
    expect(stix.extensions[STIX_EXT_OCTI].parent_name).toEqual('SECURITY_PLATFORM');
    expect(stix.category).toEqual('system_subcategory_ov');
  });

  it('should leave parent_name out of the extension of an entry with no parent', () => {
    const stix = convertStoreToStix_2_1(vocabularyInstance({ category: 'system_category_ov' as StoreEntityVocabulary['category'] }) as any) as StixVocabulary;
    expect(stix.extensions[STIX_EXT_OCTI]).not.toHaveProperty('parent_name');
  });
});
