import { describe, expect, it } from 'vitest';
import { detectObservableType } from '../../../src/utils/observable';
import { ENTITY_CRYPTOGRAPHIC_WALLET } from '../../../src/schema/stixCyberObservable';

describe('Observable type detection: cryptocurrency wallets', () => {
  it('should detect Bitcoin, Ethereum and Litecoin addresses as wallets', () => {
    expect(detectObservableType('1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2')).toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
    expect(detectObservableType('0x52908400098527886E0F7030069857D2E4169EE7')).toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
    expect(detectObservableType('LRX8rSPVjifTxoLeoJtLf2JYdJFTQFcE7m')).toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
  });

  it('should detect Nano (XNO) addresses as wallets', () => {
    // The genesis account, the burn address and a legacy xrb_ address.
    expect(detectObservableType('nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3')).toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
    expect(detectObservableType('nano_1111111111111111111111111111111111111111111111111111hifc8npp')).toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
    expect(detectObservableType('xrb_1ipx847tk8o46pwxt5qjdbncjqcbwcc1rrmqnkztrfjy5k7z4imsrata9est')).toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
  });

  it('should not detect malformed Nano addresses as wallets', () => {
    // Too short, a first character other than 1 or 3, and a character outside the alphabet (no 0, 2, l or v).
    expect(detectObservableType('nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr')).not.toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
    expect(detectObservableType('nano_5t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3')).not.toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
    expect(detectObservableType('nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohv3')).not.toBe(ENTITY_CRYPTOGRAPHIC_WALLET);
  });
});
