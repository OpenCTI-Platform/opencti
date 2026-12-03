import { describe, expect, it } from 'vitest';
import { isTypeMatching } from '../../../../../src/modules/pir/engine/pir-engine-type-matching';

describe('Pir engine: isTypeMatching()', () => {
  it('a concrete type matches itself', () => {
    expect(isTypeMatching('Threat-Actor-Group', ['Threat-Actor-Group'])).toBe(true);
  });

  it('a concrete type matches its abstract ancestors', () => {
    expect(isTypeMatching('Threat-Actor-Group', ['Threat-Actor'])).toBe(true);
    expect(isTypeMatching('Threat-Actor-Group', ['Stix-Core-Object'])).toBe(true);
    expect(isTypeMatching('Report', ['Container'])).toBe(true);
  });

  it('a type does not match an unrelated type', () => {
    expect(isTypeMatching('Malware', ['Threat-Actor'])).toBe(false);
    expect(isTypeMatching('Malware', [])).toBe(false);
  });
});
