import { describe, expect, it } from 'vitest';
import { bestMatch } from './bestMatch';
import type { SearchNode } from './globalSearchKit';

const node = (main: string, entity_type = 'Malware', aliases: string[] = []) => ({ id: main, entity_type, aliases, representative: { main } }) as unknown as SearchNode;
const best = (nodes: SearchNode[], text: string) => bestMatch(nodes, text)?.id;

describe('bestMatch', () => {
  it('prefers the entity to a longer title starting with the same text', () => {
    expect(best([node('Amadey loader sighting on the mail gateway', 'Case-Incident'), node('Amadey')], 'ama')).toBe('Amadey');
  });

  it('puts an exact name or alias before a name that starts with the text', () => {
    expect(best([node('Sofacy loader'), node('APT28', 'Intrusion-Set', ['Fancy Bear', 'Sofacy'])], 'sofacy')).toBe('APT28');
  });

  it('puts a name starting with the text before an alias that does', () => {
    expect(best([node('X', 'Malware', ['Lum']), node('Lumma Stealer')], 'lu')).toBe('Lumma Stealer');
  });

  it('ignores the text in the middle of a name, and an empty search', () => {
    expect(best([node('Fake CAPTCHA wave')], 'apt')).toBeUndefined();
    expect(best([node('Amadey')], ' ')).toBeUndefined();
  });

  it('takes an indicator only for its exact value', () => {
    expect(best([node('45.155.205.10', 'Indicator')], '45.155')).toBeUndefined();
    expect(best([node('45.155.205.10', 'Indicator')], '45.155.205.10')).toBe('45.155.205.10');
  });
});
