import { describe, expect, it } from 'vitest';
import de from '../../../../../../../lang/front/de.json';
import en from '../../../../../../../lang/front/en.json';
import es from '../../../../../../../lang/front/es.json';
import fr from '../../../../../../../lang/front/fr.json';
import it_ from '../../../../../../../lang/front/it.json';
import ja from '../../../../../../../lang/front/ja.json';
import ko from '../../../../../../../lang/front/ko.json';
import ru from '../../../../../../../lang/front/ru.json';
import zh from '../../../../../../../lang/front/zh.json';
import { counterpartTypeLabelOf } from './counterpartTypes';

const catalogs: Record<string, Record<string, string>> = { de, en, es, fr, it: it_, ja, ko, ru, zh };
// What OpenAEV, OpenCRQ and XTM One send in object_type.
const SENT_TYPES = ['asset', 'attack_pattern', 'vulnerability', 'scenario', 'inject', 'intrusion-set', 'threat-actor', 'campaign'];

describe('counterpartTypeLabelOf', () => {
  it.each(Object.keys(catalogs))('labels every type the products send in %s', (language) => {
    SENT_TYPES.forEach((type) => {
      let key = '';
      counterpartTypeLabelOf(type, (message) => {
        key = message;
        return message;
      });
      expect(catalogs[language][key], `${type} in ${language}`).toBeTruthy();
    });
  });

  it('gives the translated label, never the raw value', () => {
    expect(counterpartTypeLabelOf('attack_pattern', (message) => (en as Record<string, string>)[message])).toBe('Attack Pattern');
    expect(counterpartTypeLabelOf('attack_pattern', (message) => (fr as Record<string, string>)[message])).toBe('Motif d\'attaque');
  });

  it('gives no label for an unknown or missing type', () => {
    const t_i18n = (message: string) => message;
    expect(counterpartTypeLabelOf('some_new_type', t_i18n)).toBeUndefined();
    expect(counterpartTypeLabelOf('constructor', t_i18n)).toBeUndefined();
    expect(counterpartTypeLabelOf('', t_i18n)).toBeUndefined();
    expect(counterpartTypeLabelOf(null, t_i18n)).toBeUndefined();
  });
});
