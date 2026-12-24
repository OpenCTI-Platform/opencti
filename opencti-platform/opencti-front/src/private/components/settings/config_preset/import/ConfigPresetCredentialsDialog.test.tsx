import { describe, expect, it } from 'vitest';
import fr from '../../../../../../lang/front/fr.json';
import { translateCredentialDescription } from './ConfigPresetCredentialsDialog';

const messages = fr as Record<string, string>;
const t_i18n = ((text: string, { values }: { values?: Record<string, string> } = {}) => (
  Object.entries(values ?? {}).reduce((message, [key, value]) => message.replace(`{${key}}`, value), messages[text])
)) as Parameters<typeof translateCredentialDescription>[0];

describe('translateCredentialDescription', () => {
  it.each([
    ['URL of the webhook', 'URL du webhook'],
    ['Value of the header X-Auth', "Valeur de l'en-tête X-Auth"],
    ['Value of the parameter token', 'Valeur du paramètre token'],
    ['Value of the URI parameter api_key', "Valeur du paramètre api_key de l'URI"],
    ['Default value of page_token', 'Valeur par défaut de page_token'],
    ['Bearer token', "Token d'authentification"],
  ])('translates "%s"', (description, expected) => {
    expect(translateCredentialDescription(t_i18n, description)).toBe(expected);
  });

  it('shows the description of a connector as is', () => {
    expect(translateCredentialDescription(t_i18n, 'The key of the MITRE API')).toBe('The key of the MITRE API');
    expect(translateCredentialDescription(t_i18n, '')).toBe('');
  });
});
