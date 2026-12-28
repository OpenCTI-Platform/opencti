import { describe, expect, it } from 'vitest';
import fr from '../../../../../../lang/front/fr.json';
import { translateCredentialDescription } from './ConfigPresetCredentialsDialog';

const messages = fr as Record<string, string>;
const t_i18n = ((text: string, { values }: { values?: Record<string, string> } = {}) => (
  Object.entries(values ?? {}).reduce((message, [key, value]) => message.replace(`{${key}}`, value), messages[text])
)) as Parameters<typeof translateCredentialDescription>[0];

describe('translateCredentialDescription', () => {
  it.each([
    ['Client secret of the OpenID Connect provider', 'Secret client du fournisseur OpenID Connect'],
    ['Private key of the platform, in PEM format', 'Clé privée de la plateforme, au format PEM'],
    ['Private key to decrypt the assertions, in PEM format', 'Clé privée pour déchiffrer les assertions, au format PEM'],
    ['Password of the LDAP bind user', "Mot de passe de l'utilisateur de liaison LDAP"],
    ['Certificate of the identity provider, in PEM format', "Certificat du fournisseur d'identité, au format PEM"],
    ['Signing certificate of the platform, in PEM format', 'Certificat de signature de la plateforme, au format PEM'],
    ['Decryption certificate of the platform, in PEM format', 'Certificat de déchiffrement de la plateforme, au format PEM'],
    ['External secret not defined on this platform: vault:sso', 'Secret externe non défini sur cette plateforme : vault:sso'],
    ['Value of the additional parameter api_token', 'Valeur du paramètre supplémentaire api_token'],
  ])('translates "%s"', (description, expected) => {
    expect(translateCredentialDescription(t_i18n, description)).toBe(expected);
  });

  it('shows an unknown description as is', () => {
    expect(translateCredentialDescription(t_i18n, 'The key of the MITRE API')).toBe('The key of the MITRE API');
    expect(translateCredentialDescription(t_i18n, '')).toBe('');
  });
});
