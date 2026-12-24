// Header names are typed by users, often copied from a curl command ("Authorization:"),
// node rejects such names as invalid HTTP tokens.
export const normalizeWebhookHeaderName = (name: string) => (name ?? '').trim().replace(/:+$/, '').trim();

// Notifiers saved before the verb enum was fixed can hold ' DELETE'
export const normalizeWebhookVerb = (verb: string) => (verb ?? '').trim();
