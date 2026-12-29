import { describe, expect, it } from 'vitest';
import ejs from 'ejs';
import { createEjsSandbox } from '../../../src/utils/safeEjs.sandbox';
import { safeRender, VerifierIllegalAccessError, VerifierParsingError } from '../../../src/utils/safeEjs';

describe('safeRender renders as ejs does', () => {
  it.each([
    ['text holding quotes and escapes', 'a \'b\' "c" `d` ${e} // f /* g */ </h> \\ i\u2028j\r\nk'],
    ['output and code tags', '<p><%= name %></p><%- name %><% if (list.length) { %>x<% } %>'],
    ['whitespace control', '  <%_ for (const i of list) { _%>  \n<%= i -%>\n<%_ } _%>\nend'],
    ['comments', '<%# note %>a<% /* b */ %><%= name // c %>d'],
    ['literal delimiters', '<%% name %%> <%= name %>'],
    ['text between switch cases', '<% switch (name) { case "<n>": %>yes<% break; default: %>no<% } %>'],
  ])('renders %s', (_, template) => {
    const data = { name: '<n>', list: [1, 2] };
    expect(safeRender(template, data)).toEqual(ejs.render(template, data));
  });

  it('applies escaping, delimiters and asynchronous rendering', async () => {
    expect(safeRender('<%= value %>', { value: '<' })).toEqual('&lt;');
    expect(safeRender("<?= value ?> ' <%", { value: 'v' }, { delimiter: '?' })).toEqual("v ' <%");
    await expect(safeRender('<%= await value %>', { value: 'v' }, { async: true })).resolves.toEqual('v');
  });
});

describe('template program validation', () => {
  it('preserves ordinary text and property names', () => {
    const template = 'import (data) <%= item.import %> <%= item["full name"] %>';
    expect(safeRender(template, { item: { import: 'ok', 'full name': 'Alice' } })).toBe('import (data) ok Alice');
  });

  it('preserves ordinary identifiers, quoted whitespace and text in both render modes', async () => {
    const template = '<% const important = { import: "import", "full\u3000name": "Alice" }; %><%= important.import %> <%= important["full\u3000name"] %>';
    expect(safeRender(template, {})).toBe('import Alice');
    await expect(safeRender(template, {}, { async: true })).resolves.toBe('import Alice');
  });

  it('refuses ambiguous whitespace in unquoted identifiers', () => {
    expect(() => safeRender('<%= item.name\u3000 %>', { item: { name: 'Alice' } })).toThrow(VerifierIllegalAccessError);
  });

  it('evaluates computed method names in their enclosing scope and guards the body separately', async () => {
    const template = '<% const o = { [await key]() { return 1; } }; %><%= o.name() %>';
    await expect(safeRender(template, { key: 'name' }, { async: true, yieldMethod: async () => {} })).resolves.toBe('1');
    expect(() => safeRender('<% const o = { async [await key]() {} }; %>', { key: 'name' })).toThrow(VerifierParsingError);
  });

  it('hands control back in asynchronous blocks and keeps synchronous functions synchronous', async () => {
    let yields = 0;
    const yieldMethod = async () => {
      yields += 1;
    };
    const template = '<% let sum = 0; for (const i of [1, 2, 3]) { sum += i; } const twice = (n) => { return n * 2; }; %><%= twice(sum) %>';
    await expect(safeRender(template, {}, { async: true, yieldMethod })).resolves.toBe('12');
    expect(yields).toBe(3);
  });

  it('evaluates class field initializers outside the enclosing async function, but not their computed names', async () => {
    const options = { async: true };
    expect(() => safeRender('<% class Item { name = await (1); } %>', {}, options)).toThrow(VerifierParsingError);
    expect(() => safeRender('<% async function read() { class Item { static name = [await (1)]; } } %>', {})).toThrow(VerifierParsingError);
    const template = '<% class Item { [await key] = "Alice"; read = async () => await "ok"; } const item = new Item(); %><%= item.name %> <%= await item.read() %>';
    await expect(safeRender(template, { key: 'name' }, options)).resolves.toBe('Alice ok');
  });

  it('does not compile module loading in either render mode', () => {
    const sandbox = createEjsSandbox();
    expect(() => sandbox.compile('return import("unused")', false)).toThrow();
    expect(() => sandbox.compile('return import("unused")', true)).toThrow();
  });

  it('allows asynchronous methods and generators inside a synchronous template', () => {
    const template = '<% const o = { async read() { return await 1; }, *items() { yield 2; } }; %><%= o.items().next().value %>';
    expect(safeRender(template, {})).toBe('2');
  });

  it.each([
    '<% await 1 %>',
    '<% yield 1 %>',
    '<% function read(value = await 1) { return value; } %>',
    '<% function read() { return await 1; } %>',
    '<% function items() { yield 1; } %>',
  ])('rejects operators outside their supported context: %s', (template) => {
    expect(() => safeRender(template, {})).toThrow(VerifierParsingError);
  });
});

describe('template values converted to text', () => {
  it('gives a custom escape function text for objects and leaves primitives as they are', () => {
    const received: unknown[] = [];
    const escape = (value: unknown) => {
      received.push(value);
      return `[${value}]`;
    };
    expect(safeRender('<%= [1, 2] %><%= 3 %><%= null %><%= { toString: () => "text" } %>', {}, { escape })).toBe('[1,2][3][null][text]');
    expect(received).toEqual(['1,2', 3, null, 'text']);
  });

  it('serializes values with the JSON and plain text escapes', () => {
    const template = '<%= list %>|<%= [] %>|<%= name %>|<%= missing %>';
    const data = { list: ['a', 1], name: 'say "hi"', missing: undefined };
    expect(safeRender(template, data, { escapeAs: 'json' })).toBe('["a",1]||say \\"hi\\"|');
    expect(safeRender(template, data, { escapeAs: 'plainText' })).toBe('a,1||say "hi"|');
  });

  it('converts a computed property name once', () => {
    const template = '<% let calls = 0; const key = { toString: () => { calls += 1; return "name"; } }; %><%= item[key] %> <%= calls %>';
    expect(safeRender(template, { item: { name: 'Alice' } })).toBe('Alice 1');
  });

  it.each([false, true])('converts a returned value and reports any thrown value (async: %s)', async (async) => {
    const render = async (template: string) => safeRender(template, {}, { async });
    await expect(render('<% return { toString: () => "returned" }; %>')).resolves.toBe('returned');
    await expect(render('<% throw { message: "plain", name: "Custom" }; %>')).rejects.toMatchObject({ name: 'Custom', message: expect.stringContaining('plain') });
    await expect(render('<% throw { message: { toString: () => "converted" } }; %>')).rejects.toThrow('converted');
    await expect(render('<% throw { get stack() { throw 1; }, message: "readable" }; %>')).rejects.toThrow('readable');
  });
});
