import { describe, expect, it } from 'vitest';
import ejs from 'ejs';
import { safeRender } from '../../../src/utils/safeEjs';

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
