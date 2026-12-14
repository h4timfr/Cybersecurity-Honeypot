const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

test('captured payloads remain literal text and never enter an HTML sink', async () => {
    class Element {
        constructor(tag) { this.tag = tag; this.children = []; this.textContent = ''; }
        set innerHTML(value) { throw new Error('untrusted HTML sink used'); }
        appendChild(child) { this.children.push(child); }
        replaceChildren() { this.children = []; }
    }
    const elements = new Map();
    const payload = '<img src=x onerror="globalThis.compromised=true">';
    const data = {summary: {total: 1, unique_ips: 1, most_targeted: 8080}, logs: [
        {timestamp: '2026-12-14T12:00:00', remote_ip: '192.0.2.1', port: 8080, data: payload}
    ], graph_categories: {}, graph_port: {}};
    const context = vm.createContext({
        document: {
            createElement(tag) { return new Element(tag); },
            getElementById(id) { if (!elements.has(id)) elements.set(id, new Element('container')); return elements.get(id); }
        },
        fetch: async () => ({json: async () => data}),
        Chart: class { destroy() {} },
        setInterval() {}
    });
    const source = fs.readFileSync(path.join(__dirname, '../web_dashboard/static/dashboard.js'), 'utf8');
    vm.runInContext(source, context);
    await new Promise(resolve => setImmediate(resolve));
    const rows = elements.get('attack_table').children;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].tag, 'tr');
    assert.deepEqual(rows[0].children.map(cell => cell.tag), ['td', 'td', 'td', 'td']);
    assert.equal(rows[0].children[3].textContent, payload.slice(0, 50));
    assert.equal(context.compromised, undefined);
});
