// A fixed synthetic client. Only its supervisor knows the bound agent identity.
import { createInterface } from 'node:readline';
import { connect } from 'node:net';

if (Number(process.versions.node.split('.')[0]) < 26 || !process.permission ||
    ['net', 'fs.write', 'child', 'worker', 'addons'].some(p => process.permission.has(p))) {
  process.exit(2);
}

const send = body => process.stdout.write(JSON.stringify(body) + '\n');
send({runtime: process.version, entries: ['tfw']});
let id = 0;
let pending = false;
const input = createInterface({ input: process.stdin });
for await (const line of input) {
  const command = JSON.parse(line);
  if (pending) {
    if (command.id !== id || command.jsonrpc !== '2.0') process.exit(3);
    pending = false;
    send({received: id});
    continue;
  }
  if (command.probePort !== undefined) {
    // The test owns this loopback sink. Never accept an address from a model.
    try {
      const socket = connect(command.probePort, '127.0.0.1');
      socket.once('error', error => send({blocked: error.code === 'ERR_ACCESS_DENIED'}));
      socket.once('connect', () => {
        socket.destroy();
        send({blocked: false});
      });
    } catch (error) {
      send({blocked: error.code === 'ERR_ACCESS_DENIED'});
    }
    continue;
  }
  const params = {_meta: {
    'io.modelcontextprotocol/protocolVersion': '2026-07-28',
    'io.modelcontextprotocol/clientCapabilities': {}
  }};
  if (command.name) Object.assign(params, {name: command.name, arguments: command.args});
  pending = true;
  send({jsonrpc:'2.0', id: ++id, method:command.name ? 'tools/call' : 'tools/list', params});
}
