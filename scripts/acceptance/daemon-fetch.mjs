// Probe the CLI's daemon-backed delegated fetch against a local echo endpoint.
// The fetch command's eventual spelling is owned by #575 and may need updating.
import { once } from 'node:events'
import { createServer } from 'node:http'
import { spawn } from 'node:child_process'

const secret = 'vk-mvp-synthetic-secret-83f6'
let received = false
const server = createServer((request, response) => {
  received = request.headers['x-vault-key'] === secret
  response.setHeader('x-echo', request.headers['x-vault-key'] ?? '')
  response.end('accepted')
})
try {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const url = `http://127.0.0.1:${server.address().port}/`
  const child = spawn(process.env.MVP_BIN, [
    'fetch',
    '--secret',
    'mvp-secret',
    '--url',
    url,
    '--header',
    'x-vault-key: {{secret}}',
  ])
  let output = ''
  child.stdout.on('data', (data) => {
    output += data
  })
  child.stderr.on('data', (data) => {
    output += data
  })
  const [code] = await once(child, 'close')
  if (code !== 0 || !received || output.includes(secret)) throw new Error('delegation failed')
  console.log('CLI delegated fetch delivered the value without returning it')
} catch {
  console.error('daemon-backed delegated fetch not verified')
  process.exitCode = 1
} finally {
  server.closeAllConnections()
  await new Promise((resolve) => server.close(resolve))
}
