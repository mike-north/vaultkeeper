// Exercise the public SDK against a loopback server and inspect only returned metadata.
import { once } from 'node:events'
import { createServer } from 'node:http'
import { VaultKeeper } from '../../packages/vaultkeeper/dist/index.js'

const value = 'vk-mvp-synthetic-secret-83f6'
let received = false
const server = createServer((request, response) => {
  received = request.headers['x-vault-key'] === value
  response.setHeader('x-echo', request.headers['x-vault-key'] ?? '')
  response.end('accepted')
})
try {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const vault = await VaultKeeper.init({
    configDir: process.env.VAULTKEEPER_CONFIG_DIR,
    skipDoctor: true,
  })
  const lease = await vault.setup('mvp-secret', { skipTrust: true })
  const authorized = await vault.authorize(lease)
  const { response, vaultResponse } = await vault.fetch(authorized.token, {
    url: `http://127.0.0.1:${server.address().port}/`,
    headers: { 'x-vault-key': '{{secret}}' },
  })
  const body = await response.text()
  const returned = JSON.stringify({
    lease,
    authorized,
    vaultResponse,
    status: response.status,
    url: response.url,
    headers: [...response.headers],
    body,
  })
  if (
    !received ||
    response.status !== 200 ||
    body !== 'accepted' ||
    response.headers.get('x-echo') !== '[REDACTED]' ||
    returned.includes(value)
  ) {
    throw new Error('delegation or returned-data check failed')
  }
  console.log('loopback server received the value; SDK result omitted it')
} catch {
  // Do not print SDK exceptions: a failed redaction check may include the value.
  console.error('delegated fetch failed')
  process.exitCode = 1
} finally {
  server.closeAllConnections()
  await new Promise((resolve) => server.close(resolve))
}
