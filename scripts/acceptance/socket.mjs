// Ask the daemon for an uncredentialed use from a separate same-user process.
import { connect } from 'node:net'
import { readdir } from 'node:fs/promises'
import { join } from 'node:path'

async function sockets(dir) {
  const found = []
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name)
    if (entry.isSocket()) found.push(path)
    else if (entry.isDirectory()) found.push(...(await sockets(path)))
  }
  return found
}

try {
  const paths = (
    await Promise.all(
      [
        process.env.XDG_RUNTIME_DIR,
        process.env.XDG_CONFIG_HOME,
        process.env.XDG_DATA_HOME,
        process.env.VAULTKEEPER_CONFIG_DIR,
        process.env.HOME,
      ].map(sockets),
    )
  ).flat()
  if (paths.length !== 1) throw new Error('expected one isolated daemon socket')
  const request = Buffer.from(JSON.stringify({ op: 'use', version: 1, lease: 'unissued' }))
  const prefix = Buffer.alloc(4)
  prefix.writeUInt32BE(request.length)
  const socket = connect(paths[0])
  socket.setTimeout(2000, () => socket.destroy(new Error('timeout')))
  await new Promise((resolve, reject) => {
    socket.once('connect', resolve)
    socket.once('error', reject)
  })
  socket.end(Buffer.concat([prefix, request]))
  const chunks = []
  for await (const chunk of socket) chunks.push(chunk)
  const frame = Buffer.concat(chunks)
  if (frame.length < 4 || frame.readUInt32BE(0) !== frame.length - 4)
    throw new Error('invalid response')
  const reply = JSON.parse(frame.subarray(4).toString())
  // An unknown operation is not proof that a real use operation enforces policy.
  if (
    reply.op !== 'error' ||
    reply.code !== 'unauthenticated' ||
    frame.includes('vk-mvp-synthetic-secret-83f6')
  )
    throw new Error('no authenticated refusal')
  console.log('uncredentialed use refused')
} catch {
  console.error('uncredentialed socket use not verified')
  process.exitCode = 1
}
