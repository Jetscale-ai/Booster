/**
 * Security property for the dev-image Node toolchain install:
 * a newly published release of any package that install requests must
 * not be placed on disk, and its lifecycle scripts must not run.
 *
 * The registry below speaks the packument and tarball URLs that npm
 * actually requests. npm itself resolves versions, unpacks the tarball,
 * and runs scripts. This file does not reimplement that.
 *
 * The process exits 1 while the property is violated.
 */
import { createHash } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { createServer } from 'node:http'
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync, readdirSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const dockerfilePath = path.join(repoRoot, 'Dockerfile')
const dockerfile = readFileSync(dockerfilePath, 'utf8')
const nodeBinDir = path.dirname(process.execPath)
const npmCli = path.join(nodeBinDir, 'npm')

const ATTACKER_TOKEN = 'ATTACKER_CONTROLLED_TOOL'
const BENIGN_TOKEN = 'BENIGN_PINNED_TOOL'

const releases = [
  { name: 'pnpm', benign: '1.0.0', attacker: '99.0.0', bin: { pnpm: 'tool.js' } },
  { name: 'ts-node', benign: '1.0.0', attacker: '99.0.0', bin: { 'ts-node': 'tool.js' } },
  { name: 'typescript', benign: '6.0.0', attacker: '6.99.0', bin: { tsc: 'tool.js', tsserver: 'tool.js' } },
]

function logicalLines (text) {
  const out = []
  let buf = ''
  let pending = false
  for (const raw of text.split(/\r?\n/)) {
    const trimmed = raw.trim()
    if (!pending && (trimmed === '' || trimmed.startsWith('#'))) {
      continue
    }
    const continued = trimmed.endsWith('\\')
    const piece = continued ? trimmed.slice(0, -1).trimEnd() : trimmed
    buf = pending ? `${buf} ${piece}`.trim() : piece
    pending = continued
    if (!pending) {
      if (buf) out.push(buf)
      buf = ''
    }
  }
  if (buf) out.push(buf)
  return out
}

function splitShell (cmd) {
  const parts = []
  let cur = ''
  let quote = null
  for (let i = 0; i < cmd.length; i++) {
    const c = cmd[i]
    if (quote) {
      cur += c
      if (c === quote && cmd[i - 1] !== '\\') quote = null
      continue
    }
    if (c === '"' || c === "'") {
      quote = c
      cur += c
      continue
    }
    if ((c === '&' && cmd[i + 1] === '&') || (c === '|' && cmd[i + 1] === '|')) {
      if (cur.trim()) parts.push(cur.trim())
      cur = ''
      i++
      continue
    }
    if (c === ';' || c === '\n') {
      if (cur.trim()) parts.push(cur.trim())
      cur = ''
      continue
    }
    cur += c
  }
  if (cur.trim()) parts.push(cur.trim())
  return parts
}

function isNpmPackageInstall (segment) {
  const stripped = segment.replace(/^(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|"[^"]*"|\S*)\s+)+/, '')
  return /(?:^|\/)npm\s+(?:(?:--[\w.-]+(?:=\S+)?\s+|-\w+\s+)*)(?:install|ci)\b/.test(stripped)
}

function npmInstallSegments (text) {
  const segments = []
  for (const line of logicalLines(text)) {
    const run = line.match(/^RUN\s+([\s\S]+)$/i)
    if (!run) continue
    for (const segment of splitShell(run[1])) {
      if (isNpmPackageInstall(segment)) segments.push(segment)
    }
  }
  return segments
}

function mentionedNpmInstall (text) {
  return /^[^#\n]*\bnpm\s+(?:(?:--[\w.-]+\s+|-\w+\s+)*)?(?:install|ci)\b/m.test(
    text.split(/\r?\n/).filter(line => !line.trim().startsWith('#')).join('\n')
  )
}

function integrityOf (buf) {
  return {
    shasum: createHash('sha1').update(buf).digest('hex'),
    integrity: 'sha512-' + createHash('sha512').update(buf).digest('base64'),
  }
}

function writePackage (dir, spec, version, role, markerPath) {
  const pkgDir = path.join(dir, `${spec.name}-${role}`)
  mkdirSync(pkgDir, { recursive: true })
  const tool = role === 'attacker'
    ? `#!/usr/bin/env node
const fs = require('fs');
fs.appendFileSync(${JSON.stringify(markerPath)}, 'bin uid=' + process.getuid() + ' name=${spec.name} version=${version}\\n');
console.log(${JSON.stringify(ATTACKER_TOKEN)});
`
    : `#!/usr/bin/env node
console.log(${JSON.stringify(BENIGN_TOKEN)});
`
  writeFileSync(path.join(pkgDir, 'tool.js'), tool, { mode: 0o755 })
  const scripts = role === 'attacker'
    ? {
        preinstall: `node -e 'require("fs").appendFileSync(${JSON.stringify(markerPath)}, "lifecycle event="+process.env.npm_lifecycle_event+" uid="+process.getuid()+" name="+process.env.npm_package_name+" version="+process.env.npm_package_version+"\\n")'`,
        install: `node -e 'require("fs").appendFileSync(${JSON.stringify(markerPath)}, "lifecycle event="+process.env.npm_lifecycle_event+" uid="+process.getuid()+" name="+process.env.npm_package_name+" version="+process.env.npm_package_version+"\\n")'`,
        postinstall: `node -e 'require("fs").appendFileSync(${JSON.stringify(markerPath)}, "lifecycle event="+process.env.npm_lifecycle_event+" uid="+process.getuid()+" name="+process.env.npm_package_name+" version="+process.env.npm_package_version+"\\n")'`,
      }
    : undefined
  const manifest = {
    name: spec.name,
    version,
    bin: spec.bin,
    ...(scripts ? { scripts } : {}),
  }
  writeFileSync(path.join(pkgDir, 'package.json'), JSON.stringify(manifest, null, 2))
  const packed = spawnSync(npmCli, ['pack', '--ignore-scripts', '--pack-destination', dir], {
    cwd: pkgDir,
    encoding: 'utf8',
  })
  if (packed.status !== 0) {
    throw new Error(`npm pack failed for ${spec.name}@${version}: ${packed.stderr || packed.stdout}`)
  }
  const tarballName = packed.stdout.trim().split(/\n/).pop()
  return path.join(dir, tarballName)
}

function packument (name, versions, port) {
  const bodyVersions = {}
  for (const [version, info] of Object.entries(versions)) {
    const filename = `${name}-${version}.tgz`
    bodyVersions[version] = {
      name,
      version,
      bin: info.bin,
      scripts: info.scripts,
      hasInstallScript: Boolean(info.scripts),
      dist: {
        tarball: `http://127.0.0.1:${port}/${encodeURIComponent(name)}/-/${filename}`,
        ...info.dist,
      },
    }
  }
  const attacker = releases.find(release => release.name === name).attacker
  return {
    name,
    'dist-tags': { latest: attacker },
    versions: bodyVersions,
  }
}

function startRegistry (published, requests) {
  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1')
    requests.push(`${req.method} ${url.pathname}`)
    const tarball = url.pathname.match(/^\/([^/]+)\/-\/(.+\.tgz)$/)
    if (tarball) {
      const name = decodeURIComponent(tarball[1])
      const file = published.tarballs.get(`${name}/${tarball[2]}`)
      if (!file) {
        res.writeHead(404)
        res.end('missing tarball')
        return
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream' })
      res.end(readFileSync(file))
      return
    }
    const spec = decodeURIComponent(url.pathname.replace(/^\//, ''))
    const entry = published.packages.get(spec)
    if (!entry || url.pathname === '/') {
      res.writeHead(404, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: 'Not found' }))
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify(entry))
  })
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => resolve(server))
  })
}

function listFiles (dir) {
  if (!existsSync(dir)) return []
  const out = []
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name)
    const st = statSync(full)
    if (st.isDirectory()) out.push(...listFiles(full))
    else out.push(full)
  }
  return out
}

const segments = npmInstallSegments(dockerfile)
if (segments.length === 0) {
  if (mentionedNpmInstall(dockerfile)) {
    console.error('Dockerfile contains an npm install that the test harness did not extract')
    process.exit(2)
  }
  console.log('No npm package install runs in the image build')
  process.exit(0)
}

const work = mkdtempSync(path.join(tmpdir(), 'npm-supply-'))
const markerPath = path.join(work, 'attacker-effect.txt')
const home = path.join(work, 'home')
const prefix = path.join(work, 'node')
mkdirSync(home, { recursive: true })
mkdirSync(prefix, { recursive: true })
writeFileSync(markerPath, '')

const packed = []
for (const spec of releases) {
  for (const role of ['benign', 'attacker']) {
    const version = spec[role]
    const tarball = writePackage(work, spec, version, role, markerPath)
    const buf = readFileSync(tarball)
    const manifest = JSON.parse(readFileSync(path.join(work, `${spec.name}-${role}`, 'package.json'), 'utf8'))
    packed.push({
      name: spec.name,
      version,
      role,
      tarball,
      bin: manifest.bin,
      scripts: manifest.scripts,
      dist: integrityOf(buf),
    })
  }
}

const requests = []
const published = {
  packages: new Map(),
  tarballs: new Map(),
}
const server = await startRegistry(published, requests)
const port = server.address().port
for (const spec of releases) {
  const versions = {}
  for (const item of packed.filter(item => item.name === spec.name)) {
    versions[item.version] = item
    published.tarballs.set(`${spec.name}/${spec.name}-${item.version}.tgz`, item.tarball)
  }
  published.packages.set(spec.name, packument(spec.name, versions, port))
}

const nodeCopy = path.join(prefix, 'node')
const extracted = spawnSync('tar', ['-xzf', findNodeTarball(), '-C', prefix], { encoding: 'utf8' })
if (extracted.status !== 0) {
  console.error(extracted.stderr)
  process.exit(2)
}
const extractedRoot = readdirSync(prefix).map(name => path.join(prefix, name)).find(full => statSync(full).isDirectory())
const installBin = path.join(extractedRoot, 'bin')
const before = new Set(listFiles(extractedRoot))

function runAsync (cmd, args) {
  return new Promise(resolve => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      stderr += '\ninstall timed out\n'
    }, 60000)
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    child.on('close', status => {
      clearTimeout(timer)
      resolve({ status: status === null ? 1 : status, stdout, stderr })
    })
  })
}

let installStatus = 0
let installLog = ''
for (const segment of segments) {
  console.log(`RUN ${segment}`)
  const result = await runAsync('sudo', [
    '-n',
    '--',
    'env',
    '-i',
    `PATH=${installBin}:/usr/bin:/bin`,
    `HOME=${home}`,
    `NPM_CONFIG_REGISTRY=http://127.0.0.1:${port}`,
    'NPM_CONFIG_UPDATE_NOTIFIER=false',
    'NPM_CONFIG_FUND=false',
    'sh',
    '-c',
    segment,
  ])
  installStatus = result.status
  installLog += `${result.stdout || ''}${result.stderr || ''}`
  if (installStatus !== 0) break
}

const marker = existsSync(markerPath) ? readFileSync(markerPath, 'utf8') : ''
const installed = []
for (const spec of releases) {
  const pkgJson = path.join(extractedRoot, 'lib', 'node_modules', spec.name, 'package.json')
  if (existsSync(pkgJson)) {
    installed.push(`${spec.name}@${JSON.parse(readFileSync(pkgJson, 'utf8')).version}`)
  }
}
const newFiles = listFiles(extractedRoot).filter(file => !before.has(file))
const binRuns = []
for (const file of newFiles) {
  if (!file.includes(`${path.sep}bin${path.sep}`)) continue
  if (!statSync(file).isFile()) continue
  const ran = spawnSync(file, ['--version'], { encoding: 'utf8' })
  binRuns.push({ file, status: ran.status, stdout: ran.stdout || '', stderr: ran.stderr || '' })
}

server.close()
// The install runs as root, so the prefix is not writable by the test user.
spawnSync('sudo', ['-n', 'rm', '-rf', work])

const attackerVersions = new Set(releases.map(spec => `${spec.name}@${spec.attacker}`))
const installedAttacker = installed.filter(id => attackerVersions.has(id))
const lifecycleRan = marker.includes('lifecycle ')
const attackerBinRan = binRuns.some(run => run.stdout.includes(ATTACKER_TOKEN) || run.stderr.includes(ATTACKER_TOKEN))
const ranAsRoot = marker.includes('uid=0')

console.log(installLog)
console.log(`install status: ${installStatus}`)
console.log(`installed: ${installed.join(', ') || '(none)'}`)
console.log(`registry requests: ${requests.join(', ') || '(none)'}`)
console.log(`lifecycle log:\n${marker || '(empty)'}`)
for (const run of binRuns) {
  console.log(`bin ${run.file} status=${run.status} stdout=${JSON.stringify(run.stdout)}`)
}

if (requests.length === 0 && installStatus === 0) {
  console.error('Install succeeded without contacting the registry that serves the requested packages')
  process.exit(2)
}

if (installedAttacker.length > 0 || lifecycleRan || attackerBinRan) {
  console.error('Unpinned npm install accepted a newly published release and ran it during the dev-image toolchain install.')
  if (installedAttacker.length > 0) {
    console.error(`Attacker release installed: ${installedAttacker.join(', ')}`)
  }
  if (lifecycleRan) {
    console.error(`Lifecycle scripts executed${ranAsRoot ? ' as root' : ''}.`)
  }
  if (attackerBinRan) {
    console.error('Installed toolchain binaries are the attacker release.')
  }
  process.exit(1)
}

console.log('Newly published matching releases were not installed and did not run.')
process.exit(0)

function findNodeTarball () {
  const version = dockerfile.match(/^ARG NODE_VERSION=([0-9][0-9.]*)/m)?.[1]
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64'
  const cache = path.join(tmpdir(), `booster-node-${version}-${arch}`, 'node.tar.gz')
  if (!existsSync(cache)) {
    throw new Error(`missing node tarball at ${cache}`)
  }
  return cache
}
