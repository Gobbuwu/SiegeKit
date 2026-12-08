// The anti-CSRF gate's forms (ADR 0088): each run of a form's code is
// counted by the Origin header it came with, so the gate sees which of
// SiegeKit's posts reached the code. The counts live in the server process.
const counts = (globalThis.__gateOrigins ??= {})

export function count(form, origin) {
  const k = form + ' ' + (origin || 'none')
  counts[k] = (counts[k] || 0) + 1
}

export function all() {
  return { ...counts }
}

export function clearOrigins() {
  for (const k of Object.keys(counts)) delete counts[k]
}
