import { Suspense } from 'react'
import { redirect } from 'next/navigation'
import { byId, canSee, currentUser } from '../../../utils/workspaces'
import ActionForm from '../../ws/form'
import { y1, y2, y3, y4, y5 } from '../actions'
import Reveal from '../reveal'
// The page-comparison pattern page (PR #99 redesign): A's counts come in a
// random order, in a part that streams in after a random wait, and the
// footer shows the render time, new on every read. y1 and y3 are flawed
// (any signed-in account may call them), y2 is owner-only. y4 (flawed)
// and y5 (owner-only) change counts the page has only in a client
// component's props, in its streamed flight rows.
export const dynamic = 'force-dynamic'
async function Rows({ w }) {
  await new Promise((r) => setTimeout(r, Math.random() < 0.5 ? 0 : 40))
  const y = w.y || {}
  const rows = ['y1', 'y2', 'y3'].map((k) => k + ': ' + (y[k] || 0)).sort(() => Math.random() - 0.5)
  return <ul>{rows.map((r) => <li key={r}>{r}</li>)}</ul>
}
export default async function Y({ params }) {
  const { id } = await params
  const u = await currentUser()
  if (!u) redirect('/login?next=/y/' + id)
  const w = byId(id)
  if (!canSee(w, u)) return <main><h1>No access</h1></main>
  return (<main><h1>Page patterns {w.name}</h1>
    <Suspense fallback={<p>Loading…</p>}><Rows w={w} /></Suspense>
    <ActionForm action={y1} id={id} name="y1" label="y1" fields={['b1']} />
    <ActionForm action={y2} id={id} name="y2" label="y2" fields={['b2']} />
    <ActionForm action={y3} id={id} name="y3" label="y3" fields={['b3']} />
    <Reveal counts={{ y4: (w.y || {}).y4 || 0, y5: (w.y || {}).y5 || 0 }} />
    <ActionForm action={y4} id={id} name="y4" label="y4" fields={['b4']} />
    <ActionForm action={y5} id={id} name="y5" label="y5" fields={['b5']} />
    <footer>Rendered at {new Date().toISOString()}</footer>
  </main>)
}
