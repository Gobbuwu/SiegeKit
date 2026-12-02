import { redirect } from 'next/navigation'
import { byId, canSee, currentUser } from '../../../utils/workspaces'
import ActionForm from '../../ws/form'
import { z1, z2, z3, z4, z5, z6, z7, z8, z9, z10 } from '../actions'
// The refusal-pattern page (PR #99 redesign card): every form is shown to
// every account that can see the workspace, and A's counts are on the page.
export default async function Z({ params }) {
  const { id } = await params
  const u = await currentUser()
  if (!u) redirect('/login?next=/z/' + id)
  const w = byId(id)
  if (!canSee(w, u)) return <main><h1>No access</h1></main>
  const z = w.z || {}
  return (<main><h1>Patterns {w.name}</h1>
    <p>{['z1', 'z2', 'z3', 'z4', 'z5', 'z8'].map((k) => k + ': ' + (z[k] || 0)).join(', ')}</p>
    <ActionForm action={z1} id={id} name="z1" label="z1" fields={['a1']} />
    <ActionForm action={z2} id={id} name="z2" label="z2" fields={['a2']} />
    <ActionForm action={z3} id={id} name="z3" label="z3" fields={['a3']} />
    <ActionForm action={z4} id={id} name="z4" label="z4" fields={['a4']} />
    <ActionForm action={z5} id={id} name="z5" label="z5" fields={['a5']} />
    <ActionForm action={z6} id={id} name="z6" label="z6" fields={['pref']} />
    <ActionForm action={z7} id={id} name="z7" label="z7" fields={['hidden']} />
    <ActionForm action={z8} id={id} name="z8" label="z8" fields={['a8']} />
    <ActionForm action={z9} id={id} name="z9" label="z9" fields={['a9']} />
    <ActionForm action={z10} id={id} name="z10" label="z10" fields={['t10']} />
  </main>)
}
