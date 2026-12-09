import Link from 'next/link'
import { redirect } from 'next/navigation'
import { byId, canSee, currentUser } from '../../../utils/workspaces'
import ActionForm from '../../ws/form'
import FileForm from '../form'
import { fadd, fdel, fpin } from '../actions'
// The files page (issue #119): the workspace page links here, and the
// recorder only ever arrives by that link. Each file's forms carry its ID.
export default async function Files({ params }) {
  const { id } = await params
  const u = await currentUser()
  if (!u) redirect('/login?next=/f/' + id)
  const w = byId(id)
  if (!canSee(w, u)) return <main><h1>No access</h1></main>
  return (<main><h1>Files of {w.name}</h1>
    <ul aria-label="Files">{(w.files || []).map((x) => <li key={x.id} aria-label={x.name}>{x.name}, {x.pins} pins
      <FileForm action={fpin} id={id} file={x.id} name={'pin-' + x.name} label="Pin" />
      <FileForm action={fdel} id={id} file={x.id} name={'del-' + x.name} label="Delete" />
    </li>)}</ul>
    <ActionForm action={fadd} id={id} name="fadd" label="Add file" fields={['fname']} />
    <Link href={'/ws/' + id}>Workspace</Link>
  </main>)
}
