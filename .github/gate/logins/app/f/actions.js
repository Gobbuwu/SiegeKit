'use server'
// The files page (issue #119): reached only by a link, so the recording has
// no page load of it. fadd and fdel are owner-only and refuse with a return
// value; fpin is flawed (any account that can see the workspace pins a
// file, and the page shows the count).
import { redirect } from 'next/navigation'
import { byId, canSee, currentUser, isOwner } from '../../utils/workspaces'

const page = (id) => '/f/' + id
async function get(formData) {
  const u = await currentUser()
  if (!u) redirect('/login?next=/ws')
  const w = byId(String(formData.get('workspace_id') || ''))
  return { u, w, owner: isOwner(w, u) }
}
export async function fadd(_s, f) {
  const { w, owner } = await get(f)
  if (!owner) return { error: 'not-allowed' }
  w.files = w.files || []
  w.files.push({ id: crypto.randomUUID(), name: String(f.get('fname') || 'file'), pins: 0 })
  redirect(page(w.id) + '?notice=file-added')
}
export async function fdel(_s, f) {
  const { w, owner } = await get(f)
  if (!owner) return { error: 'not-allowed' }
  w.files = (w.files || []).filter((x) => x.id !== String(f.get('file_id')))
  redirect(page(w.id) + '?notice=file-deleted')
}
export async function fpin(_s, f) {
  const { u, w } = await get(f)
  if (!canSee(w, u)) return { error: 'not-allowed' }
  const x = (w.files || []).find((x) => x.id === String(f.get('file_id')))
  if (!x) return { error: 'not-found' }
  x.pins++
  return { notice: 'pinned' }
}
