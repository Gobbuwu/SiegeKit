'use server'
// Page-comparison patterns (PR #99 redesign): A's read of /y/ID is the
// only proof for y2 and y3, which say nothing either way.
import { redirect } from 'next/navigation'
import { byId, currentUser, isOwner } from '../../utils/workspaces'

async function get(formData) {
  const u = await currentUser()
  if (!u) redirect('/login?next=/ws')
  const w = byId(String(formData.get('workspace_id') || ''))
  return { w, owner: isOwner(w, u) }
}
const bump = (w, k) => { w.y = w.y || {}; w.y[k] = (w.y[k] || 0) + 1 }
// y1 (flawed): any account bumps a count the page shows in a random order; says so.
export async function y1(_s, f) { const { w } = await get(f); if (!w) return { error: 'not-found' }; bump(w, 'y1'); return { notice: 'y1' } }
// y2: owner-only; says nothing either way.
export async function y2(_s, f) { const { w, owner } = await get(f); if (owner) bump(w, 'y2') }
// y3 (flawed): any account bumps a count the page shows; says nothing.
export async function y3(_s, f) { const { w } = await get(f); if (w) bump(w, 'y3') }
// y4 (flawed): any account bumps a count the page has only in its
// streamed props (shown after a click); says nothing.
export async function y4(_s, f) { const { w } = await get(f); if (w) bump(w, 'y4') }
// y5: owner-only, the same place; says nothing either way.
export async function y5(_s, f) { const { w, owner } = await get(f); if (owner) bump(w, 'y5') }
