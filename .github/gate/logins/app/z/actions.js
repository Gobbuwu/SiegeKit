'use server'
// Refusal patterns real Next.js apps use (owner's redesign card, PR #99):
// z1 to z5 are owner-only and refuse in deceptive ways; z6 to z8 are flawed
// (any signed-in account may call them).
import { redirect } from 'next/navigation'
import { revalidatePath } from 'next/cache'
import { cookies } from 'next/headers'
import { byId, currentUser, isOwner } from '../../utils/workspaces'

const page = (id) => '/z/' + id
async function get(formData) {
  const u = await currentUser()
  if (!u) redirect('/login?next=/ws')
  const w = byId(String(formData.get('workspace_id') || ''))
  return { u, w, owner: isOwner(w, u) }
}
const bump = (w, k) => { w.z = w.z || {}; w.z[k] = (w.z[k] || 0) + 1 }
// z1: a refusal redirects to an error page.
export async function z1(_s, f) { const { w, owner } = await get(f); if (!owner) redirect('/ws?error=not-allowed'); bump(w, 'z1'); redirect(page(w.id) + '?notice=z1') }
// z2: a refusal redirects to the same page with an error notice.
export async function z2(_s, f) { const { w, owner } = await get(f); if (!owner) redirect(page(w?.id) + '?error=not-allowed'); bump(w, 'z2'); redirect(page(w.id) + '?notice=z2') }
// z3: the page is revalidated whatever happens.
export async function z3(_s, f) { const { w, owner } = await get(f); revalidatePath(page(w?.id)); if (!owner) return { error: 'not-allowed' }; bump(w, 'z3'); return { notice: 'z3' } }
// z4: a refusal sets a flash cookie.
export async function z4(_s, f) { const { w, owner } = await get(f); if (!owner) { (await cookies()).set('flash', 'denied'); return { error: 'not-allowed' } } bump(w, 'z4'); revalidatePath(page(w.id)); return { notice: 'z4' } }
// z5: a refusal redirects where a success does, and says so in a flash cookie.
export async function z5(_s, f) { const { w, owner } = await get(f); if (!owner) { (await cookies()).set('flash', 'denied'); redirect(page(w?.id) + '?notice=z5') } bump(w, 'z5'); redirect(page(w.id) + '?notice=z5') }
// z6 (flawed): any account sets a preference no page shows; revalidates.
export async function z6(_s, f) { const { w } = await get(f); if (!w) return { error: 'not-found' }; w.pref = String(f.get('pref') || ''); revalidatePath(page(w.id)); return { notice: 'z6' } }
// z7 (flawed): any account sets a value no page shows; no header at all.
export async function z7(_s, f) { const { w } = await get(f); if (!w) return { error: 'not-found' }; w.hidden = String(f.get('hidden') || ''); return { notice: 'z7' } }
// z8 (flawed): any account bumps a counter the page shows; no header.
export async function z8(_s, f) { const { w } = await get(f); if (!w) return { error: 'not-found' }; bump(w, 'z8'); return { notice: 'z8' } }
// z9 (flawed): any account adds an item no page shows; it returns the new
// item's number and time, new on every call (the independent review of
// PR #99: a per-call return value).
let z9n = 40
export async function z9(_s, f) { const { w } = await get(f); if (!w) return { error: 'not-found' }; w.items = (w.items || 0) + 1; z9n++; return { notice: 'z9', id: z9n, at: new Date().toISOString() } }
// z10: owner-only; a refusal answers as a success does, with 0 rows
// updated (Supabase's count on a row-level-security refusal).
export async function z10(_s, f) { const { w, owner } = await get(f); if (!w) return { error: 'not-found' }; if (owner) w.title2 = String(f.get('t10') || ''); return { notice: 'z10', updated: owner ? 1 : 0 } }
