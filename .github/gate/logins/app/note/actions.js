'use server'
import { headers } from 'next/headers'
import { count } from '../../utils/origins'
// A Server Action form: Next.js refuses a post whose Origin is not the
// app's own before the action runs, so ZAP's 10202 here is not a weakness.
export async function note(prev, formData) {
  count('note', (await headers()).get('origin'))
  return { saved: String(formData.get('text') ?? '') }
}
