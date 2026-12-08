'use client'
import { useActionState } from 'react'
import { note } from './actions'
export default function Form() {
  const [state, action, pending] = useActionState(note, null)
  return (<form action={action}>
    <input name="text" /><button disabled={pending}>Save</button>{state && <p role="status">Saved.</p>}
  </form>)
}
