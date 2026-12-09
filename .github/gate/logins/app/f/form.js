'use client'
import { useActionState } from 'react'
// A form for one file: the workspace's and the file's IDs as hidden
// fields, as Porchlet's file forms send them.
export default function FileForm({ action, id, file, name, label }) {
  const [state, run, pending] = useActionState(action, null)
  return (<form action={run} id={name}>
    <input type="hidden" name="workspace_id" value={id} />
    <input type="hidden" name="file_id" value={file} />
    <button disabled={pending}>{label}</button>
    {state?.error && <p role="alert">{state.error}</p>}{state?.notice && <p role="status">{state.notice}</p>}
  </form>)
}
