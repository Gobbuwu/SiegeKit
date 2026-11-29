'use client'
import { useState } from 'react'
// The counts arrive as props and show only after a click: until then they
// are only in the flight rows Next.js streams in the page's scripts.
export default function Reveal({ counts }) {
  const [open, setOpen] = useState(false)
  return (<section><button type="button" onClick={() => setOpen(true)}>details</button>
    {open && <p id="details">{Object.entries(counts).map(([k, v]) => k + ': ' + v).join(', ')}</p>}</section>)
}
