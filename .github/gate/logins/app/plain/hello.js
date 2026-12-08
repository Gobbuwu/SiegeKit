'use client'
// Gives the page a script of its own, for the served-secrets case.
import { useState } from 'react'
export default function Hello() {
  const [n, setN] = useState(0)
  return <button type="button" onClick={() => setN(n + 1)}>Plain {n}</button>
}
