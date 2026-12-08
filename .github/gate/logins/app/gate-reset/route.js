import { clear } from '../../utils/pages'
import { clearOrigins } from '../../utils/origins'
// Clears the page counts and the form runs between the gate's scans.
export async function POST() {
  clear()
  clearOrigins()
  return new Response('cleared\n')
}
